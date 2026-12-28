//! The far end's login: the greeting with a fresh nonce in the plugin
//! offered first, TLS where the far end offers it and the client asks, a
//! switch to that plugin where the client answered in one not offered, and
//! the plugin's verdict on each thing the client sends — more asked, the
//! client admitted, or error 1045 as a server words it.

use std::io::{BufReader, Read};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use super::{SERVER_VERSION, Session, ok};
use crate::authentication::{Checked, more_data};
use crate::client::AUTOCOMMIT;
use crate::expecting::Expecting;
use crate::handshake::{
    CAPABILITIES, CLIENT_SSL, HandshakeV10, NONCE_LENGTH, decode_response, encode_auth_switch,
    encode_handshake, is_ssl_request,
};
use crate::result::Reply;
use crate::wire::read_packet;
use crate::{Result, classify, guard_error, protocol_error};

/// Ids handed out, one a connection.
static CONNECTIONS: AtomicU32 = AtomicU32::new(1);

impl Session {
    /// Log the client on `stream` in, admitting only what `expecting`'s
    /// plugins admit.
    ///
    /// # Errors
    /// Where nothing is offered to log in by, the client did not answer the
    /// greeting with a 4.1 response or asked for TLS where none is offered,
    /// or the plugin refused it — which is told to the client as error 1045
    /// before this returns, saying why in this error alone.
    pub fn accept(stream: TcpStream, expecting: &Expecting<'_>) -> Result<Self> {
        let peer = stream
            .peer_addr()
            .map_err(|e| classify("reading the peer's address", &e))?;
        let writer = stream
            .try_clone()
            .map_err(|e| classify("cloning the connection", &e))?;
        let socket = writer
            .try_clone()
            .map_err(|e| classify("cloning the connection", &e))?;
        let mut session = Self {
            reader: BufReader::new(Box::new(stream)),
            writer: Box::new(writer),
            peer,
            guarded: false,
            user: String::new(),
            database: String::new(),
            columns: Vec::new(),
            rows: Vec::new(),
            answering: None,
            status: AUTOCOMMIT,
            payload: Vec::new(),
            out: Vec::new(),
        };
        let plugins = expecting.verification.plugins();
        let first = plugins
            .first()
            .map(String::as_str)
            .ok_or_else(|| protocol_error("this far end offers no plugin to log in by"))?;
        let offered = expecting.guard.as_ref().map_or(0, |_| CLIENT_SSL);
        let mut nonce = fresh_nonce();
        let greeting = HandshakeV10 {
            server_version: SERVER_VERSION.to_string(),
            connection_id: CONNECTIONS.fetch_add(1, Ordering::Relaxed),
            nonce: nonce.clone(),
            capabilities: CAPABILITIES | offered,
            status: AUTOCOMMIT,
            plugin: expecting.greeting.unwrap_or(first).to_string(),
        };
        let mut sequence = 0;
        session.write(&mut sequence, &encode_handshake(&greeting))?;
        // Read off the socket itself, never ahead: a client that asks for
        // TLS sends its handshake after this packet without waiting, and
        // what a buffered read took of it would be lost to TLS.
        let mut payload = login_packet(&mut &socket, &mut sequence)?;
        if is_ssl_request(&payload) {
            let config = expecting.guard.as_ref().ok_or_else(|| {
                protocol_error("the client asks for TLS, and this far end offers none")
            })?;
            session.guard(socket, Arc::clone(config))?;
            payload = login_packet(&mut session.reader, &mut sequence)?;
        }
        let response = decode_response(&payload)?;
        session.user = response.user;
        session.database = response.database;
        let mut said = response.auth_response;
        let answered = !said.is_empty();
        let verification = expecting.verification;
        let begun = verification.begin(&response.plugin, &session.user, &nonce, session.guarded);
        let mut checking = if let Some(checking) = begun {
            checking
        } else {
            nonce = fresh_nonce();
            session.write(&mut sequence, &encode_auth_switch(first, &nonce))?;
            said = login_packet(&mut session.reader, &mut sequence)?;
            verification
                .begin(first, &session.user, &nonce, session.guarded)
                .ok_or_else(|| protocol_error(format!("{first} is offered and begins nothing")))?
        };
        loop {
            match checking.check(&said) {
                Checked::More(asked) => {
                    session.write(&mut sequence, &more_data(&asked))?;
                    said = login_packet(&mut session.reader, &mut sequence)?;
                }
                Checked::Admitted { user, last } => {
                    if !last.is_empty() {
                        session.write(&mut sequence, &more_data(&last))?;
                    }
                    session.user = user;
                    session.reply(&mut sequence, &ok(0, AUTOCOMMIT))?;
                    return Ok(session);
                }
                Checked::Refused(why) => return Err(session.denied(&mut sequence, answered, &why)),
            }
        }
    }

    /// Error 1045 told to the client, as a server words it; `why` kept for
    /// this far end's error alone.
    fn denied(&mut self, sequence: &mut u8, answered: bool, why: &str) -> net::NetError {
        let message = format!(
            "Access denied for user '{}'@'{}' (using password: {})",
            self.user,
            self.peer.ip(),
            if answered { "YES" } else { "NO" }
        );
        let reply = Reply::Err {
            code: 1045,
            state: "28000".to_string(),
            message: message.clone(),
        };
        match self.reply(sequence, &reply) {
            Ok(()) => protocol_error(format!("{message}: {why}")),
            Err(broken) => broken,
        }
    }

    /// The connection handed to TLS in place, after the SSL request.
    fn guard(&mut self, socket: TcpStream, config: Arc<tls::ServerConfig>) -> Result<()> {
        let guarded = tls::server(socket, config).map_err(|e| guard_error(&e))?;
        let halves = tls::duplex::split(guarded).map_err(|e| guard_error(&e))?;
        self.reader = BufReader::new(Box::new(halves.reading));
        self.writer = Box::new(halves.writing);
        self.guarded = true;
        Ok(())
    }
}

/// The client's next packet inside the login, off `reader`.
fn login_packet(reader: &mut impl Read, sequence: &mut u8) -> Result<Vec<u8>> {
    let (seen, payload) =
        read_packet(reader)?.ok_or_else(|| protocol_error("the client closed inside the login"))?;
    *sequence = seen.wrapping_add(1);
    Ok(payload)
}

/// Twenty printable random bytes: the challenge a password is answered
/// against, each byte folded into `!`..`~` the way a server does so no NUL
/// lands in a field a NUL ends.
fn fresh_nonce() -> Vec<u8> {
    codec::random::array::<NONCE_LENGTH>()
        .iter()
        .map(|byte| b'!'.wrapping_add(byte % 94))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nonce_is_printable_and_fresh() {
        let first = fresh_nonce();
        assert_eq!(first.len(), NONCE_LENGTH);
        assert!(first.iter().all(|b| (b'!'..=b'~').contains(b)));
        assert_ne!(first, fresh_nonce());
    }
}
