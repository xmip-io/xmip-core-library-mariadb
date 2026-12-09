//! A login plugin, as each end sees it.
//!
//! The exchange is the protocol's and the answers are the plugin's, which
//! this library computes none of: a plugin is a mechanism, in its own
//! module (the owner, 2026-12-04: *Each authentication should be in its
//! module aka repo*), and reaches a client through [`Authentication`] and a
//! far end through [`Verification`], handed in. A client begins a login in
//! the plugin the greeting names, where it speaks it, and its [`Answering`]
//! answers the greeting's nonce inside the response; where the server names
//! another plugin it begins again in that one, answering the fresh nonce;
//! and where the plugin asks for more — a packet opening `0x01` — the
//! answering is shown what it asked and says what goes back, if anything.
//! A far end greets in the plugin its [`Verification`] offers first and
//! switches a client that answered in one it does not offer; its
//! [`Checking`] then says, for each thing the client sends, whether more is
//! asked, the client admitted or refused.

use crate::handshake::DEFAULT_PLUGIN;
use crate::{Result, protocol_error};

/// Opens a packet a plugin sends after the first answer.
pub const AUTH_MORE_DATA: u8 = 0x01;

/// One login in one plugin, the client's end: what goes back for each
/// thing the server says, holding the secret it proves until the login is
/// over.
pub trait Answering: Send {
    /// What goes back for `said`: the nonce first, from the greeting or a
    /// switch, then what each packet the plugin asks with carries, its
    /// `0x01` taken off; `None` where the plugin waits for the server's
    /// verdict.
    ///
    /// # Errors
    /// Where the server asked for what the plugin does not give, in words
    /// that never say the secret.
    fn answer(&mut self, said: &[u8]) -> Result<Option<Vec<u8>>>;
}

/// The plugins a client logs in with, the client's end: the plugins the
/// identity it presents is presented by, linked by the build.
pub trait Authentication: Sync {
    /// The plugins' names, the one it prefers first: what a server that
    /// greets in another is answered in.
    fn plugins(&self) -> Vec<&str>;

    /// One login in `plugin` on a connection TLS guards where `guarded`, or
    /// `None` where it does not speak `plugin`.
    ///
    /// # Errors
    /// Where the identity cannot be presented in `plugin`: its secret
    /// cannot be read, or the plugin refuses the channel.
    fn begin(&self, plugin: &str, guarded: bool) -> Option<Result<Box<dyn Answering>>>;
}

/// One login in the plugin `named`, where `authentication` speaks it.
///
/// # Errors
/// In words naming the plugins it speaks, where it does not speak `named`;
/// and as [`Authentication::begin`].
pub fn begun(
    authentication: &dyn Authentication,
    named: &str,
    guarded: bool,
) -> Result<Box<dyn Answering>> {
    authentication.begin(named, guarded).unwrap_or_else(|| {
        Err(protocol_error(format!(
            "the server asks for {named}, and this client speaks {}",
            authentication.plugins().join(", ")
        )))
    })
}

/// A login presenting no secret: the protocol's empty answer in whatever
/// plugin the server names, which is what a server expects of an account
/// without a password, and nothing after it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSecret;

impl Authentication for NoSecret {
    fn plugins(&self) -> Vec<&str> {
        vec![DEFAULT_PLUGIN]
    }

    fn begin(&self, _: &str, _: bool) -> Option<Result<Box<dyn Answering>>> {
        Some(Ok(Box::new(Empty { answered: false })))
    }
}

/// [`NoSecret`]'s one answer.
struct Empty {
    answered: bool,
}

impl Answering for Empty {
    fn answer(&mut self, _: &[u8]) -> Result<Option<Vec<u8>>> {
        if std::mem::replace(&mut self.answered, true) {
            return Err(protocol_error(
                "the server asks for more than a login with no secret gives",
            ));
        }
        Ok(Some(Vec::new()))
    }
}

/// What a far end answers what a client's plugin sent.
#[derive(Clone, PartialEq, Eq)]
pub enum Checked {
    /// More is asked: these go back in a `0x01` packet, and the client
    /// answers them.
    More(Vec<u8>),
    /// The client is admitted as `user`: `last` goes back in a `0x01`
    /// packet first where it is not empty, then the OK.
    Admitted {
        /// Who the client proved to be.
        user: String,
        /// What the plugin sends last, empty where it sends nothing.
        last: Vec<u8>,
    },
    /// The client is refused, saying why in words a log may keep.
    Refused(String),
}

/// A verdict printed without its bytes, which may carry what the exchange
/// proves with.
impl std::fmt::Debug for Checked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::More(bytes) => write!(f, "More({} bytes)", bytes.len()),
            Self::Admitted { user, .. } => write!(f, "Admitted({user})"),
            Self::Refused(why) => write!(f, "Refused({why})"),
        }
    }
}

/// One login in one plugin, the far end's end.
pub trait Checking: Send {
    /// What the far end answers `said`: the client's first answer, then
    /// each packet it sends after.
    fn check(&mut self, said: &[u8]) -> Checked;
}

/// The plugins a far end checks a login by, the far end's end: linked by
/// the build, each claim passed through the inward chain every arrival
/// passes.
pub trait Verification: Sync {
    /// The plugins offered, the one a greeting names first.
    fn plugins(&self) -> Vec<String>;

    /// One login in `plugin` for `user`, the client having been greeted or
    /// switched with `nonce`, on a connection TLS guards where `guarded`;
    /// `None` where `plugin` is not offered.
    fn begin(
        &self,
        plugin: &str,
        user: &str,
        nonce: &[u8],
        guarded: bool,
    ) -> Option<Box<dyn Checking>>;
}

/// `data` as the plugin's own packet, `0x01` first.
#[must_use]
pub fn more_data(data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(data.len().saturating_add(1));
    payload.push(AUTH_MORE_DATA);
    payload.extend_from_slice(data);
    payload
}
