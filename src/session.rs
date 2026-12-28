//! The server's side of one connection: what a test puts at the far end,
//! and what the System Tests drive.
//!
//! Not a database. One session does the login for one client — a greeting
//! with a fresh nonce in the plugin its [`crate::Verification`] offers
//! first, a switch to that plugin where the client answered in one not
//! offered, TLS where the far end was given a configuration and the client
//! asks for it (`session/login.rs`) — and answers each query from a closure
//! or from one fixed table: any SELECT gets the table's rows, an INSERT of
//! one literal into one column is reported as an [`Insert`], anything else
//! is completed with OK. Planning, storage and SQL are a database's.

use std::io::{BufReader, Read, Write};
use std::net::SocketAddr;

use sql::{Literal, MARIADB, Verb};

use crate::result::{Reply, write_column, write_column_count, write_error, write_reply, write_row};
use crate::wire::{Command, decode_command, frame_into, read_packet};
use crate::{Result, classify};

mod login;

/// What this far end says it is.
pub const SERVER_VERSION: &str = "8.4.0-xmip";

/// One literal a client inserted into one column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insert {
    pub table: String,
    pub column: String,
    pub literal: Literal,
}

/// What the client did, as [`Session::next_event`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client ran a SELECT; here it is.
    Selected(String),
    /// The client inserted one value; here it is.
    Inserted(Insert),
    /// The client ran something else; here it is.
    Executed(String),
}

/// How a query is answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<Option<String>>>,
    },
    /// OK, with this many rows affected.
    Complete(u64),
    Error {
        code: u16,
        state: String,
        message: String,
    },
}

/// What answers a query before the fixed table: `None` declines.
type Answering = Box<dyn FnMut(&str) -> Option<Answer> + Send>;

pub struct Session {
    reader: BufReader<Box<dyn Read + Send>>,
    writer: Box<dyn Write + Send>,
    peer: SocketAddr,
    guarded: bool,
    user: String,
    database: String,
    columns: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
    answering: Option<Answering>,
    /// The status each answer says: `SERVER_STATUS_AUTOCOMMIT`, or none.
    status: u16,
    /// Each payload as it is written, kept between them.
    payload: Vec<u8>,
    /// Each answer's packets on their way, kept between them.
    out: Vec<u8>,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("peer", &self.peer)
            .field("guarded", &self.guarded)
            .field("user", &self.user)
            .field("database", &self.database)
            .field("columns", &self.columns)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The user the client logged in as.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The database the client asked for.
    #[must_use]
    pub fn database(&self) -> &str {
        &self.database
    }

    /// Where the client connected from.
    #[must_use]
    pub const fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Whether the client logged in under TLS.
    #[must_use]
    pub const fn guarded(&self) -> bool {
        self.guarded
    }

    /// Answer any SELECT with these `columns` and `rows`.
    #[must_use]
    pub fn with_table(mut self, columns: &[&str], rows: &[&[Option<&str>]]) -> Self {
        self.columns = columns.iter().map(ToString::to_string).collect();
        self.rows = rows
            .iter()
            .map(|row| row.iter().map(|v| v.map(ToString::to_string)).collect())
            .collect();
        self
    }

    /// A session that leaves each statement for the client to commit, as a
    /// server or a user set to `autocommit=0` does.
    #[must_use]
    pub const fn without_autocommit(mut self) -> Self {
        self.status = 0;
        self
    }

    /// Answer queries with `answering` first; what it declines falls to the
    /// table.
    #[must_use]
    pub fn answering(
        mut self,
        answering: impl FnMut(&str) -> Option<Answer> + Send + 'static,
    ) -> Self {
        self.answering = Some(Box::new(answering));
        self
    }

    /// The next value the client inserts, or `None` when it closed.
    /// Everything else is answered on the way.
    ///
    /// # Errors
    /// Where the connection broke, or nothing arrived before the timeout.
    pub fn next_insert(&mut self) -> Result<Option<Insert>> {
        while let Some(event) = self.next_event()? {
            if let Event::Inserted(insert) = event {
                return Ok(Some(insert));
            }
        }
        Ok(None)
    }

    /// The next query the client ran, answered, or `None` when it quit.
    ///
    /// # Errors
    /// Where the connection broke, nothing arrived before the timeout, or
    /// the client sent a command this crate does not serve.
    pub fn next_event(&mut self) -> Result<Option<Event>> {
        let Some((seen, payload)) = read_packet(&mut self.reader)? else {
            return Ok(None);
        };
        match decode_command(&payload)? {
            Command::Quit => Ok(None),
            Command::Query(sql) => {
                let (answer, event) = self.answer(sql.into_owned());
                let mut sequence = seen.wrapping_add(1);
                let status = self.status;
                self.out.clear();
                let (out, payload) = (&mut self.out, &mut self.payload);
                let mut packet = |write: &dyn Fn(&mut Vec<u8>)| {
                    payload.clear();
                    write(payload);
                    frame_into(out, &mut sequence, payload);
                };
                match &answer {
                    None => write_rows(&mut packet, &self.columns, &self.rows, status),
                    Some(Answer::Rows { columns, rows }) => {
                        write_rows(&mut packet, columns, rows, status);
                    }
                    Some(Answer::Complete(affected)) => {
                        packet(&|p| write_reply(p, &ok(*affected, status)));
                    }
                    Some(Answer::Error {
                        code,
                        state,
                        message,
                    }) => packet(&|p| write_error(p, *code, state, message)),
                }
                self.flush_out()?;
                Ok(Some(event))
            }
        }
    }

    /// Serve the client until it quits; everything it did, in order.
    ///
    /// # Errors
    /// Where the connection broke or nothing arrived before the timeout.
    pub fn serve(mut self) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        while let Some(event) = self.next_event()? {
            events.push(event);
        }
        Ok(events)
    }

    /// How `sql` is answered, `None` for the table's rows, and what the
    /// client did.
    fn answer(&mut self, sql: String) -> (Option<Answer>, Event) {
        if let Some(answer) = self.answering.as_mut().and_then(|f| f(&sql)) {
            return (Some(answer), Event::Executed(sql));
        }
        match Verb::of_statement(&sql) {
            Some(Verb::Select) => (None, Event::Selected(sql)),
            Some(Verb::Insert) => match MARIADB.parse_insert_literal(&sql) {
                Some((table, column, literal)) => (
                    Some(Answer::Complete(1)),
                    Event::Inserted(Insert {
                        table,
                        column,
                        literal,
                    }),
                ),
                None => (
                    Some(Answer::Error {
                        code: 1064,
                        state: "42000".to_string(),
                        message: "only INSERT INTO t (c) VALUES (...) is served here".to_string(),
                    }),
                    Event::Executed(sql),
                ),
            },
            _ => (Some(Answer::Complete(0)), Event::Executed(sql)),
        }
    }

    /// `reply`, framed and sent.
    fn reply(&mut self, sequence: &mut u8, reply: &Reply) -> Result<()> {
        self.payload.clear();
        write_reply(&mut self.payload, reply);
        self.out.clear();
        frame_into(&mut self.out, sequence, &self.payload);
        self.flush_out()
    }

    /// `payload`, framed and sent.
    fn write(&mut self, sequence: &mut u8, payload: &[u8]) -> Result<()> {
        self.out.clear();
        frame_into(&mut self.out, sequence, payload);
        self.flush_out()
    }

    /// The packets in the kept buffer, sent.
    fn flush_out(&mut self) -> Result<()> {
        self.writer
            .write_all(&self.out)
            .map_err(|e| classify("writing a packet", &e))?;
        self.writer
            .flush()
            .map_err(|e| classify("flushing a packet", &e))
    }
}

/// A result set of `columns` and `rows`, each packet written by `packet`.
fn write_rows(
    packet: &mut impl FnMut(&dyn Fn(&mut Vec<u8>)),
    columns: &[String],
    rows: &[Vec<Option<String>>],
    status: u16,
) {
    packet(&|p| write_column_count(p, columns.len()));
    for column in columns {
        packet(&|p| write_column(p, column));
    }
    packet(&|p| write_reply(p, &eof(status)));
    for row in rows {
        packet(&|p| write_row(p, row));
    }
    packet(&|p| write_reply(p, &eof(status)));
}

const fn ok(affected_rows: u64, status: u16) -> Reply {
    Reply::Ok {
        affected_rows,
        last_insert_id: 0,
        status,
        warnings: 0,
    }
}

const fn eof(status: u16) -> Reply {
    Reply::Eof {
        warnings: 0,
        status,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::authentication::Authentication;
    use crate::client::{Client, Logon};
    use crate::expecting::Expecting;
    use crate::fixture::{Account, CLEAR, ClearOnly, Speaking, TWICE};

    const TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

    /// A far end serving one client on a fresh port, `serving` doing the rest;
    /// its address and what `serving` returned.
    fn far_end<T: Send + 'static>(
        serving: impl FnOnce(TcpStream) -> T + Send + 'static,
    ) -> (String, std::thread::JoinHandle<T>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a local port should bind");
        let address = listener
            .local_addr()
            .expect("the listener should have an address")
            .to_string();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection should be accepted");
            stream
                .set_read_timeout(TIMEOUT)
                .expect("the timeout should be set");
            serving(stream)
        });
        (address, handle)
    }

    fn logon(authentication: &dyn Authentication) -> Logon<'_> {
        Logon {
            user: "xmip",
            database: "orders",
            authentication,
            guard: None,
        }
    }

    /// The account in `CLEAR` alone.
    fn clear(stream: TcpStream) -> Result<Session> {
        Session::accept(stream, &Expecting::new(&Account::offering(&[CLEAR])))
    }

    #[test]
    fn a_client_logs_in_queries_inserts_and_quits() {
        let (address, far) = far_end(|stream| {
            let session = clear(stream)
                .expect("the login should succeed")
                .with_table(&["id", "payload"], &[&[Some("41"), None]])
                .answering(|sql| {
                    sql.starts_with("DELETE").then(|| Answer::Error {
                        code: 1213,
                        state: "40001".into(),
                        message: "Deadlock found".into(),
                    })
                });
            assert_eq!((session.user(), session.database()), ("xmip", "orders"));
            assert!(!session.guarded());
            session.serve().expect("it should be served")
        });
        let speaking = Speaking("secret");
        let mut client =
            Client::connect(&address, &logon(&speaking), TIMEOUT).expect("it should log in");
        assert_eq!(client.server_version(), SERVER_VERSION);
        let rows = client
            .query("SELECT id, payload FROM inbox")
            .expect("the rows should arrive");
        assert_eq!(rows.columns, ["id", "payload"]);
        assert_eq!(rows.rows, [[Some("41".to_string()), None]]);
        let inserted = client.execute("INSERT INTO inbox (payload) VALUES (X'6869')");
        assert_eq!(inserted.expect("one row should arrive"), 1);
        let deadlock = client
            .execute("DELETE FROM inbox")
            .expect_err("it should be refused");
        assert!(
            deadlock.io.is_some(),
            "a deadlock is tried again: {deadlock:?}"
        );
        client.close().expect("the quit should be sent");
        let events = far.join().expect("the thread should not panic");
        assert_eq!(
            events[0],
            Event::Selected("SELECT id, payload FROM inbox".into())
        );
        assert_eq!(
            events[1],
            Event::Inserted(Insert {
                table: "inbox".into(),
                column: "payload".into(),
                literal: Literal::Bytes(b"hi".to_vec()),
            })
        );
        assert_eq!(events[2], Event::Executed("DELETE FROM inbox".into()));
    }

    #[test]
    fn a_session_that_commits_nothing_itself_has_each_statement_committed() {
        let (address, far) = far_end(|stream| {
            let session = clear(stream).expect("the login should succeed");
            let session = session.with_table(&["id"], &[&[Some("41")]]);
            session
                .without_autocommit()
                .serve()
                .expect("it should be served")
        });
        let speaking = Speaking("secret");
        let mut client =
            Client::connect(&address, &logon(&speaking), TIMEOUT).expect("it should log in");
        let inserted = client.execute("INSERT INTO inbox (payload) VALUES (X'6869')");
        assert_eq!(inserted.expect("one row should arrive"), 1);
        client.query("SELECT id FROM inbox").expect("rows");
        client.close().expect("the quit should be sent");
        let events = far.join().expect("the thread should not panic");
        let committed = Event::Executed("COMMIT".into());
        assert_eq!(events.len(), 4, "{events:?}");
        assert_eq!((&events[1], &events[3]), (&committed, &committed));
    }

    #[test]
    fn a_wrong_password_is_refused_on_both_ends_saying_why_on_the_far_one() {
        let (address, far) = far_end(|stream| clear(stream).err());
        let speaking = Speaking("wrong");
        let refused = Client::connect(&address, &logon(&speaking), TIMEOUT)
            .expect_err("the login should be refused");
        assert!(
            refused.message.contains("1045 (28000)"),
            "{}",
            refused.message
        );
        assert!(
            !refused.message.contains("test plugin"),
            "{}",
            refused.message
        );
        assert!(refused.io.is_none(), "an access denied is not tried again");
        let far = far
            .join()
            .expect("the thread should not panic")
            .expect("it should be refused");
        assert!(
            far.message.contains("using password: YES"),
            "{}",
            far.message
        );
        assert!(
            far.message.contains("the test plugin refuses 'xmip'"),
            "{}",
            far.message
        );
    }

    #[test]
    fn a_switch_names_the_plugin_and_a_plugin_may_ask_for_more_and_say_last() {
        let (address, far) = far_end(|stream| {
            let account = Account::offering(&[TWICE]);
            let expecting = Expecting::new(&account).greeting_in(CLEAR);
            Session::accept(stream, &expecting).map(Session::serve)
        });
        let speaking = Speaking("secret");
        let client =
            Client::connect(&address, &logon(&speaking), TIMEOUT).expect("it should come in");
        client.close().expect("the quit should be sent");
        let served = far
            .join()
            .expect("the thread should not panic")
            .expect("it should log in");
        assert_eq!(served.expect("it should be served"), [] as [Event; 0]);

        let (address, far) = far_end(|stream| {
            Session::accept(stream, &Expecting::new(&Account::offering(&[TWICE]))).err()
        });
        let clear_only = ClearOnly("secret");
        let refused = Client::connect(&address, &logon(&clear_only), TIMEOUT)
            .expect_err("a plugin the far end does not speak should be refused");
        let said = "asks for xmip_test_twice, and this client speaks xmip_test_clear";
        assert!(refused.message.contains(said), "{}", refused.message);
        assert!(far.join().expect("the thread should not panic").is_some());
    }

    #[test]
    fn a_login_with_no_secret_answers_empty_in_whatever_plugin_it_is_switched_to() {
        let (address, far) = far_end(|stream| {
            let account = Account {
                password: "",
                ..Account::offering(&[CLEAR])
            };
            Session::accept(stream, &Expecting::new(&account)).map(Session::serve)
        });
        let client = Client::connect(&address, &logon(&crate::NoSecret), TIMEOUT)
            .expect("it should come in");
        client.close().expect("the quit should be sent");
        let served = far
            .join()
            .expect("the thread should not panic")
            .expect("it should log in");
        assert_eq!(served.expect("it should be served"), [] as [Event; 0]);

        let (address, far) = far_end(|stream| clear(stream).err());
        let refused = Client::connect(&address, &logon(&crate::NoSecret), TIMEOUT)
            .expect_err("the login should be refused");
        assert!(refused.message.contains("1045"), "{}", refused.message);
        let far = far
            .join()
            .expect("the thread should not panic")
            .expect("it should be refused");
        assert!(
            far.message.contains("using password: NO"),
            "{}",
            far.message
        );
    }

    #[test]
    fn a_far_end_offering_nothing_greets_no_one() {
        let (address, far) = far_end(|stream| {
            Session::accept(stream, &Expecting::new(&Account::offering(&[]))).err()
        });
        let speaking = Speaking("secret");
        assert!(Client::connect(&address, &logon(&speaking), TIMEOUT).is_err());
        let far = far
            .join()
            .expect("the thread should not panic")
            .expect("it should be refused");
        assert!(far.message.contains("offers no plugin"), "{}", far.message);
    }

    /// A far end's TLS on a certificate made for the test, and the settings
    /// that trust it.
    fn guarding() -> (Arc<tls::ServerConfig>, tls::ClientSettings) {
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a certificate should be there");
        let served = tls::server_config(
            signed.cert.pem().as_bytes(),
            signed.signing_key.serialize_pem().as_bytes(),
        )
        .expect("the server's configuration should be made");
        let served = Arc::new(served);
        let trust = tls::trusting(signed.cert.pem().as_bytes()).expect("the trust should be set");
        let guard = tls::ClientSettings::trusting(Arc::new(trust)).named("localhost");
        (served, guard)
    }

    #[test]
    fn a_guarded_login_is_upgraded_in_place_and_a_server_without_tls_is_refused() {
        let (served, guard) = guarding();
        let (address, far) = far_end(move |stream| {
            let account = Account::offering(&[CLEAR]);
            let expecting = Expecting::new(&account).guarded(served);
            let session = Session::accept(stream, &expecting).expect("the login should succeed");
            assert!(session.guarded());
            let rows: [&[Option<&str>]; 1] = [&[Some("1")]];
            session
                .with_table(&["n"], &rows)
                .serve()
                .expect("it should be served")
        });
        let speaking = Speaking("secret");
        let guarded = Logon {
            guard: Some(&guard),
            ..logon(&speaking)
        };
        let mut client =
            Client::connect(&address, &guarded, TIMEOUT).expect("it should be guarded");
        assert!(client.guarded());
        let rows = client
            .query("SELECT 1")
            .expect("the rows should arrive")
            .rows;
        assert_eq!(rows, [[Some("1".to_string())]]);
        client.close().expect("the quit should be sent");
        assert_eq!(far.join().expect("the thread should not panic").len(), 1);

        let (address, far) = far_end(|stream| clear(stream).err());
        let refused = Client::connect(&address, &guarded, TIMEOUT)
            .expect_err("a server without TLS should be refused");
        assert!(
            refused.message.contains("offers no TLS"),
            "{}",
            refused.message
        );
        drop(far);
    }

    /// A client's SSL request and the start of its TLS handshake reach the
    /// far end in one piece, as a network that joins two writes has it: a
    /// relay holds the first until it has the second.
    #[test]
    fn a_handshake_that_arrives_with_the_ssl_request_is_read_by_tls() {
        let (served, guard) = guarding();
        let (address, far) = far_end(move |stream| {
            let account = Account::offering(&[CLEAR]);
            let expecting = Expecting::new(&account).guarded(served);
            Session::accept(stream, &expecting).map(|session| session.guarded())
        });
        let (relay, relaying) = far_end(move |near| {
            let far = TcpStream::connect(&address).expect("the far end should be reached");
            let copied = |from: &TcpStream, to: &TcpStream| {
                let mut from = from.try_clone().expect("a clone should be made");
                let mut to = to.try_clone().expect("a clone should be made");
                std::thread::spawn(move || std::io::copy(&mut from, &mut to))
            };
            let answers = copied(&far, &near);
            // The SSL request, a packet of 32 bytes after its header, and
            // the first TLS record, its length in its header's last two
            // bytes.
            let mut joined = vec![0; 36 + 5];
            (&near)
                .read_exact(&mut joined)
                .expect("the request and a record's header should arrive");
            let length = usize::from(u16::from_be_bytes([joined[39], joined[40]]));
            let record = joined.len();
            joined.resize(record + length, 0);
            (&near)
                .read_exact(&mut joined[record..])
                .expect("the record should arrive");
            (&far).write_all(&joined).expect("both should be sent");
            (answers, copied(&near, &far))
        });
        let speaking = Speaking("secret");
        let guarded = Logon {
            guard: Some(&guard),
            ..logon(&speaking)
        };
        let client = Client::connect(&relay, &guarded, TIMEOUT);
        let session = far.join().expect("the thread should not panic");
        assert!(session.expect("the handshake should be read whole"));
        assert!(client.expect("the login should succeed").guarded());
        drop(relaying.join().expect("the thread should not panic"));
    }
}
