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

use crate::result::{Reply, encode_column, encode_column_count, encode_reply, encode_row};
use crate::wire::{Command, decode_command, frame, read_packet};
use crate::{Result, classify};

mod login;

/// What this far end says it is.
pub const SERVER_VERSION: &str = "8.4.0-xmip";
/// `SERVER_STATUS_AUTOCOMMIT`, the one status a session reports.
const AUTOCOMMIT: u16 = 2;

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
                let (answer, event) = self.answer(&sql);
                let mut sequence = seen.wrapping_add(1);
                self.write_answer(&mut sequence, &answer)?;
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

    fn answer(&mut self, sql: &str) -> (Answer, Event) {
        if let Some(answer) = self.answering.as_mut().and_then(|f| f(sql)) {
            return (answer, Event::Executed(sql.to_string()));
        }
        match Verb::of_statement(sql) {
            Some(Verb::Select) => (
                Answer::Rows {
                    columns: self.columns.clone(),
                    rows: self.rows.clone(),
                },
                Event::Selected(sql.to_string()),
            ),
            Some(Verb::Insert) => match MARIADB.parse_insert_literal(sql) {
                Some((table, column, literal)) => (
                    Answer::Complete(1),
                    Event::Inserted(Insert {
                        table,
                        column,
                        literal,
                    }),
                ),
                None => (
                    Answer::Error {
                        code: 1064,
                        state: "42000".to_string(),
                        message: "only INSERT INTO t (c) VALUES (...) is served here".to_string(),
                    },
                    Event::Executed(sql.to_string()),
                ),
            },
            _ => (Answer::Complete(0), Event::Executed(sql.to_string())),
        }
    }

    fn write_answer(&mut self, sequence: &mut u8, answer: &Answer) -> Result<()> {
        match answer {
            Answer::Rows { columns, rows } => {
                let mut out = frame(sequence, &encode_column_count(columns.len()));
                for column in columns {
                    out.extend(frame(sequence, &encode_column(column)));
                }
                out.extend(frame(sequence, &encode_reply(&eof())));
                for row in rows {
                    out.extend(frame(sequence, &encode_row(row)));
                }
                out.extend(frame(sequence, &encode_reply(&eof())));
                self.write_all(&out)
            }
            Answer::Complete(affected) => self.write(sequence, &encode_reply(&ok(*affected))),
            Answer::Error {
                code,
                state,
                message,
            } => self.write(
                sequence,
                &encode_reply(&Reply::Err {
                    code: *code,
                    state: state.clone(),
                    message: message.clone(),
                }),
            ),
        }
    }

    fn write(&mut self, sequence: &mut u8, payload: &[u8]) -> Result<()> {
        self.write_all(&frame(sequence, payload))
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer
            .write_all(bytes)
            .map_err(|e| classify("writing a packet", &e))?;
        self.writer
            .flush()
            .map_err(|e| classify("flushing a packet", &e))
    }
}

const fn ok(affected_rows: u64) -> Reply {
    Reply::Ok {
        affected_rows,
        last_insert_id: 0,
        status: AUTOCOMMIT,
        warnings: 0,
    }
}

const fn eof() -> Reply {
    Reply::Eof {
        warnings: 0,
        status: AUTOCOMMIT,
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
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(TIMEOUT).expect("timeout");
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
                .expect("login")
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
            session.serve().expect("served")
        });
        let speaking = Speaking("secret");
        let mut client = Client::connect(&address, &logon(&speaking), TIMEOUT).expect("logged in");
        assert_eq!(client.server_version(), SERVER_VERSION);
        let rows = client.query("SELECT id, payload FROM inbox").expect("rows");
        assert_eq!(rows.columns, ["id", "payload"]);
        assert_eq!(rows.rows, [[Some("41".to_string()), None]]);
        let inserted = client.execute("INSERT INTO inbox (payload) VALUES (X'6869')");
        assert_eq!(inserted.expect("one row"), 1);
        let deadlock = client.execute("DELETE FROM inbox").expect_err("refused");
        assert!(
            deadlock.io.is_some(),
            "a deadlock is tried again: {deadlock:?}"
        );
        client.close().expect("quit");
        let events = far.join().expect("thread");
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
    fn a_wrong_password_is_refused_on_both_ends_saying_why_on_the_far_one() {
        let (address, far) = far_end(|stream| clear(stream).err());
        let speaking = Speaking("wrong");
        let refused = Client::connect(&address, &logon(&speaking), TIMEOUT)
            .err()
            .expect("refused");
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
        let far = far.join().expect("thread").expect("refused");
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
        let client = Client::connect(&address, &logon(&speaking), TIMEOUT).expect("in");
        client.close().expect("quit");
        let served = far.join().expect("thread").expect("logged in");
        assert_eq!(served.expect("served"), [] as [Event; 0]);

        let (address, far) = far_end(|stream| {
            Session::accept(stream, &Expecting::new(&Account::offering(&[TWICE]))).err()
        });
        let clear_only = ClearOnly("secret");
        let refused = Client::connect(&address, &logon(&clear_only), TIMEOUT)
            .err()
            .expect("not spoken");
        let said = "asks for xmip_test_twice, and this client speaks xmip_test_clear";
        assert!(refused.message.contains(said), "{}", refused.message);
        assert!(far.join().expect("thread").is_some());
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
        let client = Client::connect(&address, &logon(&crate::NoSecret), TIMEOUT).expect("in");
        client.close().expect("quit");
        let served = far.join().expect("thread").expect("logged in");
        assert_eq!(served.expect("served"), [] as [Event; 0]);

        let (address, far) = far_end(|stream| clear(stream).err());
        let refused = Client::connect(&address, &logon(&crate::NoSecret), TIMEOUT)
            .err()
            .expect("refused");
        assert!(refused.message.contains("1045"), "{}", refused.message);
        let far = far.join().expect("thread").expect("refused");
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
        let far = far.join().expect("thread").expect("refused");
        assert!(far.message.contains("offers no plugin"), "{}", far.message);
    }

    #[test]
    fn a_guarded_login_is_upgraded_in_place_and_a_server_without_tls_is_refused() {
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a certificate");
        let served = tls::server_config(
            signed.cert.pem().as_bytes(),
            signed.signing_key.serialize_pem().as_bytes(),
        )
        .expect("server config");
        let served = Arc::new(served);
        let trust = tls::trusting(signed.cert.pem().as_bytes()).expect("trust");
        let guard = tls::ClientSettings::trusting(Arc::new(trust)).named("localhost");
        let (address, far) = far_end(move |stream| {
            let account = Account::offering(&[CLEAR]);
            let expecting = Expecting::new(&account).guarded(served);
            let session = Session::accept(stream, &expecting).expect("login");
            assert!(session.guarded());
            let rows: [&[Option<&str>]; 1] = [&[Some("1")]];
            session.with_table(&["n"], &rows).serve().expect("served")
        });
        let speaking = Speaking("secret");
        let guarded = Logon {
            guard: Some(&guard),
            ..logon(&speaking)
        };
        let mut client = Client::connect(&address, &guarded, TIMEOUT).expect("guarded");
        assert!(client.guarded());
        let rows = client.query("SELECT 1").expect("rows").rows;
        assert_eq!(rows, [[Some("1".to_string())]]);
        client.close().expect("quit");
        assert_eq!(far.join().expect("thread").len(), 1);

        let (address, far) = far_end(|stream| clear(stream).err());
        let refused = Client::connect(&address, &guarded, TIMEOUT)
            .err()
            .expect("no TLS");
        assert!(
            refused.message.contains("offers no TLS"),
            "{}",
            refused.message
        );
        drop(far);
    }
}
