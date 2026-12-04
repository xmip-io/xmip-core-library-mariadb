# xmip-core-library-mariadb

The MariaDB client/server protocol for Xmip, one copy, both halves: what a
client and a server send, read and written; a client that logs in, queries and
executes in the text protocol; and the far end the tests and the System Tests
serve. What a row means to Xmip stays with the transport and the archive target.

| Item | What it is |
| --- | --- |
| `wire` | The framing — a three-byte length, a sequence byte, a payload split at 16 MiB less one — and the protocol's own fields on codec's `Cursor` and beside its writer: the length-encoded integer and string, the NUL-ended string; `COM_QUERY` and `COM_QUIT` |
| `handshake` | The protocol-41 login: `HandshakeV10`, the SSL request, `HandshakeResponse41`, the authentication switch, and `DEFAULT_PLUGIN`, the plugin a greeting or response that names none is in |
| `result` | OK, ERR and EOF, and the text result set: a column count, one definition a column, one row a row |
| `authentication` | A login plugin as each end sees it, its answers computed by none of this library: `Authentication` begins an `Answering` in the plugin a server names, which answers the nonce and each `0x01` packet; `Verification` begins a `Checking` for the plugin a client answered in, the user it named and the nonce it was given, whose `Checked` says more is asked, the client admitted (with what goes back last) or refused |
| `Client` | Connects inside one deadline (`net::connect`), the port 3306 where the address names none; upgrades to TLS after the SSL request where its `Logon` carries the estate's `tls::ClientSettings`, the trust store and the name the server is checked by (until 2026-11-13 this library's own `Guard`); logs in with the plugins its `Logon` names, switching where the server asks; `query`, `execute`, `close`; and `dialect`, the SQL the session reads now — `sql::MARIADB`, or `sql::MARIADB_NO_BACKSLASH_ESCAPES` where the status flags of the greeting or the last OK carry `NO_BACKSLASH_ESCAPES` (`0x0200`) |
| `Session` | The far end: a greeting with a fresh nonce in the plugin its verification offers first, a switch to it where the client answered in one not offered, TLS where it was given a configuration and the client asks, error 1045 to a client refused, saying why in the far end's own error alone; then any SELECT answered from one table, an INSERT of one literal reported as an `Insert`, anything else completed |

**TLS is the estate's** (`xmip-core-library-tls`, ADR-0033): a guarded login
sends the SSL request after the greeting and hands the socket to TLS in place;
a server that offers no TLS is refused rather than spoken to in the clear.

**A refusal is `net::NetError`**, as every library's is. An error the server
answered is retryable where its code or SQLSTATE class says the trouble is the
connection, the server's load, a lock or a deadlock (`sql_error`); an access
denied, a missing table, a syntax error are not.

**A plugin is a mechanism, in its own module** (the owner, 2026-12-04: *Each
authentication should be in its module aka repo*):
`xmip-core-authenticate-mysql-native-password` and
`xmip-core-authenticate-caching-sha2-password`, both ends of each. A transport
adapts what its build links into the two seams; this library depends on no
mechanism, and its tests drive the exchange with plugins of their own. Until
2026-12-04 the native password sat here and `caching_sha2_password` in the
MySQL transport.

Who uses it: `xmip-core-transport-mariadb`, `xmip-core-transport-mysql` and
`xmip-core-archive-mariadb`. Named for MariaDB because MariaDB is also a Xmip
Storage server, and what Storage reaches carries no other vendor's name. Until
2026-10-14 all of it sat in the MariaDB transport, and the archive target
reached it through that.

`architecture.toml` carries the maturity.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`IlleNilsson/.github@v1`.
