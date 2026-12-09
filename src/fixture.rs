//! Test plugins: the protocol's exchange driven with no mechanism's
//! computation, which lives in each mechanism's own module. `xmip_test_clear`
//! answers the nonce with the password as it is; `xmip_test_twice` does the
//! same, then the password and a `!` when the far end asks once more, and
//! its far end sends `welcome` last. Built for this crate's tests and,
//! through the `test-support` feature, for those of the crates a far end of
//! it serves; never in a production build (ADR-0044).

use crate::authentication::{Answering, Authentication, Checked, Checking, Verification};
use crate::{Result, protocol_error};

/// The plugin that answers with the password as it is.
pub const CLEAR: &str = "xmip_test_clear";
/// The plugin that answers, then answers once more when asked.
pub const TWICE: &str = "xmip_test_twice";

/// A client presenting this password in both test plugins, `CLEAR` first.
pub struct Speaking(pub &'static str);

/// Not the password.
impl core::fmt::Debug for Speaking {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Speaking").finish_non_exhaustive()
    }
}

/// Not the password.
impl core::fmt::Debug for ClearOnly {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("ClearOnly").finish_non_exhaustive()
    }
}

/// Not the password.
impl core::fmt::Debug for Account {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Account")
            .field("user", &self.user)
            .field("offered", &self.offered)
            .finish_non_exhaustive()
    }
}

impl Authentication for Speaking {
    fn plugins(&self) -> Vec<&str> {
        vec![CLEAR, TWICE]
    }

    fn begin(&self, plugin: &str, _guarded: bool) -> Option<Result<Box<dyn Answering>>> {
        let answering: Box<dyn Answering> = match plugin {
            CLEAR => Box::new(Plain(Some(self.0))),
            TWICE => Box::new(Again {
                password: self.0,
                answered: false,
            }),
            _ => return None,
        };
        Some(Ok(answering))
    }
}

/// A client speaking `CLEAR` alone.
pub struct ClearOnly(pub &'static str);

impl Authentication for ClearOnly {
    fn plugins(&self) -> Vec<&str> {
        vec![CLEAR]
    }

    fn begin(&self, plugin: &str, guarded: bool) -> Option<Result<Box<dyn Answering>>> {
        (plugin == CLEAR)
            .then(|| Speaking(self.0).begin(plugin, guarded))
            .flatten()
    }
}

/// `CLEAR`'s one answer.
struct Plain(Option<&'static str>);

impl Answering for Plain {
    fn answer(&mut self, _: &[u8]) -> Result<Option<Vec<u8>>> {
        let password = self.0.take().ok_or_else(|| {
            protocol_error(format!("the server asks for more than {CLEAR} gives"))
        })?;
        Ok(Some(password.as_bytes().to_vec()))
    }
}

/// `TWICE`'s answers: the password, then the password and a `!` when the
/// far end asks once more.
struct Again {
    password: &'static str,
    answered: bool,
}

impl Answering for Again {
    fn answer(&mut self, said: &[u8]) -> Result<Option<Vec<u8>>> {
        if !self.answered {
            self.answered = true;
            return Ok(Some(self.password.as_bytes().to_vec()));
        }
        let again = [self.password.as_bytes(), b"!"].concat();
        Ok((said == b"once more").then_some(again))
    }
}

/// The one account a test far end admits, in the test plugins `offered`,
/// the first greeted in.
pub struct Account {
    pub user: &'static str,
    pub password: &'static str,
    pub offered: &'static [&'static str],
}

impl Account {
    /// `xmip` with `secret`, in `offered`.
    #[must_use]
    pub const fn offering(offered: &'static [&'static str]) -> Self {
        Self {
            user: "xmip",
            password: "secret",
            offered,
        }
    }
}

impl Verification for Account {
    fn plugins(&self) -> Vec<String> {
        self.offered.iter().map(ToString::to_string).collect()
    }

    fn begin(&self, plugin: &str, user: &str, _: &[u8], _: bool) -> Option<Box<dyn Checking>> {
        let twice = match plugin {
            CLEAR => false,
            TWICE => true,
            _ => return None,
        };
        self.offered
            .contains(&plugin)
            .then(|| -> Box<dyn Checking> {
                Box::new(Checks {
                    user: user.to_string(),
                    known: user == self.user,
                    password: self.password,
                    twice,
                    asked: false,
                })
            })
    }
}

/// One test login, the far end's end.
struct Checks {
    user: String,
    known: bool,
    password: &'static str,
    twice: bool,
    asked: bool,
}

impl Checking for Checks {
    fn check(&mut self, said: &[u8]) -> Checked {
        let proof = if self.asked {
            format!("{}!", self.password)
        } else {
            self.password.to_string()
        };
        if !self.known || said != proof.as_bytes() {
            return Checked::Refused(format!("the test plugin refuses '{}'", self.user));
        }
        if self.twice && !self.asked {
            self.asked = true;
            return Checked::More(b"once more".to_vec());
        }
        let last = if self.twice {
            b"welcome".to_vec()
        } else {
            Vec::new()
        };
        Checked::Admitted {
            user: self.user.clone(),
            last,
        }
    }
}
