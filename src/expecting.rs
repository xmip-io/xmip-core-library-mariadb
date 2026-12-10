//! What a far end admits by: the plugins that check a login, whether TLS is
//! offered, and the plugin the greeting names.

use std::sync::Arc;

use crate::authentication::Verification;

/// What a far end admits by, and how it greets.
#[derive(Clone)]
pub struct Expecting<'a> {
    pub(crate) verification: &'a dyn Verification,
    /// TLS offered to a client that asks for it; none where `None`.
    pub(crate) guard: Option<Arc<tls::ServerConfig>>,
    /// The plugin the greeting names; the first offered where `None`.
    pub(crate) greeting: Option<&'a str>,
}

impl core::fmt::Debug for Expecting<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Expecting")
            .field("plugins", &self.verification.plugins())
            .field("guarded", &self.guard.is_some())
            .field("greeting", &self.greeting)
            .finish_non_exhaustive()
    }
}

impl<'a> Expecting<'a> {
    /// A login checked by `verification`, in the clear.
    #[must_use]
    pub const fn new(verification: &'a dyn Verification) -> Self {
        Self {
            verification,
            guard: None,
            greeting: None,
        }
    }

    /// TLS offered with `config`, to a client that asks for it.
    #[must_use]
    pub fn guarded(mut self, config: Arc<tls::ServerConfig>) -> Self {
        self.guard = Some(config);
        self
    }

    /// The greeting names `plugin`, and a client that answers in it where
    /// it is not offered is switched to the first that is — as a server
    /// greets in its default and switches an account that has another.
    #[must_use]
    pub const fn greeting_in(mut self, plugin: &'a str) -> Self {
        self.greeting = Some(plugin);
        self
    }
}
