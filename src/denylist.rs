//! The `jti` denylist: revoked tokens, kept until they could no longer verify anyway.

use std::collections::HashMap;
use std::sync::Mutex;

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;

use crate::data::IssuedToken;
use crate::error::JwtError;
use crate::events::TokenDenied;

/// Where revoked token ids live. Swap it by registering another `Arc<dyn Denylist>`.
#[async_trait]
pub trait Denylist: Send + Sync {
    /// Whether `jti` is denied.
    async fn has(&self, jti: &str) -> Result<bool, JwtError>;

    /// Denies `jti` until `until` (typically its `exp`), and for as long past it as the
    /// verifier's leeway still accepts the token.
    async fn deny(&self, jti: &str, until: Timestamp) -> Result<(), JwtError>;

    /// Denies a freshly issued token until its own expiry (one-call logout).
    async fn deny_token(&self, token: &IssuedToken) -> Result<(), JwtError> {
        self.deny(&token.jti, token.expires_at).await
    }

    /// Whether this is the package's own [`CacheDenylist`], which the fake replaces with an
    /// in-memory one (a host's own denylist is kept, as PHP's `useInMemoryDenylist` does).
    #[doc(hidden)]
    fn is_package_cache(&self) -> bool {
        false
    }
}

/// The denylist on a cache store: `prefix + jti`, kept until `until + leeway`.
#[derive(Debug, Clone)]
pub struct CacheDenylist {
    store: Option<String>,
    prefix: String,
    leeway: i64,
}

impl CacheDenylist {
    /// A denylist on `store` (the default store when `None`), keyed `prefix + jti`.
    pub fn new(store: Option<String>, prefix: impl Into<String>, leeway: i64) -> Self {
        Self {
            store,
            prefix: prefix.into(),
            leeway,
        }
    }

    fn repository(&self) -> Result<laravel::cache::Repository, JwtError> {
        Ok(match &self.store {
            Some(store) => laravel::cache::store(store)?,
            None => laravel::cache::manager().default_store()?,
        })
    }
}

#[async_trait]
impl Denylist for CacheDenylist {
    fn is_package_cache(&self) -> bool {
        true
    }

    async fn has(&self, jti: &str) -> Result<bool, JwtError> {
        Ok(self.repository()?.has(&format!("{}{jti}", self.prefix)).await?)
    }

    async fn deny(&self, jti: &str, until: Timestamp) -> Result<(), JwtError> {
        let seconds = remaining(until, self.leeway);
        // A token past `exp + leeway` can no longer verify: nothing to keep.
        if seconds <= 0 {
            return Ok(());
        }
        self.repository()?
            .put(
                &format!("{}{jti}", self.prefix),
                true,
                std::time::Duration::from_secs(seconds.unsigned_abs()),
            )
            .await?;
        TokenDenied {
            jti: jti.to_owned(),
            until,
        }
        .dispatch()
        .await?;
        Ok(())
    }
}

/// An in-memory denylist, for tests: what the fake uses instead of a cache store.
#[derive(Debug, Default)]
pub struct InMemoryDenylist {
    denied: Mutex<HashMap<String, i64>>,
    leeway: i64,
}

impl InMemoryDenylist {
    /// An empty denylist honouring `leeway` seconds past each `until`.
    pub fn new(leeway: i64) -> Self {
        Self {
            denied: Mutex::new(HashMap::new()),
            leeway,
        }
    }
}

#[async_trait]
impl Denylist for InMemoryDenylist {
    async fn has(&self, jti: &str) -> Result<bool, JwtError> {
        let now = crate::support::now().as_second();
        Ok(self
            .denied
            .lock()
            .is_ok_and(|denied| denied.get(jti).is_some_and(|expires| *expires > now)))
    }

    async fn deny(&self, jti: &str, until: Timestamp) -> Result<(), JwtError> {
        let seconds = remaining(until, self.leeway);
        if seconds <= 0 {
            return Ok(());
        }
        let expires = crate::support::now().as_second().saturating_add(seconds);
        if let Ok(mut denied) = self.denied.lock() {
            denied.insert(jti.to_owned(), expires);
        }
        if laravel::context::Context::current().is_some() {
            TokenDenied {
                jti: jti.to_owned(),
                until,
            }
            .dispatch()
            .await?;
        }
        Ok(())
    }
}

/// Seconds from now until `until + max(0, leeway)`.
fn remaining(until: Timestamp, leeway: i64) -> i64 {
    until
        .as_second()
        .saturating_add(leeway.max(0))
        .saturating_sub(crate::support::now().as_second())
}
