use std::time::Duration;

use crypto_for_rust_laravel::jose::JsonObject;

use crate::actions::MintUserToken;
use crate::data::{IssuedToken, MintRequest, Scope};
use crate::error::JwtError;

/// Mints a second-factor challenge token (`scope=2fa_pending`) living `JWT_CHALLENGE_TTL`.
#[derive(Debug, Clone)]
pub struct MintChallengeToken {
    mint: MintUserToken,
    ttl: i64,
}

impl MintChallengeToken {
    /// A minter with the configured `JWT_CHALLENGE_TTL` (seconds).
    pub fn new(mint: MintUserToken, ttl: i64) -> Self {
        Self { mint, ttl }
    }

    /// Mints the token.
    ///
    /// Fails as [`MintUserToken::execute`] does.
    pub async fn execute(&self, subject: &str, claims: JsonObject) -> Result<IssuedToken, JwtError> {
        let ttl = Duration::from_secs(self.ttl.max(0).unsigned_abs());
        self.mint
            .execute(MintRequest::new(subject, Scope::TwoFaPending, ttl).claims(claims))
            .await
    }
}
