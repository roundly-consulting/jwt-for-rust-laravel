use std::time::Duration;

use crypto_for_rust_laravel::jose::{Json, JsonObject};

use crate::actions::MintUserToken;
use crate::data::{IssuedToken, MintRequest, Scope};
use crate::error::JwtError;

/// Mints an email-verification token (`scope=email_verify`) carrying the address, living
/// `JWT_VERIFY_TTL`.
#[derive(Debug, Clone)]
pub struct MintEmailVerifyToken {
    mint: MintUserToken,
    ttl: i64,
}

impl MintEmailVerifyToken {
    /// A minter with the configured `JWT_VERIFY_TTL` (seconds).
    pub fn new(mint: MintUserToken, ttl: i64) -> Self {
        Self { mint, ttl }
    }

    /// Mints the token.
    ///
    /// Fails as [`MintUserToken::execute`] does.
    pub async fn execute(&self, subject: &str, email: &str) -> Result<IssuedToken, JwtError> {
        let mut claims = JsonObject::new();
        claims.insert("email", Json::from(email));
        let ttl = Duration::from_secs(self.ttl.max(0).unsigned_abs());
        self.mint
            .execute(MintRequest::new(subject, Scope::EmailVerify, ttl).claims(claims))
            .await
    }
}
