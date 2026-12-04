use std::time::Duration;

use crate::actions::MintUserToken;
use crate::data::{AccessTokenRequest, IssuedToken, MintRequest, Scope};
use crate::error::JwtError;

/// Mints an access token (`scope=access`) from an [`AccessTokenRequest`], with its audience and
/// TTL or the configured ones.
#[derive(Debug, Clone)]
pub struct MintAccessToken {
    mint: MintUserToken,
    ttl: i64,
}

impl MintAccessToken {
    /// A minter with the configured `JWT_TTL` (seconds).
    pub fn new(mint: MintUserToken, ttl: i64) -> Self {
        Self { mint, ttl }
    }

    /// Mints the token.
    ///
    /// Fails with `InvalidArgumentException` (`JwtError::InvalidRequest`) when the request was
    /// built with an invalid value, and as [`MintUserToken::execute`] does.
    pub async fn execute(&self, request: AccessTokenRequest) -> Result<IssuedToken, JwtError> {
        if let Some(invalid) = request.invalid() {
            return Err(JwtError::InvalidRequest(invalid));
        }
        let ttl = request.ttl.unwrap_or(self.ttl);
        let mut mint = MintRequest::new(
            request.subject.clone(),
            Scope::Access,
            Duration::from_secs(ttl.max(0).unsigned_abs()),
        )
        .claims(request.to_claims());
        mint.audience = request.audience;
        self.mint.execute(mint).await
    }
}
