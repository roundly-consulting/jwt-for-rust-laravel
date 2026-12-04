use std::sync::Arc;

use crypto_for_rust_laravel::signature::Algorithm;

use crate::claims::Claims;
use crate::error::{ClaimMismatch, JwtError, JwtMisconfigured};
use crate::jose::{Decoder, Key};
use crate::keys::KeyRepository;

/// Verifies an RS256 user token: signature, expiry, and the pinned `iss` and `aud`.
#[derive(Debug, Clone)]
pub struct VerifyUserToken {
    keys: Arc<KeyRepository>,
    issuer: Option<String>,
    audience: Option<String>,
    leeway: i64,
}

impl VerifyUserToken {
    /// A verifier pinning `issuer` and, by default, `audience`, with `leeway` seconds of grace.
    pub fn new(keys: Arc<KeyRepository>, issuer: Option<String>, audience: Option<String>, leeway: i64) -> Self {
        Self {
            keys,
            issuer,
            audience,
            leeway,
        }
    }

    /// The token's claims, `audience` pinned instead of the configured one when given.
    ///
    /// Fails with `JwtMisconfigured` when no issuer or audience is configured (or an empty
    /// audience is given), `KeyLoadFailed` when the public key can't be loaded, and with the
    /// token's rejection otherwise.
    pub async fn execute(&self, token: &str, audience: Option<&str>) -> Result<Claims, JwtError> {
        let issuer = self
            .issuer
            .as_deref()
            .ok_or(JwtError::JwtMisconfigured(JwtMisconfigured::MissingIssuer))?;
        let configured = self
            .audience
            .as_deref()
            .ok_or(JwtError::JwtMisconfigured(JwtMisconfigured::MissingAudience))?;
        if audience == Some("") {
            return Err(JwtError::JwtMisconfigured(JwtMisconfigured::MissingAudience));
        }
        let key = self.keys.public_key().await?;
        let claims = Decoder.decode(
            token,
            Key::Rsa(key),
            Algorithm::RS256,
            self.leeway.max(0).unsigned_abs(),
        )?;
        if claims.require("iss")?.as_str() != Some(issuer) {
            return Err(JwtError::ClaimMismatch(ClaimMismatch::Issuer));
        }
        if claims.require("aud")?.as_str() != Some(audience.unwrap_or(configured)) {
            return Err(JwtError::ClaimMismatch(ClaimMismatch::Audience));
        }
        Ok(claims)
    }
}
