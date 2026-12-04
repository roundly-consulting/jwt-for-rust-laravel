use std::sync::Arc;

use crypto_for_rust_laravel::jose::Json;
use crypto_for_rust_laravel::signature::Algorithm;
use laravel::time::Timestamp;

use crate::data::{IssuedToken, MintRequest};
use crate::error::{InvalidRequest, JwtError, JwtMisconfigured};
use crate::events::UserTokenIssued;
use crate::jose::{Encoder, Key};
use crate::keys::KeyRepository;

/// Mints an RS256 user token of any scope. The registered claims (`iss`, `aud`, `sub`, `iat`,
/// `nbf`, `exp`, `jti`, `scope`) are written last, so an extra claim can't move them.
#[derive(Debug, Clone)]
pub struct MintUserToken {
    keys: Arc<KeyRepository>,
    issuer: Option<String>,
    audience: Option<String>,
}

impl MintUserToken {
    /// A minter signing with `keys` for `issuer`, defaulting to `audience`.
    pub fn new(keys: Arc<KeyRepository>, issuer: Option<String>, audience: Option<String>) -> Self {
        Self { keys, issuer, audience }
    }

    /// Mints the token and dispatches `UserTokenIssued`.
    ///
    /// Fails with `JwtMisconfigured` when no issuer or audience is configured (or an empty
    /// audience is given), and with `KeyLoadFailed` when the private key can't be loaded.
    pub async fn execute(&self, request: MintRequest) -> Result<IssuedToken, JwtError> {
        let issuer = self
            .issuer
            .as_deref()
            .ok_or(JwtError::JwtMisconfigured(JwtMisconfigured::MissingIssuer))?;
        // The configured audience is required even when the request names its own, as in PHP.
        let configured = self
            .audience
            .as_deref()
            .ok_or(JwtError::JwtMisconfigured(JwtMisconfigured::MissingAudience))?;
        let audience = request.audience.as_deref().unwrap_or(configured);
        if audience.is_empty() {
            return Err(JwtError::JwtMisconfigured(JwtMisconfigured::MissingAudience));
        }

        let now = crate::support::now().as_second();
        let ttl = i64::try_from(request.ttl.as_secs()).map_err(|_| JwtError::InvalidRequest(InvalidRequest::Ttl))?;
        let exp = now
            .checked_add(ttl)
            .ok_or(JwtError::InvalidRequest(InvalidRequest::Ttl))?;
        let expires_at = Timestamp::from_second(exp).map_err(|_| JwtError::InvalidRequest(InvalidRequest::Ttl))?;
        let jti = crate::support::uuid()?;

        let mut claims = request.claims;
        claims.insert("iss", Json::from(issuer));
        claims.insert("aud", Json::from(audience));
        claims.insert("sub", Json::from(request.subject.as_str()));
        claims.insert("iat", Json::Int(now));
        claims.insert("nbf", Json::Int(now));
        claims.insert("exp", Json::Int(exp));
        claims.insert("jti", Json::from(jti.as_str()));
        claims.insert("scope", Json::from(request.scope.as_str()));

        let key = self.keys.private_key().await?;
        let token = Encoder.encode(&claims, Key::Rsa(key), Algorithm::RS256, self.keys.kid())?;

        if laravel::context::Context::current().is_some() {
            UserTokenIssued {
                subject: request.subject,
                scope: request.scope.as_str().to_owned(),
                jti: jti.clone(),
                expires_at,
            }
            .dispatch()
            .await?;
        }

        Ok(IssuedToken { token, expires_at, jti })
    }
}
