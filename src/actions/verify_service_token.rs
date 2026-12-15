use std::sync::Arc;

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::jose::Json;
use crypto_for_rust_laravel::signature::Algorithm;
use crypto_for_rust_laravel::signature::keys::HmacSecret;

use package_toolkit_for_rust_laravel::config::Secret;

use crate::actions::issue_service_token::{hmac, shared_secret};
use crate::claims::Claims;
use crate::config::ServiceSettings;
use crate::error::{ClaimMismatch, JwtError, MalformedToken, ServiceAuthMisconfigured};
use crate::jose::{Decoder, Key, MAX_ENCODED_BYTES};

/// Verifies an inbound HS256 service token addressed to this service.
#[derive(Debug, Clone)]
pub struct VerifyServiceToken {
    settings: Arc<ServiceSettings>,
    leeway: i64,
    unknown_issuer_secret: Arc<Secret>,
}

impl VerifyServiceToken {
    pub(crate) fn new(settings: Arc<ServiceSettings>, leeway: i64, unknown_issuer_secret: Arc<Secret>) -> Self {
        Self {
            settings,
            leeway,
            unknown_issuer_secret,
        }
    }

    /// The token's claims.
    ///
    /// In per-issuer mode the secret is picked by the unverified `iss`; an issuer missing from
    /// the map still costs one full HMAC verification (with a random key) and fails as a bad
    /// signature, so configured issuers can't be told apart by timing or error. Then `scope`
    /// must be `service`, `aud` this service, `iss` present and allow-listed.
    ///
    /// Fails with `ServiceAuthMisconfigured` when the service has no name or no usable secret,
    /// and with the token's rejection otherwise.
    pub fn execute(&self, token: &str) -> Result<Claims, JwtError> {
        let settings = &self.settings;
        if settings.name.is_empty() {
            return Err(JwtError::ServiceAuthMisconfigured(
                ServiceAuthMisconfigured::MissingServiceName,
            ));
        }
        if token.len() > MAX_ENCODED_BYTES {
            return Err(JwtError::MalformedToken(MalformedToken::TooLong));
        }
        let issuer_secret = self.issuer_secret(token)?;
        // An unknown issuer's random key goes through the same `hmac()` check a known issuer's
        // secret does (PHP: `hmac($this->unknownIssuerSecret)`), so the two paths cost the same.
        let unknown;
        let key = match issuer_secret.as_ref() {
            Some(secret) => secret,
            None => {
                unknown = hmac(self.unknown_issuer_secret.expose())?;
                &unknown
            }
        };
        let claims = Decoder.decode(
            token,
            Key::Hmac(key),
            Algorithm::HS256,
            self.leeway.max(0).unsigned_abs(),
        )?;
        if issuer_secret.is_none() {
            return Err(JwtError::InvalidSignature(Algorithm::HS256));
        }
        if claims.get_str("scope") != Some("service") {
            return Err(JwtError::ClaimMismatch(ClaimMismatch::ServiceScope));
        }
        if claims.get_str("aud") != Some(settings.name.as_str()) {
            return Err(JwtError::ClaimMismatch(ClaimMismatch::ServiceAudience));
        }
        let issuer = claims
            .get_str("iss")
            .filter(|issuer| !issuer.is_empty())
            .ok_or(JwtError::ClaimMismatch(ClaimMismatch::ServiceIssuerMissing))?;
        if !settings.issuers.is_empty() && !settings.issuers.iter().any(|allowed| allowed == issuer) {
            return Err(JwtError::ClaimMismatch(ClaimMismatch::ServiceIssuerNotAllowed));
        }
        Ok(claims)
    }

    /// The shared secret, or the token's issuer's secret (`None` for an unknown issuer).
    fn issuer_secret(&self, token: &str) -> Result<Option<HmacSecret>, JwtError> {
        if self.settings.secrets.is_empty() {
            return shared_secret(&self.settings).map(Some);
        }
        let issuer = unverified_issuer(token)?;
        self.settings
            .secrets
            .iter()
            .find(|(known, _)| *known == issuer)
            .map(|(_, secret)| hmac(secret.expose()))
            .transpose()
    }
}

/// The `iss` of the not-yet-verified payload, read only to pick the per-issuer secret.
fn unverified_issuer(token: &str) -> Result<String, JwtError> {
    let mut parts = token.split('.');
    let (Some(_), Some(payload), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(JwtError::MalformedToken(MalformedToken::Segments));
    };
    let bytes = base64url::decode(payload).map_err(|_| JwtError::MalformedToken(MalformedToken::PayloadEncoding))?;
    let payload = std::str::from_utf8(&bytes)
        .ok()
        .and_then(Json::parse)
        .ok_or(JwtError::MalformedToken(MalformedToken::PayloadJson))?;
    payload
        .as_object()
        .and_then(|object| object.get("iss"))
        .and_then(Json::as_str)
        .filter(|issuer| !issuer.is_empty())
        .map(str::to_owned)
        .ok_or(JwtError::ClaimMismatch(ClaimMismatch::ServiceIssuerMissing))
}
