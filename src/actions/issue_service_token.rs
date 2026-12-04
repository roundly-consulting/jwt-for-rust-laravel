use std::sync::Arc;
use std::time::Duration;

use crypto_for_rust_laravel::jose::Json;
use crypto_for_rust_laravel::signature::Algorithm;
use crypto_for_rust_laravel::signature::keys::HmacSecret;
use laravel::time::Timestamp;

use crate::config::{ServiceSettings, php_trim};
use crate::data::{IssuedToken, ServiceTokenRequest};
use crate::error::{JwtError, ServiceAuthMisconfigured};
use crate::events::ServiceTokenIssued;
use crate::jose::{Encoder, Key, hmac_secret};

/// The longest `sub` a service token may carry, in bytes.
pub const MAX_SUBJECT_BYTES: usize = 255;

/// The claims a caller may never supply: statements the issuer makes about the token, or that
/// the platform makes about an identity.
pub(crate) const RESERVED: [&str; 12] = [
    "iss",
    "aud",
    "iat",
    "nbf",
    "exp",
    "jti",
    "scope",
    "sub",
    "permissions",
    "tv",
    "email",
    "email_verified",
];

/// Issues an HS256 machine-to-machine token (`scope=service`).
#[derive(Debug, Clone)]
pub struct IssueServiceToken {
    settings: Arc<ServiceSettings>,
}

impl IssueServiceToken {
    pub(crate) fn new(settings: Arc<ServiceSettings>) -> Self {
        Self { settings }
    }

    /// Issues the token and dispatches `ServiceTokenIssued`.
    ///
    /// Fails with `ServiceAuthMisconfigured` when no issuer, audience or usable secret is
    /// configured, the TTL or subject is invalid, or a registered claim is supplied (checked in
    /// the PHP twin's order).
    pub async fn execute(&self, request: ServiceTokenRequest) -> Result<IssuedToken, JwtError> {
        let settings = &self.settings;
        if settings.issuer.is_empty() {
            return Err(misconfigured(ServiceAuthMisconfigured::MissingIssuer));
        }
        let audience = request
            .audience
            .clone()
            .or_else(|| settings.audience.clone())
            .filter(|audience| !audience.is_empty())
            .ok_or_else(|| misconfigured(ServiceAuthMisconfigured::MissingAudience))?;
        let seconds = match request.ttl {
            None => settings.ttl,
            Some(ttl) => ttl_seconds(ttl, settings.max_ttl)?,
        };
        if let Some(subject) = &request.subject {
            assert_valid_subject(subject)?;
        }
        let secret = issuing_secret(settings)?;

        let now = crate::support::now().as_second();
        let exp = now.saturating_add(seconds);
        let expires_at = Timestamp::from_second(exp)
            .map_err(|_| misconfigured(ServiceAuthMisconfigured::InvalidTtl(settings.max_ttl)))?;
        let jti = crate::support::uuid()?;

        let reserved: Vec<String> = request
            .claims
            .keys()
            .filter(|name| RESERVED.contains(name))
            .map(str::to_owned)
            .collect();
        if !reserved.is_empty() {
            return Err(misconfigured(ServiceAuthMisconfigured::ReservedClaims(reserved)));
        }

        let mut claims = request.claims;
        if let Some(subject) = &request.subject {
            claims.insert("sub", Json::from(subject.as_str()));
        }
        claims.insert("iss", Json::from(settings.issuer.as_str()));
        claims.insert("aud", Json::from(audience.as_str()));
        claims.insert("iat", Json::Int(now));
        claims.insert("nbf", Json::Int(now));
        claims.insert("exp", Json::Int(exp));
        claims.insert("jti", Json::from(jti.as_str()));
        claims.insert("scope", Json::from("service"));

        let token = Encoder.encode(&claims, Key::Hmac(&secret), Algorithm::HS256, None)?;

        if laravel::context::Context::current().is_some() {
            ServiceTokenIssued {
                issuer: settings.issuer.clone(),
                audience: Some(audience),
                jti: jti.clone(),
                expires_at,
                subject: request.subject,
            }
            .dispatch()
            .await?;
        }

        Ok(IssuedToken { token, expires_at, jti })
    }
}

fn misconfigured(reason: ServiceAuthMisconfigured) -> JwtError {
    JwtError::ServiceAuthMisconfigured(reason)
}

/// A per-call lifetime: whole seconds from 1 to `max`.
fn ttl_seconds(ttl: Duration, max: i64) -> Result<i64, JwtError> {
    let seconds = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
    if ttl.subsec_nanos() != 0 || seconds < 1 || seconds > max {
        return Err(misconfigured(ServiceAuthMisconfigured::InvalidTtl(max)));
    }
    Ok(seconds)
}

/// A non-empty identifier of at most 255 bytes, without control characters or surrounding
/// whitespace. The value is never echoed.
fn assert_valid_subject(subject: &str) -> Result<(), JwtError> {
    let reason = if php_trim(subject).is_empty() {
        Some("it is empty")
    } else if subject.len() > MAX_SUBJECT_BYTES {
        Some("it is longer than 255 bytes")
    } else if subject.chars().any(char::is_control) {
        Some("it contains a control character")
    } else if php_trim(subject) != subject {
        Some("it has leading or trailing whitespace")
    } else {
        None
    };
    match reason {
        Some(reason) => Err(misconfigured(ServiceAuthMisconfigured::InvalidSubject(reason))),
        None => Ok(()),
    }
}

/// This service's own signing secret: its entry in the per-issuer map, or the shared secret.
fn issuing_secret(settings: &ServiceSettings) -> Result<HmacSecret, JwtError> {
    if !settings.secrets.is_empty() {
        let own = settings
            .secrets
            .iter()
            .find(|(issuer, _)| *issuer == settings.issuer)
            .ok_or_else(|| {
                misconfigured(ServiceAuthMisconfigured::OwnIssuerSecretMissing(
                    settings.issuer.clone(),
                ))
            })?;
        return hmac(own.1.expose());
    }
    shared_secret(settings)
}

pub(crate) fn shared_secret(settings: &ServiceSettings) -> Result<HmacSecret, JwtError> {
    let secret = settings
        .secret
        .as_ref()
        .filter(|secret| !secret.is_empty())
        .ok_or_else(|| misconfigured(ServiceAuthMisconfigured::MissingSecret))?;
    hmac(secret.expose())
}

/// A configured secret crypto refuses is an operator error (500), never a 401.
pub(crate) fn hmac(value: &str) -> Result<HmacSecret, JwtError> {
    hmac_secret(value).map_err(|error| misconfigured(ServiceAuthMisconfigured::InvalidSecret(error.to_string())))
}
