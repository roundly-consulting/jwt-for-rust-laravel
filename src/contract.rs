use std::sync::Arc;

use crypto_for_rust_laravel::jose::JsonObject;
use crypto_for_rust_laravel::signature::keys::RsaKey;
use package_toolkit_for_rust_laravel::async_trait;

use crate::claims::Claims;
use crate::data::{AccessTokenRequest, IssuedToken, MintRequest, ServiceTokenRequest};
use crate::denylist::Denylist;
use crate::error::JwtError;
use crate::guards::GuardSettings;
use crate::keys::Jwks;

/// Everything the package offers an application: the facade surface, implemented by
/// [`JwtManager`](crate::JwtManager) and, in tests, by [`JwtFake`](crate::JwtFake).
///
/// The handles on `dyn JwtApi` (`guard`, `services`,
/// `verify`, `logout`, `deny_claims`) call
/// back through these methods, so a fake sees every call.
#[async_trait]
pub trait JwtApi: Send + Sync {
    /// Mints an RS256 user token of any scope.
    async fn mint(&self, request: MintRequest) -> Result<IssuedToken, JwtError>;

    /// Mints an access token (`scope=access`).
    async fn mint_access_token(&self, request: AccessTokenRequest) -> Result<IssuedToken, JwtError>;

    /// Mints a second-factor challenge token (`scope=2fa_pending`).
    async fn mint_challenge_token(&self, subject: &str, claims: JsonObject) -> Result<IssuedToken, JwtError>;

    /// Mints an email-verification token (`scope=email_verify`) carrying the address.
    async fn mint_email_verify_token(&self, subject: &str, email: &str) -> Result<IssuedToken, JwtError>;

    /// Verifies an RS256 user token (signature, expiry, pinned `iss` and `aud`) without
    /// dispatching `TokenVerificationFailed`: what the guards use. Prefer
    /// `verify` (on `dyn JwtApi`) for an explicit check.
    async fn verify_user_token(&self, token: &str, audience: Option<&str>) -> Result<Claims, JwtError>;

    /// Issues an HS256 service token.
    async fn issue_service_token(&self, request: ServiceTokenRequest) -> Result<IssuedToken, JwtError>;

    /// Verifies an inbound service token addressed to this service.
    async fn verify_service_token(&self, token: &str) -> Result<Claims, JwtError>;

    /// The `jti` denylist.
    async fn denylist(&self) -> Result<Arc<dyn Denylist>, JwtError>;

    /// The effective settings of the `jwt` guard registered as `name`.
    async fn guard_settings(&self, name: &str) -> Result<GuardSettings, JwtError>;

    /// The RSA key user tokens are verified against.
    async fn public_key(&self) -> Result<RsaKey, JwtError>;

    /// The JWK Set publishing [`public_key`](Self::public_key).
    async fn jwks(&self) -> Result<Jwks, JwtError>;
}
