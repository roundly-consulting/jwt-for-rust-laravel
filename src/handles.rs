//! Handles for a sub-area of the API: one `jwt` guard, and the service tokens.

use std::time::Duration;

use crypto_for_rust_laravel::jose::JsonObject;
use laravel::http::client::PendingRequest;

use crate::actions::CheckRevocation;
use crate::claims::Claims;
use crate::contract::JwtApi;
use crate::data::{AccessTokenRequest, IssuedToken, MintRequest, Scope, ServiceTokenRequest, VerifyOptions};
use crate::error::{JwtError, JwtMisconfigured};
use crate::guards::GuardSettings;

/// One `jwt` guard: mint and verify for its audience. From `jwt().await?.guard("users")`.
pub struct GuardTokens<'a> {
    api: &'a (dyn JwtApi + 'static),
    settings: GuardSettings,
}

impl<'a> GuardTokens<'a> {
    pub(crate) fn new(api: &'a (dyn JwtApi + 'static), settings: GuardSettings) -> Self {
        Self { api, settings }
    }

    /// Mints a token of any scope for this guard's audience.
    ///
    /// Fails as [`JwtApi::mint`] does.
    pub async fn mint(
        &self,
        subject: &str,
        scope: impl Into<Scope>,
        ttl: Duration,
        claims: JsonObject,
    ) -> Result<IssuedToken, JwtError> {
        self.api
            .mint(
                MintRequest::new(subject, scope, ttl)
                    .claims(claims)
                    .audience(self.settings.audience.clone()),
            )
            .await
    }

    /// Mints an access token for this guard's audience. A request naming another audience is
    /// refused rather than silently re-addressed.
    ///
    /// Fails with `JwtMisconfigured` on a conflicting audience, and as
    /// [`JwtApi::mint_access_token`] does.
    pub async fn mint_access_token(&self, request: AccessTokenRequest) -> Result<IssuedToken, JwtError> {
        if let Some(requested) = &request.audience
            && *requested != self.settings.audience
        {
            return Err(JwtError::JwtMisconfigured(JwtMisconfigured::ConflictingAudience {
                guard: self.settings.guard.clone(),
                requested: requested.clone(),
                expected: self.settings.audience.clone(),
            }));
        }
        let audience = self.settings.audience.clone();
        self.api.mint_access_token(request.audience(audience)).await
    }

    /// Verifies a user token against this guard's audience, dispatching
    /// `TokenVerificationFailed` on failure; `check_denylist` refuses a revoked token too.
    ///
    /// Fails with the token's rejection.
    pub async fn verify(&self, token: &str, check_denylist: bool) -> Result<Claims, JwtError> {
        let mut options = VerifyOptions::default().audience(self.settings.audience.clone());
        options.check_denylist = check_denylist;
        self.api.verify(token, options).await
    }

    /// The guard's effective settings: exactly what it enforces.
    pub fn settings(&self) -> &GuardSettings {
        &self.settings
    }

    /// The audience tokens for this guard carry.
    pub fn audience(&self) -> &str {
        &self.settings.audience
    }
}

/// HS256 service tokens. From `jwt().await?.services()`.
pub struct ServiceTokens<'a> {
    api: &'a (dyn JwtApi + 'static),
}

impl<'a> ServiceTokens<'a> {
    pub(crate) fn new(api: &'a (dyn JwtApi + 'static)) -> Self {
        Self { api }
    }

    /// Issues a service token.
    ///
    /// Fails as [`JwtApi::issue_service_token`] does.
    pub async fn issue(&self, request: ServiceTokenRequest) -> Result<IssuedToken, JwtError> {
        self.api.issue_service_token(request).await
    }

    /// Verifies an inbound service token addressed to this service; with `check_denylist` a
    /// revoked token (and one without a `jti`) is refused too.
    ///
    /// Fails with the token's rejection, or a misconfiguration.
    pub async fn verify(&self, token: &str, check_denylist: bool) -> Result<Claims, JwtError> {
        let claims = self.api.verify_service_token(token).await?;
        if check_denylist {
            CheckRevocation::new(self.api.denylist().await?)
                .execute(&claims)
                .await?;
        }
        Ok(claims)
    }

    /// Attaches a fresh service token for `audience` (the default one when `None`) to an
    /// outbound request.
    ///
    /// Fails as [`issue`](Self::issue) does.
    pub async fn authenticate(
        &self,
        request: PendingRequest,
        audience: Option<&str>,
    ) -> Result<PendingRequest, JwtError> {
        let mut issue = ServiceTokenRequest::new();
        issue.audience = audience.map(str::to_owned);
        let token = self.issue(issue).await?;
        Ok(request.token(token.token))
    }
}
