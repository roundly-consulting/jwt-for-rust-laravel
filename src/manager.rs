use std::sync::Arc;

use crypto_for_rust_laravel::jose::JsonObject;
use crypto_for_rust_laravel::signature::keys::RsaKey;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::config::Secret;

use crate::actions::{
    CheckRevocation, DenyToken, IssueServiceToken, MintAccessToken, MintChallengeToken, MintEmailVerifyToken,
    MintUserToken, PublishJwks, VerifyServiceToken, VerifyUserToken,
};
use crate::claims::Claims;
use crate::config::{JwtConfig, Settings};
use crate::contract::JwtApi;
use crate::data::{AccessTokenRequest, IssuedToken, MintRequest, ServiceTokenRequest, VerifyOptions};
use crate::denylist::{CacheDenylist, Denylist};
use crate::error::{JwtError, JwtMisconfigured};
use crate::events::TokenVerificationFailed;
use crate::guards::{GuardRegistry, GuardSettings};
use crate::handles::{GuardTokens, ServiceTokens};
use crate::keys::{Jwks, KeyRepository};

/// The package's API: thin methods that run an action each.
pub struct JwtManager {
    settings: Arc<Settings>,
    keys: Arc<KeyRepository>,
    denylist: Option<Arc<dyn Denylist>>,
    unknown_issuer_secret: Arc<Secret>,
}

impl std::fmt::Debug for JwtManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtManager")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

impl JwtManager {
    /// The manager of the running application: its settings and key files.
    ///
    /// Fails outside a running application
    /// ([`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication)) and when the
    /// settings are invalid (a malformed `SERVICE_JWT_SECRETS`).
    pub fn current() -> Result<Self, JwtError> {
        package_toolkit_for_rust_laravel::app::ensure_running("JwtManager::current()")?;
        let settings = Settings::current()?;
        let keys = Self::key_files(&settings);
        Self::from_parts(settings, keys, None)
    }

    /// A manager over `config` (with the running application's name and paths) and its own
    /// cache denylist, for a host that builds one itself.
    ///
    /// Fails outside a running application
    /// ([`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication)) and when the
    /// settings are invalid (a malformed `SERVICE_JWT_SECRETS`).
    pub fn from_config(config: &JwtConfig) -> Result<Self, JwtError> {
        package_toolkit_for_rust_laravel::app::ensure_running("JwtManager::from_config()")?;
        let settings = Settings::of(config)?;
        let keys = Self::key_files(&settings);
        let denylist = CacheDenylist::new(
            settings.denylist_store.clone(),
            settings.denylist_prefix.clone(),
            settings.leeway,
        );
        Self::from_parts(settings, keys, Some(Arc::new(denylist)))
    }

    fn key_files(settings: &Settings) -> KeyRepository {
        KeyRepository::new(
            Some(settings.private_key_path.clone()),
            Some(settings.public_key_path.clone()),
            settings.kid.clone(),
        )
    }

    /// A manager over the given parts; `denylist: None` resolves the container's.
    pub(crate) fn from_parts(
        settings: Settings,
        keys: KeyRepository,
        denylist: Option<Arc<dyn Denylist>>,
    ) -> Result<Self, JwtError> {
        // Burns an HMAC for a service token from an unknown issuer; never leaves the manager. Kept
        // as text and checked per call like a known issuer's secret, so both paths do the same work.
        let unknown_issuer_secret =
            Secret::new(crypto_for_rust_laravel::random::token(64).map_err(|error| JwtError::Framework(error.into()))?);
        Ok(Self {
            settings: Arc::new(settings),
            keys: Arc::new(keys),
            denylist,
            unknown_issuer_secret: Arc::new(unknown_issuer_secret),
        })
    }

    pub(crate) fn settings(&self) -> &Settings {
        &self.settings
    }

    fn minter(&self) -> MintUserToken {
        MintUserToken::new(
            Arc::clone(&self.keys),
            self.settings.issuer.clone(),
            self.settings.audience.clone(),
        )
    }
}

#[async_trait]
impl JwtApi for JwtManager {
    async fn mint(&self, request: MintRequest) -> Result<IssuedToken, JwtError> {
        self.minter().execute(request).await
    }

    async fn mint_access_token(&self, request: AccessTokenRequest) -> Result<IssuedToken, JwtError> {
        MintAccessToken::new(self.minter(), self.settings.ttl)
            .execute(request)
            .await
    }

    async fn mint_challenge_token(&self, subject: &str, claims: JsonObject) -> Result<IssuedToken, JwtError> {
        MintChallengeToken::new(self.minter(), self.settings.challenge_ttl)
            .execute(subject, claims)
            .await
    }

    async fn mint_email_verify_token(&self, subject: &str, email: &str) -> Result<IssuedToken, JwtError> {
        MintEmailVerifyToken::new(self.minter(), self.settings.verify_ttl)
            .execute(subject, email)
            .await
    }

    async fn verify_user_token(&self, token: &str, audience: Option<&str>) -> Result<Claims, JwtError> {
        VerifyUserToken::new(
            Arc::clone(&self.keys),
            self.settings.issuer.clone(),
            self.settings.audience.clone(),
            self.settings.leeway,
        )
        .execute(token, audience)
        .await
    }

    async fn issue_service_token(&self, request: ServiceTokenRequest) -> Result<IssuedToken, JwtError> {
        IssueServiceToken::new(Arc::clone(&self.settings.service))
            .execute(request)
            .await
    }

    async fn verify_service_token(&self, token: &str) -> Result<Claims, JwtError> {
        VerifyServiceToken::new(
            Arc::clone(&self.settings.service),
            self.settings.leeway,
            Arc::clone(&self.unknown_issuer_secret),
        )
        .execute(token)
    }

    async fn denylist(&self) -> Result<Arc<dyn Denylist>, JwtError> {
        match &self.denylist {
            Some(denylist) => Ok(Arc::clone(denylist)),
            None => Ok(package_toolkit_for_rust_laravel::app::resolve::<dyn Denylist>()
                .await?
                .into()),
        }
    }

    async fn guard_settings(&self, name: &str) -> Result<GuardSettings, JwtError> {
        let registry = package_toolkit_for_rust_laravel::app::resolve::<GuardRegistry>().await?;
        let options = registry
            .options(name)
            .ok_or_else(|| JwtError::JwtMisconfigured(JwtMisconfigured::NotAJwtGuard(name.to_owned())))?;
        Ok(options.resolve(name, self.settings.audience.as_deref(), self.settings.check_denylist))
    }

    async fn public_key(&self) -> Result<RsaKey, JwtError> {
        self.keys.public_key().await.cloned()
    }

    async fn jwks(&self) -> Result<Jwks, JwtError> {
        PublishJwks::new(Arc::clone(&self.keys)).execute().await
    }
}

/// The handles every implementation of the contract shares.
impl dyn JwtApi {
    /// Verifies a user token explicitly, dispatching `TokenVerificationFailed` on a JWT failure.
    /// With [`VerifyOptions::check_denylist`] a revoked token is refused too (and, failing
    /// closed, one without a `jti`).
    ///
    /// Fails with the token's rejection, or a misconfiguration.
    pub async fn verify(&self, token: &str, options: VerifyOptions) -> Result<Claims, JwtError> {
        let verified: Result<Claims, JwtError> = async {
            let claims = self.verify_user_token(token, options.audience.as_deref()).await?;
            if options.check_denylist {
                CheckRevocation::new(self.denylist().await?).execute(&claims).await?;
            }
            Ok(claims)
        }
        .await;
        if let Err(error) = &verified
            && error.is_jwt_exception()
            && laravel::context::Context::current().is_some()
        {
            TokenVerificationFailed {
                reason: error.to_string(),
                kind: error.kind(),
            }
            .dispatch()
            .await?;
        }
        verified
    }

    /// One `jwt` guard: mint and verify for its audience.
    ///
    /// Fails with `JwtMisconfigured` when no guard is registered as `name`.
    pub async fn guard(&self, name: &str) -> Result<GuardTokens<'_>, JwtError> {
        Ok(GuardTokens::new(self, self.guard_settings(name).await?))
    }

    /// HS256 machine-to-machine service tokens: issue, verify, attach to an outbound request.
    pub fn services(&self) -> ServiceTokens<'_> {
        ServiceTokens::new(self)
    }

    /// Logs out (denies) a freshly issued token until its own expiry.
    ///
    /// Fails when the denylist store fails.
    pub async fn logout(&self, token: &IssuedToken) -> Result<(), JwtError> {
        self.denylist().await?.deny_token(token).await
    }

    /// Denies the token of verified claims (its `jti`, until its `exp`).
    ///
    /// Fails with `ClaimMismatch` without a string `jti` or an integer `exp`, and when the
    /// denylist store fails.
    pub async fn deny_claims(&self, claims: &Claims) -> Result<(), JwtError> {
        DenyToken::new(self.denylist().await?).execute(claims).await
    }
}
