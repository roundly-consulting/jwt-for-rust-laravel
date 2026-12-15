use std::sync::{Arc, Mutex, OnceLock};

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::jose::{Json, JsonObject};
use crypto_for_rust_laravel::signature::keys::RsaKey;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::config::Secret;

use crate::actions::IssueServiceToken;
use crate::claims::Claims;
use crate::config::{ServiceSettings, Settings};
use crate::contract::JwtApi;
use crate::data::{AccessTokenRequest, IssuedToken, MintRequest, ServiceTokenRequest};
use crate::denylist::{Denylist, InMemoryDenylist};
use crate::error::{InvalidRequest, JwtError};
use crate::guards::GuardSettings;
use crate::keys::{Jwks, KeyRepository};
use crate::manager::JwtManager;

/// Registered claims `acting_as` sets itself; the rest of its claims become extras.
const REGISTERED: [&str; 8] = ["iss", "aud", "sub", "iat", "nbf", "exp", "jti", "scope"];

/// One RSA key pair per test process: generating one per fake would make every test slow.
static KEY_PAIR: OnceLock<Result<RsaKey, JwtError>> = OnceLock::new();

/// A token the fake minted or issued, with the claims it carries (registered ones included).
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedToken {
    /// The token.
    pub token: IssuedToken,
    /// Its claims.
    pub claims: Claims,
}

/// A recording, still-performing stand-in for the package's API.
///
/// Tokens are really signed and verified, with an in-memory key pair instead of key files and an
/// in-memory denylist instead of the package's cache store (a host's own registered `Denylist` is
/// kept, and recorded through); a missing `JWT_ISSUER` / `JWT_AUDIENCE` / service
/// secret is filled with a test value. Every mint, service-token issue and denial is recorded for
/// the `assert_*` helpers, whichever handle it came through.
///
/// ```ignore
/// let fake = Arc::new(JwtFake::new()?);
/// app.swap_as(fake.clone() as Arc<dyn JwtApi>);
///
/// let token = fake.acting_as(claims, "users").await?;
/// app.get("/me").token(&token.token).await.assert_ok();
/// fake.assert_nothing_minted();
/// ```
pub struct JwtFake {
    inner: JwtManager,
    denylist: Arc<RecordingDenylist>,
    minted: Mutex<Vec<RecordedToken>>,
    service_tokens: Mutex<Vec<RecordedToken>>,
}

impl std::fmt::Debug for JwtFake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtFake").finish_non_exhaustive()
    }
}

impl JwtFake {
    /// A fake over the running application's settings.
    ///
    /// Fails when the settings are invalid, or the in-memory key pair can't be generated.
    pub fn new() -> Result<Self, JwtError> {
        let mut settings = Settings::current()?;
        settings.issuer.get_or_insert_with(|| "jwt-fake-issuer".to_owned());
        settings.audience.get_or_insert_with(|| "jwt-fake-audience".to_owned());
        if settings.service.secret.is_none() && settings.service.secrets.is_empty() {
            let secret =
                crypto_for_rust_laravel::random::token(64).map_err(|error| JwtError::Framework(error.into()))?;
            let mut service = (*settings.service).clone();
            service.secret = Some(Secret::new(secret));
            settings.service = Arc::new(service);
        }
        let pair = KEY_PAIR
            .get_or_init(|| RsaKey::generate(2048).map_err(|error| JwtError::Framework(error.into())))
            .clone()?;
        let keys = KeyRepository::in_memory(pair, settings.kid.clone())?;
        let denylist = Arc::new(RecordingDenylist {
            inner: InMemoryDenylist::new(settings.leeway),
            denied: Mutex::new(Vec::new()),
        });
        let inner = JwtManager::from_parts(settings, keys, Some(Arc::clone(&denylist) as Arc<dyn Denylist>))?;
        Ok(Self {
            inner,
            denylist,
            minted: Mutex::new(Vec::new()),
            service_tokens: Mutex::new(Vec::new()),
        })
    }

    /// A real token for guard `guard`, minted for its audience and scope (not recorded as a
    /// mint), to send as the bearer: `app.get(url).token(&token.token)`. `sub` is required;
    /// a guard checking token versions needs a matching `tv`.
    ///
    /// Fails without a string or integer `sub`, for an unknown guard, and as a mint does.
    pub async fn acting_as(&self, claims: JsonObject, guard: &str) -> Result<IssuedToken, JwtError> {
        let subject = match claims.get("sub") {
            Some(Json::String(subject)) => subject.clone(),
            Some(Json::Int(subject)) => subject.to_string(),
            _ => return Err(JwtError::InvalidRequest(InvalidRequest::ActingAsSubject)),
        };
        let settings = self.inner.guard_settings(guard).await?;
        let scope = claims
            .get("scope")
            .and_then(Json::as_str)
            .map_or_else(|| settings.scope.clone(), str::to_owned);
        let extras: JsonObject = claims
            .iter()
            .filter(|(name, _)| !REGISTERED.contains(name))
            .map(|(name, value)| (name.to_owned(), value.clone()))
            .collect();
        let ttl = std::time::Duration::from_secs(self.inner.settings().ttl.max(0).unsigned_abs());
        self.inner
            .mint(
                MintRequest::new(subject, scope, ttl)
                    .claims(extras)
                    .audience(settings.audience),
            )
            .await
    }

    /// A real service token from `issuer` (another service), addressed to this service (or
    /// `audience`), to send as the bearer. Signed with the issuer's own secret when the
    /// per-issuer map has one, else the shared secret. Not recorded.
    ///
    /// Fails as issuing does.
    pub async fn acting_as_service(
        &self,
        issuer: &str,
        claims: JsonObject,
        audience: Option<&str>,
    ) -> Result<IssuedToken, JwtError> {
        let configured = &self.inner.settings().service;
        let own = configured
            .secrets
            .iter()
            .find(|(known, _)| known == issuer)
            .map(|(_, secret)| secret.clone());
        let settings = ServiceSettings {
            // An issuer neither map nor shared secret knows signs with a random secret: the guard
            // decides, as in production.
            secret: match own {
                Some(_) => None,
                None => match configured.secret.clone() {
                    Some(secret) => Some(secret),
                    None => Some(Secret::new(
                        crypto_for_rust_laravel::random::token(64)
                            .map_err(|error| JwtError::Framework(error.into()))?,
                    )),
                },
            },
            secrets: own.map_or_else(Vec::new, |secret| vec![(issuer.to_owned(), secret)]),
            name: configured.name.clone(),
            issuer: issuer.to_owned(),
            audience: Some(audience.map_or_else(|| configured.name.clone(), str::to_owned)),
            ttl: configured.ttl,
            max_ttl: configured.max_ttl,
            check_denylist: configured.check_denylist,
            issuers: Vec::new(),
        };
        IssueServiceToken::new(Arc::new(settings))
            .execute(ServiceTokenRequest::new().claims(claims))
            .await
    }

    /// Every user token minted, in order.
    pub fn minted(&self) -> Vec<RecordedToken> {
        self.minted.lock().map_or_else(|_| Vec::new(), |minted| minted.clone())
    }

    /// Every service token issued, in order.
    pub fn service_tokens(&self) -> Vec<RecordedToken> {
        self.service_tokens
            .lock()
            .map_or_else(|_| Vec::new(), |issued| issued.clone())
    }

    /// Every denied `jti`, in order.
    pub fn denied(&self) -> Vec<String> {
        self.denylist.denied()
    }

    /// Asserts that a user token was minted.
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_minted(&self) {
        self.assert_minted_where(|_| true);
    }

    /// Asserts that a user token whose claims pass `check` was minted.
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_minted_where(&self, check: impl Fn(&Claims) -> bool) {
        assert!(
            self.minted().iter().any(|recorded| check(&recorded.claims)),
            "Expected a matching user token to be minted, but none was."
        );
    }

    /// Asserts that no user token was minted.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_minted(&self) {
        let count = self.minted().len();
        assert_eq!(count, 0, "Expected no user token to be minted, but {count} were.");
    }

    /// Asserts that a service token was issued (for `audience`, when given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_service_token_issued(&self, audience: Option<&str>) {
        self.assert_service_token_issued_where(audience, |_| true);
    }

    /// Asserts that a service token whose claims pass `check` was issued (for `audience`, when
    /// given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_service_token_issued_where(&self, audience: Option<&str>, check: impl Fn(&Claims) -> bool) {
        let found = self.service_tokens().iter().any(|recorded| {
            audience.is_none_or(|audience| recorded.claims.get_str("aud") == Some(audience)) && check(&recorded.claims)
        });
        let target = audience.map_or_else(String::new, |audience| format!(" for [{audience}]"));
        assert!(
            found,
            "Expected a matching service token to be issued{target}, but none was."
        );
    }

    /// Asserts that no service token was issued.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_issued_to_services(&self) {
        let count = self.service_tokens().len();
        assert_eq!(count, 0, "Expected no service token to be issued, but {count} were.");
    }

    /// Asserts that a token (`jti`, when given) was denied.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    #[track_caller]
    pub fn assert_denied(&self, jti: Option<&str>) {
        let denied = self.denied();
        let found = match jti {
            None => !denied.is_empty(),
            Some(jti) => denied.iter().any(|denied| denied == jti),
        };
        let target = jti.map_or_else(|| "a token".to_owned(), |jti| format!("token [{jti}]"));
        assert!(found, "Expected {target} to be denylisted, but it was not.");
    }

    /// Asserts that nothing was denied.
    ///
    /// # Panics
    ///
    /// When something was.
    #[track_caller]
    pub fn assert_nothing_denied(&self) {
        let count = self.denied().len();
        assert_eq!(
            count, 0,
            "Expected nothing to be denylisted, but {count} token(s) were."
        );
    }

    fn record(list: &Mutex<Vec<RecordedToken>>, token: IssuedToken) -> IssuedToken {
        if let Ok(mut list) = list.lock() {
            list.push(RecordedToken {
                claims: claims_of(&token.token),
                token: token.clone(),
            });
        }
        token
    }
}

/// The claims a token carries, read from its payload without verifying it.
fn claims_of(token: &str) -> Claims {
    let payload = token
        .split('.')
        .nth(1)
        .and_then(|payload| base64url::decode(payload).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| JsonObject::parse(&text))
        .unwrap_or_default();
    Claims::new(payload)
}

#[async_trait]
impl JwtApi for JwtFake {
    async fn mint(&self, request: MintRequest) -> Result<IssuedToken, JwtError> {
        Ok(Self::record(&self.minted, self.inner.mint(request).await?))
    }

    async fn mint_access_token(&self, request: AccessTokenRequest) -> Result<IssuedToken, JwtError> {
        Ok(Self::record(&self.minted, self.inner.mint_access_token(request).await?))
    }

    async fn mint_challenge_token(&self, subject: &str, claims: JsonObject) -> Result<IssuedToken, JwtError> {
        Ok(Self::record(
            &self.minted,
            self.inner.mint_challenge_token(subject, claims).await?,
        ))
    }

    async fn mint_email_verify_token(&self, subject: &str, email: &str) -> Result<IssuedToken, JwtError> {
        Ok(Self::record(
            &self.minted,
            self.inner.mint_email_verify_token(subject, email).await?,
        ))
    }

    async fn verify_user_token(&self, token: &str, audience: Option<&str>) -> Result<Claims, JwtError> {
        self.inner.verify_user_token(token, audience).await
    }

    async fn issue_service_token(&self, request: ServiceTokenRequest) -> Result<IssuedToken, JwtError> {
        Ok(Self::record(
            &self.service_tokens,
            self.inner.issue_service_token(request).await?,
        ))
    }

    async fn verify_service_token(&self, token: &str) -> Result<Claims, JwtError> {
        self.inner.verify_service_token(token).await
    }

    async fn denylist(&self) -> Result<Arc<dyn Denylist>, JwtError> {
        Ok(Arc::clone(&self.denylist) as Arc<dyn Denylist>)
    }

    async fn guard_settings(&self, name: &str) -> Result<GuardSettings, JwtError> {
        self.inner.guard_settings(name).await
    }

    async fn public_key(&self) -> Result<RsaKey, JwtError> {
        self.inner.public_key().await
    }

    async fn jwks(&self) -> Result<Jwks, JwtError> {
        self.inner.jwks().await
    }
}

/// The fake's denylist, recording each denied `jti`: the host's own registered denylist when it
/// has one, else an in-memory one in place of the package's cache store (PHP's
/// `useInMemoryDenylist`).
struct RecordingDenylist {
    inner: InMemoryDenylist,
    denied: Mutex<Vec<String>>,
}

impl RecordingDenylist {
    fn denied(&self) -> Vec<String> {
        self.denied.lock().map_or_else(|_| Vec::new(), |denied| denied.clone())
    }

    /// The host's own denylist, when the running application registers one.
    async fn host(&self) -> Option<laravel::container::Inject<dyn Denylist>> {
        if !package_toolkit_for_rust_laravel::app::is_running() {
            return None;
        }
        let registered = laravel::resolve::<dyn Denylist>().await.ok()?;
        (!registered.is_package_cache()).then_some(registered)
    }
}

#[async_trait]
impl Denylist for RecordingDenylist {
    async fn has(&self, jti: &str) -> Result<bool, JwtError> {
        match self.host().await {
            Some(host) => host.has(jti).await,
            None => self.inner.has(jti).await,
        }
    }

    async fn deny(&self, jti: &str, until: Timestamp) -> Result<(), JwtError> {
        if let Ok(mut denied) = self.denied.lock() {
            denied.push(jti.to_owned());
        }
        match self.host().await {
            Some(host) => host.deny(jti, until).await,
            None => self.inner.deny(jti, until).await,
        }
    }
}
