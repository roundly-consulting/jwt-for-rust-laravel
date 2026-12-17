//! Request guards: `jwt` (RS256 user tokens, for a host user type) and `service-jwt` (HS256
//! service tokens).
//!
//! ```ignore
//! Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(JwtServiceProvider);
//!         providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
//!     })
//!     .with_routing(|routing, _| {
//!         routing.routes(|route| {
//!             route.middleware(Authenticate::via::<JwtGuard<TokenUser>>()).group(|route| {
//!                 route.get("/me", me);
//!             });
//!         });
//!     });
//! ```

use std::any::TypeId;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::marker::PhantomData;
use std::sync::RwLock;

use laravel::auth::{Authenticatable, RequestGuard};
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::hash::PasswordHash;
use laravel::http::Request;

use crate::claims::Claims;
use crate::data::Scope;
use crate::error::{JwtError, JwtMisconfigured};

/// What a `jwt` guard enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardSettings {
    /// The guard's name.
    pub guard: String,
    /// The audience its tokens are minted for and verified against.
    pub audience: String,
    /// The scope a token needs to authenticate.
    pub scope: String,
    /// Whether revoked tokens (and tokens without a `jti`) are refused.
    pub check_denylist: bool,
}

/// Per-guard overrides; anything unset falls back to the global setting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardOptions {
    /// The audience (default `JWT_AUDIENCE`).
    pub audience: Option<String>,
    /// The scope (default `access`).
    pub scope: Option<String>,
    /// The denylist check (default `JWT_CHECK_DENYLIST`).
    pub check_denylist: Option<bool>,
}

impl GuardOptions {
    /// The effective settings of guard `name`, given the global audience and denylist switch.
    pub(crate) fn resolve(&self, name: &str, audience: Option<&str>, check_denylist: bool) -> GuardSettings {
        GuardSettings {
            guard: name.to_owned(),
            audience: self
                .audience
                .clone()
                .filter(|audience| !audience.trim().is_empty())
                .or_else(|| audience.map(str::to_owned))
                .unwrap_or_default(),
            scope: self
                .scope
                .clone()
                .filter(|scope| !scope.trim().is_empty())
                .unwrap_or_else(|| Scope::Access.as_str().to_owned()),
            check_denylist: self.check_denylist.unwrap_or(check_denylist),
        }
    }
}

/// The registered `jwt` guards by name, filled by each [`JwtGuardServiceProvider`].
#[derive(Debug, Default)]
pub struct GuardRegistry {
    guards: RwLock<BTreeMap<String, GuardOptions>>,
    users: RwLock<HashMap<TypeId, String>>,
}

impl GuardRegistry {
    /// Registers guard `name`.
    ///
    /// Fails when a guard of that name is already registered.
    pub fn register(&self, name: &str, options: GuardOptions) -> Result<(), JwtError> {
        let mut guards = self
            .guards
            .write()
            .map_err(|_| JwtError::JwtMisconfigured(JwtMisconfigured::DuplicateGuard(name.to_owned())))?;
        if guards.contains_key(name) {
            return Err(JwtError::JwtMisconfigured(JwtMisconfigured::DuplicateGuard(
                name.to_owned(),
            )));
        }
        guards.insert(name.to_owned(), options);
        Ok(())
    }

    /// Claims host user type `user` for guard `name`. A `JwtGuard<U>` is bound by type, so a
    /// second guard for the same `U` would replace the first one's settings for every route.
    pub(crate) fn claim_user_type(&self, user: TypeId, name: &str) -> Result<(), JwtError> {
        let mut users = self
            .users
            .write()
            .map_err(|_| JwtError::JwtMisconfigured(JwtMisconfigured::DuplicateGuard(name.to_owned())))?;
        if let Some(first) = users.get(&user) {
            return Err(JwtError::JwtMisconfigured(JwtMisconfigured::SharedUserType {
                first: first.clone(),
                second: name.to_owned(),
            }));
        }
        users.insert(user, name.to_owned());
        Ok(())
    }

    /// The options of guard `name`, `None` when no such guard is registered.
    pub fn options(&self, name: &str) -> Option<GuardOptions> {
        self.guards.read().ok().and_then(|guards| guards.get(name).cloned())
    }

    /// The registered guard names.
    pub fn names(&self) -> Vec<String> {
        self.guards
            .read()
            .map_or_else(|_| Vec::new(), |guards| guards.keys().cloned().collect())
    }
}

/// Whether a user's current token version allows a token's `tv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenVersion {
    /// No token-version check (the default).
    Unchecked,
    /// The token's `tv` must equal this.
    Current(i64),
    /// The version can't be read: every token is refused (fail closed).
    Unavailable,
}

/// A host user a `jwt` guard can authenticate from verified claims.
///
/// `from_claims` is the PHP twin's identity: build the user from the claims alone (as
/// [`TokenUser`] does), or look the subject up (use [`Claims::subject_key`] for integer ids).
/// Whatever it returns, the guard only accepts a user whose [`auth_id`](Authenticatable::auth_id)
/// renders exactly as the token's `sub`.
pub trait JwtUser: Authenticatable {
    /// The user the claims stand for, `None` when there is none.
    ///
    /// # Errors
    ///
    /// An error (a failed lookup) surfaces as a server error, never as "unauthenticated".
    fn from_claims(claims: &Claims) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;

    /// The user's current token version, checked against the token's `tv` (PHP's
    /// `token_version`). Bump it to revoke every token issued before.
    fn token_version(&self) -> TokenVersion {
        TokenVersion::Unchecked
    }
}

/// Something that answers whether it may perform an ability.
pub trait ChecksPermissions {
    /// Whether `ability` is allowed.
    fn has_permission(&self, ability: &str) -> bool;
}

/// The stateless user a claims-mode `jwt` guard authenticates: its `sub` and `permissions`.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenUser {
    claims: Claims,
    identifier: String,
    permissions: Vec<String>,
}

impl TokenUser {
    /// The user of `claims`.
    ///
    /// Fails with `ClaimMismatch` when `sub` isn't a string or `permissions` isn't a list of
    /// strings.
    pub fn from_claims(claims: &Claims) -> Result<Self, JwtError> {
        Ok(Self {
            identifier: claims.string("sub")?.to_owned(),
            permissions: if claims.has("permissions") {
                claims.list("permissions")?
            } else {
                Vec::new()
            },
            claims: claims.clone(),
        })
    }

    /// The claims the user came from.
    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    /// The `permissions` claim.
    pub fn permissions(&self) -> &[String] {
        &self.permissions
    }
}

impl ChecksPermissions for TokenUser {
    fn has_permission(&self, ability: &str) -> bool {
        self.permissions.iter().any(|permission| permission == ability)
    }
}

impl Authenticatable for TokenUser {
    type Id = String;

    fn auth_id(&self) -> String {
        self.identifier.clone()
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl JwtUser for TokenUser {
    fn from_claims(claims: &Claims) -> impl Future<Output = laravel::Result<Option<Self>>> + Send {
        std::future::ready(Ok(Self::from_claims(claims).ok()))
    }
}

/// The `jwt` request guard for host user type `U`, registered by [`JwtGuardServiceProvider`].
/// Use it with `Authenticate::via::<JwtGuard<User>>()`.
pub struct JwtGuard<U> {
    name: String,
    user: PhantomData<fn() -> U>,
}

impl<U> std::fmt::Debug for JwtGuard<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtGuard").field("name", &self.name).finish()
    }
}

impl<U: JwtUser> JwtGuard<U> {
    /// The guard registered as `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            user: PhantomData,
        }
    }

    /// The guard's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The verified claims of the request's bearer token on this guard, `None` when it doesn't
    /// authenticate. Resolved once per request, shared with the guard's own check.
    ///
    /// # Errors
    ///
    /// Fails as the guard does: on a key that can't be loaded or a misconfiguration.
    pub async fn claims(request: &Request) -> laravel::Result<Option<Claims>> {
        let guard = package_toolkit_for_rust_laravel::app::resolve::<Self>().await?;
        Ok(guard.resolve(request).await?.map(|(_, claims)| claims))
    }

    async fn resolve(&self, request: &Request) -> laravel::Result<Option<(U, Claims)>> {
        let Some(token) = request.bearer_token() else {
            return Ok(None);
        };
        laravel::once_for((self.name.clone(), token.to_owned()), |(name, token)| async move {
            authenticate::<U>(&name, &token).await
        })
        .await
    }
}

impl<U: JwtUser> RequestGuard for JwtGuard<U> {
    type User = U;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<U>> {
        Ok(self.resolve(request).await?.map(|(user, _)| user))
    }
}

/// The `jwt` pipeline: verify for the guard's audience, check the scope, the denylist (failing
/// closed without a `jti`), the identity (whose id must be exactly `sub`) and the token version.
async fn authenticate<U: JwtUser>(name: &str, token: &str) -> laravel::Result<Option<(U, Claims)>> {
    let api = crate::jwt().await?;
    let settings = api.guard_settings(name).await?;
    let claims = match api.verify_user_token(token, Some(&settings.audience)).await {
        Ok(claims) => claims,
        Err(error) if error.is_rejection() => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if claims.get_str("scope") != Some(settings.scope.as_str()) {
        return Ok(None);
    }
    if settings.check_denylist {
        let Some(jti) = claims.get_str("jti") else {
            return Ok(None);
        };
        if api.denylist().await?.has(jti).await? {
            return Ok(None);
        }
    }
    let Some(subject) = claims.get_str("sub") else {
        return Ok(None);
    };
    let Some(user) = U::from_claims(&claims).await? else {
        return Ok(None);
    };
    if identifier(&user.auth_id()).as_deref() != Some(subject) {
        return Ok(None);
    }
    let fresh = match user.token_version() {
        TokenVersion::Unchecked => true,
        TokenVersion::Current(version) => claims.has("tv") && claims.int("tv").is_ok_and(|tv| tv == version),
        TokenVersion::Unavailable => false,
    };
    if !fresh {
        return Ok(None);
    }
    crate::authorization::remember::<U>(subject, &claims);
    Ok(Some((user, claims)))
}

/// An id as the string a `sub` compares to: a string as is, an integer in decimal; anything
/// else has no such form.
pub(crate) fn identifier<I: serde::Serialize>(id: &I) -> Option<String> {
    match serde_json::to_value(id).ok()? {
        serde_json::Value::String(id) => Some(id),
        serde_json::Value::Number(number) if number.is_i64() || number.is_u64() => Some(number.to_string()),
        _ => None,
    }
}

/// Registers a `jwt` guard for host user type `U` under a name (PHP's `auth.guards.<name>` with
/// `driver => jwt`). Add it after [`JwtServiceProvider`](crate::JwtServiceProvider).
///
/// One guard per user type: a second guard for the same `U`, or a second guard of the same name,
/// stops the boot.
pub struct JwtGuardServiceProvider<U> {
    name: String,
    options: GuardOptions,
    user: PhantomData<fn() -> U>,
}

impl<U> std::fmt::Debug for JwtGuardServiceProvider<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtGuardServiceProvider")
            .field("name", &self.name)
            .field("options", &self.options)
            .finish()
    }
}

impl<U: JwtUser> JwtGuardServiceProvider<U> {
    /// A guard named `name`, with the global settings.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            options: GuardOptions::default(),
            user: PhantomData,
        }
    }

    /// Tokens for this guard carry `audience` (give each guard its own, or one guard's tokens
    /// authenticate on another).
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.options.audience = Some(audience.into());
        self
    }

    /// The scope a token needs (default `access`).
    #[must_use]
    pub fn scope(mut self, scope: impl Into<Scope>) -> Self {
        self.options.scope = Some(scope.into().as_str().to_owned());
        self
    }

    /// Whether revoked tokens are refused (default `JWT_CHECK_DENYLIST`).
    #[must_use]
    pub fn check_denylist(mut self, check: bool) -> Self {
        self.options.check_denylist = Some(check);
        self
    }
}

impl<U: JwtUser> ServiceProvider for JwtGuardServiceProvider<U> {
    fn config(&self, _config: &mut Config, _env: &Env) {}

    fn register(&self, app: &mut Registrar) {
        app.instance(JwtGuard::<U>::new(self.name.clone()));
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let registry = app.resolve::<GuardRegistry>().await?;
        registry.register(&self.name, self.options.clone())?;
        registry.claim_user_type(TypeId::of::<U>(), &self.name)?;
        Ok(())
    }
}

/// The verified caller of a service token: its `iss` is the identity.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceIdentity {
    claims: Claims,
    issuer: String,
}

impl ServiceIdentity {
    /// The caller of `claims`.
    ///
    /// Fails with `ClaimMismatch` when `iss` isn't a string.
    pub fn from_claims(claims: &Claims) -> Result<Self, JwtError> {
        Ok(Self {
            issuer: claims.string("iss")?.to_owned(),
            claims: claims.clone(),
        })
    }

    /// The calling service (`iss`).
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The token's claims.
    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    /// The token's `sub`, `None` when it carries none or a non-string one.
    pub fn subject(&self) -> Option<&str> {
        self.claims.get_str("sub")
    }
}

impl Authenticatable for ServiceIdentity {
    type Id = String;

    fn auth_id(&self) -> String {
        self.issuer.clone()
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// The `service-jwt` request guard: authenticates a calling service by its HS256 token. Use it
/// with `Authenticate::via::<ServiceGuard>()`; the handler reads the [`ServiceIdentity`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ServiceGuard {
    check_denylist: Option<bool>,
}

impl ServiceGuard {
    /// A guard with the denylist check set explicitly (default `JWT_SERVICE_CHECK_DENYLIST`).
    /// Register it with `app.instance(ServiceGuard::with_denylist_check(true))` to override.
    pub fn with_denylist_check(check: bool) -> Self {
        Self {
            check_denylist: Some(check),
        }
    }

    /// The verified claims of the request's calling service, `None` when it isn't one.
    ///
    /// # Errors
    ///
    /// Fails as the guard does, on a misconfiguration.
    pub async fn claims(request: &Request) -> laravel::Result<Option<Claims>> {
        let guard = package_toolkit_for_rust_laravel::app::resolve::<Self>().await?;
        Ok(guard.resolve(request).await?.map(|identity| identity.claims))
    }

    async fn resolve(&self, request: &Request) -> laravel::Result<Option<ServiceIdentity>> {
        let Some(token) = request.bearer_token() else {
            return Ok(None);
        };
        laravel::once_for((self.check_denylist, token.to_owned()), |(check, token)| async move {
            authenticate_service(check, &token).await
        })
        .await
    }
}

impl RequestGuard for ServiceGuard {
    type User = ServiceIdentity;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<ServiceIdentity>> {
        self.resolve(request).await
    }
}

async fn authenticate_service(check: Option<bool>, token: &str) -> laravel::Result<Option<ServiceIdentity>> {
    let api = crate::jwt().await?;
    let check = match check {
        Some(check) => check,
        None => laravel::config().section::<crate::JwtConfig>().service_check_denylist,
    };
    let verified = async {
        let claims = api.verify_service_token(token).await?;
        if check {
            crate::actions::CheckRevocation::new(api.denylist().await?)
                .execute(&claims)
                .await?;
        }
        ServiceIdentity::from_claims(&claims)
    }
    .await;
    match verified {
        Ok(identity) => Ok(Some(identity)),
        Err(error) if error.is_rejection() => Ok(None),
        Err(error) => Err(error.into()),
    }
}
