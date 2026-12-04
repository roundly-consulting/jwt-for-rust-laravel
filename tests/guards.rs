//! The `jwt` and `service-jwt` guards, over HTTP.

mod common;

use std::time::Duration;

use common::{NOW, travel_to};
use jwt_for_rust_laravel::{
    AccessTokenRequest, Claims, Json, JsonObject, JwtGuard, JwtGuardServiceProvider, JwtUser, MintRequest,
    ServiceGuard, ServiceIdentity, ServiceTokenRequest, TokenUser, TokenVersion, jwt,
};
use laravel::auth::{Authenticatable, Authenticate};
use laravel::hash::PasswordHash;
use laravel::testing::prelude::*;

/// A host user found by an integer id: 1 is current at token version 3, 2's version can't be
/// read, and 9 is a lookup that answers with the wrong user.
#[derive(Debug, Clone)]
struct Member {
    id: i64,
    version: TokenVersion,
}

impl Authenticatable for Member {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl JwtUser for Member {
    async fn from_claims(claims: &Claims) -> laravel::Result<Option<Self>> {
        // A host lookup is a database query.
        tokio::task::yield_now().await;
        Ok(match claims.subject_key() {
            Some(1) => Some(Self {
                id: 1,
                version: TokenVersion::Current(3),
            }),
            Some(2) => Some(Self {
                id: 2,
                version: TokenVersion::Unavailable,
            }),
            Some(9) => Some(Self {
                id: 10,
                version: TokenVersion::Unchecked,
            }),
            Some(13) => return Err(laravel::Error::msg("the user table is down")),
            _ => None,
        })
    }

    fn token_version(&self) -> TokenVersion {
        self.version
    }
}

async fn me(Authenticated(user): Authenticated<TokenUser>, request: Request) -> laravel::Result<String> {
    let claims = JwtGuard::<TokenUser>::claims(&request)
        .await?
        .map(|claims| claims.get_str("jti").map(str::to_owned));
    Ok(format!(
        "{} {:?} {:?}",
        user.auth_id(),
        user.permissions(),
        claims.flatten().map(|jti| jti.len())
    ))
}

async fn member(Authenticated(user): Authenticated<Member>) -> String {
    user.id.to_string()
}

async fn caller(Authenticated(caller): Authenticated<ServiceIdentity>, request: Request) -> laravel::Result<String> {
    let claims = ServiceGuard::claims(&request).await?;
    Ok(format!(
        "{} {:?} {}",
        caller.issuer(),
        caller.subject(),
        claims
            .and_then(|claims| claims.get_str("scope").map(str::to_owned))
            .unwrap_or_default()
    ))
}

fn create() -> Application {
    common::configure()
        .with_providers(|providers| {
            providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
            providers.add(
                JwtGuardServiceProvider::<Member>::new("members")
                    .audience("members")
                    .scope("member")
                    .check_denylist(false),
            );
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .middleware(Authenticate::via::<JwtGuard<TokenUser>>())
                    .group(|route| {
                        route.get("/me", me);
                    });
                route
                    .middleware(Authenticate::via::<JwtGuard<Member>>())
                    .group(|route| {
                        route.get("/member", member);
                    });
                route.middleware(Authenticate::via::<ServiceGuard>()).group(|route| {
                    route.get("/caller", caller);
                });
            });
        })
        .create()
}

async fn access(request: AccessTokenRequest) -> laravel::Result<String> {
    Ok(jwt().await?.mint_access_token(request).await?.token)
}

#[laravel::test(app = create)]
async fn the_user_guard_authenticates_an_access_token(app: Application) -> laravel::Result<()> {
    let token = access(AccessTokenRequest::new("user-1").permissions(["posts.view"])).await?;
    app.get("/api/me")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("user-1 [\"posts.view\"] Some(36)");

    app.get("/api/me").await.assert_status(401);
    app.get("/api/me").token("not-a-token").await.assert_status(401);
    Ok(())
}

#[laravel::test(app = create)]
async fn the_user_guard_refuses_what_php_refuses(app: Application) -> laravel::Result<()> {
    let api = jwt().await?;
    // Another scope.
    let challenge = api.mint_challenge_token("user-1", JsonObject::new()).await?.token;
    app.get("/api/me").token(&challenge).await.assert_status(401);
    // Another guard's audience.
    let foreign = access(AccessTokenRequest::new("user-1").audience("members")).await?;
    app.get("/api/me").token(&foreign).await.assert_status(401);
    // A denied token.
    let denied = api.mint_access_token(AccessTokenRequest::new("user-1")).await?;
    api.logout(&denied).await?;
    app.get("/api/me").token(&denied.token).await.assert_status(401);
    // Expired.
    let token = access(AccessTokenRequest::new("user-1").ttl(60)).await?;
    app.travel(Duration::from_secs(71));
    app.get("/api/me").token(&token).await.assert_status(401);
    // Permissions that aren't a list of strings: no claims-mode user.
    let mut claims = JsonObject::new();
    claims.insert("permissions", Json::from("all"));
    let odd = api
        .mint(MintRequest::new("user-1", "access", Duration::from_secs(60)).claims(claims))
        .await?;
    app.get("/api/me").token(&odd.token).await.assert_status(401);
    Ok(())
}

#[laravel::test(app = create)]
async fn the_user_guard_fails_closed_on_a_token_without_jti(app: Application) -> laravel::Result<()> {
    common::travel_to(&app, NOW);
    let keys = common::golden("keys");
    let key = crypto_for_rust_laravel::signature::keys::RsaKey::private(common::text(&keys, "private_pem"))?;
    let mut claims = JsonObject::new();
    for (name, value) in [
        ("iss", "jwt-issuer"),
        ("aud", "web"),
        ("sub", "user-1"),
        ("scope", "access"),
    ] {
        claims.insert(name, Json::from(value));
    }
    claims.insert("exp", Json::Int(NOW + 60));
    let token = jwt_for_rust_laravel::jose::Encoder.encode(
        &claims,
        jwt_for_rust_laravel::jose::Key::Rsa(&key),
        crypto_for_rust_laravel::signature::Algorithm::RS256,
        None,
    )?;
    app.get("/api/me").token(&token).await.assert_status(401);
    Ok(())
}

#[laravel::test(app = create)]
async fn a_lookup_guard_checks_identity_scope_and_token_version(app: Application) -> laravel::Result<()> {
    let guard = |subject: &'static str, tv: i64| async move {
        let mut claims = JsonObject::new();
        claims.insert("tv", Json::Int(tv));
        Ok::<_, laravel::Error>(
            jwt()
                .await?
                .guard("members")
                .await?
                .mint(subject, "member", Duration::from_secs(60), claims)
                .await?
                .token,
        )
    };
    app.get("/api/member")
        .token(&guard("1", 3).await?)
        .await
        .assert_ok()
        .assert_see("1");
    // A stale token version.
    app.get("/api/member")
        .token(&guard("1", 2).await?)
        .await
        .assert_status(401);
    // A version that can't be read.
    app.get("/api/member")
        .token(&guard("2", 0).await?)
        .await
        .assert_status(401);
    // A lookup answering with another user.
    app.get("/api/member")
        .token(&guard("9", 0).await?)
        .await
        .assert_status(401);
    // Not a canonical integer.
    app.get("/api/member")
        .token(&guard("01", 3).await?)
        .await
        .assert_status(401);
    // No such user.
    app.get("/api/member")
        .token(&guard("5", 3).await?)
        .await
        .assert_status(401);
    // A failing lookup is the server's error, not "unauthenticated".
    app.get("/api/member")
        .token(&guard("13", 3).await?)
        .await
        .assert_status(500);
    // A users-guard token has the wrong audience and scope.
    let users = access(AccessTokenRequest::new("1").token_version(3)).await?;
    app.get("/api/member").token(&users).await.assert_status(401);
    Ok(())
}

fn without_keys() -> Application {
    common::configure()
        .with_envs([("JWT_PUBLIC_KEY_PATH", "/nonexistent/jwt-public.pem")])
        .with_providers(|providers| {
            providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .middleware(Authenticate::via::<JwtGuard<TokenUser>>())
                    .group(|route| {
                        route.get("/me", me);
                    });
            });
        })
        .create()
}

#[laravel::test(app = without_keys)]
async fn a_missing_key_is_a_server_error_not_a_401(app: Application) -> laravel::Result<()> {
    app.get("/api/me").token("a.b.c").await.assert_status(500);
    Ok(())
}

#[laravel::test(app = create)]
async fn the_service_guard_authenticates_a_calling_service(app: Application) -> laravel::Result<()> {
    let api = jwt().await?;
    let token = api
        .services()
        .issue(ServiceTokenRequest::to("auth").subject("agent-run:1"))
        .await?;
    app.get("/api/caller")
        .token(&token.token)
        .await
        .assert_ok()
        .assert_see("billing Some(\"agent-run:1\") service");

    // Addressed to another service.
    let elsewhere = api.services().issue(ServiceTokenRequest::to("geo")).await?;
    app.get("/api/caller").token(&elsewhere.token).await.assert_status(401);
    // A user token.
    let user = access(AccessTokenRequest::new("user-1")).await?;
    app.get("/api/caller").token(&user).await.assert_status(401);
    // Revocation is off by default.
    api.logout(&token).await?;
    app.get("/api/caller").token(&token.token).await.assert_ok();
    Ok(())
}

fn checking_service_denylist() -> Application {
    common::configure()
        .with_envs([("JWT_SERVICE_CHECK_DENYLIST", "true")])
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.middleware(Authenticate::via::<ServiceGuard>()).group(|route| {
                    route.get("/caller", caller);
                });
            });
        })
        .create()
}

#[laravel::test(app = checking_service_denylist)]
async fn the_service_guard_refuses_a_revoked_token_when_asked(app: Application) -> laravel::Result<()> {
    let api = jwt().await?;
    let token = api.services().issue(ServiceTokenRequest::to("auth")).await?;
    app.get("/api/caller").token(&token.token).await.assert_ok();
    api.logout(&token).await?;
    app.get("/api/caller").token(&token.token).await.assert_status(401);
    Ok(())
}

fn without_service_secret() -> Application {
    common::configure()
        .with_envs([("SERVICE_JWT_SECRET", "")])
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.middleware(Authenticate::via::<ServiceGuard>()).group(|route| {
                    route.get("/caller", caller);
                });
            });
        })
        .create()
}

#[laravel::test(app = without_service_secret)]
async fn a_service_guard_without_a_secret_is_a_server_error(app: Application) -> laravel::Result<()> {
    app.get("/api/caller").token("a.b.c").await.assert_status(500);
    Ok(())
}

#[laravel::test(app = create)]
async fn guards_resolve_by_name(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = jwt().await?;
    let users = api.guard("users").await?;
    assert_eq!(users.audience(), "web");
    assert_eq!(users.settings().scope, "access");
    assert!(users.settings().check_denylist);
    let members = api.guard("members").await?;
    assert_eq!(members.audience(), "members");
    assert!(!members.settings().check_denylist);
    assert_eq!(
        api.guard("clients").await.err().unwrap().to_string(),
        "Auth guard [clients] is not configured with the jwt driver."
    );
    let registry = laravel::resolve::<jwt_for_rust_laravel::GuardRegistry>().await?;
    assert_eq!(registry.names(), ["members", "users"]);
    assert!(
        registry
            .register("users", jwt_for_rust_laravel::GuardOptions::default())
            .is_err()
    );
    let _ = format!("{:?}", JwtGuard::<TokenUser>::new("users"));
    Ok(())
}

fn duplicate_guards() -> Application {
    common::configure()
        .with_providers(|providers| {
            providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
            providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
        })
        .create()
}

#[tokio::test]
async fn a_guard_name_registered_twice_stops_the_boot() {
    let error = duplicate_guards().boot().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Auth guard [users] is registered more than once."),
        "{error}"
    );
}

fn malformed_secrets() -> Application {
    common::configure()
        .with_envs([("SERVICE_JWT_SECRETS", "billing")])
        .create()
}

#[tokio::test]
async fn a_malformed_secret_map_stops_the_boot() {
    let error = malformed_secrets().boot().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("[jwt.service.secrets] must be a comma-separated list"),
        "{error}"
    );
}

#[laravel::test(app = create)]
async fn identities_expose_their_claims(app: Application) -> laravel::Result<()> {
    travel_to(&app, NOW);
    let api = jwt().await?;
    let token = api
        .mint_access_token(AccessTokenRequest::new("user-1").permissions(["posts.view"]))
        .await?;
    let claims = api.verify_user_token(&token.token, None).await?;
    let user = TokenUser::from_claims(&claims)?;
    assert!(jwt_for_rust_laravel::ChecksPermissions::has_permission(
        &user,
        "posts.view"
    ));
    assert!(!jwt_for_rust_laravel::ChecksPermissions::has_permission(
        &user,
        "posts.edit"
    ));
    assert_eq!(user.claims(), &claims);
    assert!(claims.permits("posts.view"));
    assert!(!claims.permits("posts.edit"));
    assert!(user.auth_password().is_none() && user.remember_token().is_none());

    let service = api
        .verify_service_token(&api.services().issue(ServiceTokenRequest::to("auth")).await?.token)
        .await?;
    let identity = ServiceIdentity::from_claims(&service)?;
    assert_eq!(identity.auth_id(), "billing");
    assert_eq!(identity.subject(), None);
    assert_eq!(identity.claims(), &service);
    assert!(identity.auth_password().is_none() && identity.remember_token().is_none());
    Ok(())
}
