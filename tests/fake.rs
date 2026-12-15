//! `JwtFake`: real tokens over an in-memory key pair, recorded for assertions.

mod common;

use std::sync::Arc;
use std::time::Duration;

use jwt_for_rust_laravel::{
    AccessTokenRequest, Json, JsonObject, JwtApi, JwtError, JwtFake, JwtGuard, JwtGuardServiceProvider,
    JwtServiceProvider, MintRequest, ServiceGuard, ServiceIdentity, ServiceTokenRequest, TokenUser, jwt,
};
use laravel::auth::{Authenticatable, Authenticate};
use laravel::testing::prelude::*;

async fn me(Authenticated(user): Authenticated<TokenUser>) -> String {
    user.auth_id()
}

async fn caller(Authenticated(caller): Authenticated<ServiceIdentity>) -> String {
    caller.issuer().to_owned()
}

/// No keys, issuer, audience or service secret configured: the fake fills them in.
fn create() -> Application {
    testing_for_rust_laravel::app::configure(common::DIR, JwtServiceProvider)
        .with_envs([
            ("JWT_SERVICE_NAME", "auth"),
            (
                "SERVICE_JWT_SECRETS",
                "auth:auth-secret-0123456789abcdef0123456789,geo:geo-secret-0123456789abcdef0123456789",
            ),
        ])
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
                route.middleware(Authenticate::via::<ServiceGuard>()).group(|route| {
                    route.get("/caller", caller);
                });
            });
        })
        .create()
}

fn fake(app: &Application) -> Arc<JwtFake> {
    let fake = Arc::new(JwtFake::new().unwrap());
    app.swap_as(fake.clone() as Arc<dyn JwtApi>);
    fake
}

fn claims(pairs: &[(&str, Json)]) -> JsonObject {
    let mut claims = JsonObject::new();
    for (name, value) in pairs {
        claims.insert(*name, value.clone());
    }
    claims
}

#[laravel::test(app = create)]
async fn it_records_what_the_code_under_test_mints(app: Application) -> laravel::Result<()> {
    let fake = fake(&app);
    fake.assert_nothing_minted();
    fake.assert_nothing_issued_to_services();
    fake.assert_nothing_denied();

    let api = jwt().await?;
    let token = api
        .mint_access_token(AccessTokenRequest::new("user-1").email("a@b.test", true))
        .await?;
    api.mint_challenge_token("user-1", JsonObject::new()).await?;
    api.mint_email_verify_token("user-1", "a@b.test").await?;
    api.mint(MintRequest::new("user-1", "reports", Duration::from_secs(60)))
        .await?;
    api.guard("users")
        .await?
        .mint_access_token(AccessTokenRequest::new("user-2"))
        .await?;
    api.services()
        .issue(ServiceTokenRequest::to("billing").claim("run", "r-1"))
        .await?;
    api.logout(&token).await?;

    fake.assert_minted();
    fake.assert_minted_where(|claims| claims.get_str("email") == Some("a@b.test"));
    fake.assert_minted_where(|claims| claims.get_str("scope") == Some("2fa_pending"));
    assert_eq!(fake.minted().len(), 5);
    assert_eq!(fake.minted()[0].token, token);
    assert_eq!(fake.minted()[0].claims.get_str("iss"), Some("jwt-fake-issuer"));
    assert_eq!(fake.minted()[0].claims.get_str("aud"), Some("jwt-fake-audience"));
    fake.assert_service_token_issued(None);
    fake.assert_service_token_issued(Some("billing"));
    fake.assert_service_token_issued_where(Some("billing"), |claims| claims.get_str("run") == Some("r-1"));
    assert_eq!(fake.service_tokens().len(), 1);
    fake.assert_denied(None);
    fake.assert_denied(Some(&token.jti));
    assert_eq!(fake.denied(), std::slice::from_ref(&token.jti));

    // The tokens are real: they verify, and the denied one is revoked.
    let verified = api.verify_user_token(&fake.minted()[1].token.token, None).await?;
    assert_eq!(verified.get_str("scope"), Some("2fa_pending"));
    let revoked = api
        .verify(
            &token.token,
            jwt_for_rust_laravel::VerifyOptions::default().check_denylist(),
        )
        .await
        .unwrap_err();
    assert!(matches!(revoked, JwtError::TokenRevoked { .. }));
    let service = fake.service_tokens()[0].token.token.clone();
    assert!(
        api.verify_service_token(&service).await.is_err(),
        "addressed to billing, not to auth"
    );
    assert_eq!(
        api.public_key().await?.public_pem(),
        fake.public_key().await?.public_pem()
    );
    assert_eq!(api.jwks().await?.keys.len(), 1);
    assert!(format!("{fake:?}").starts_with("JwtFake"));
    Ok(())
}

#[laravel::test(app = create)]
async fn acting_as_returns_a_token_the_guards_accept(app: Application) -> laravel::Result<()> {
    let fake = fake(&app);
    let token = fake
        .acting_as(
            claims(&[
                ("sub", Json::Int(7)),
                ("iss", Json::from("ignored")),
                ("org", Json::Int(1)),
            ]),
            "users",
        )
        .await?;
    app.get("/api/me").token(&token.token).await.assert_ok().assert_see("7");
    fake.assert_nothing_minted();

    let scoped = fake
        .acting_as(
            claims(&[("sub", Json::from("7")), ("scope", Json::from("2fa_pending"))]),
            "users",
        )
        .await?;
    app.get("/api/me").token(&scoped.token).await.assert_status(401);

    assert!(matches!(
        fake.acting_as(claims(&[("sub", Json::Bool(true))]), "users").await,
        Err(JwtError::InvalidRequest(_))
    ));
    assert!(
        fake.acting_as(claims(&[("sub", Json::from("7"))]), "clients")
            .await
            .is_err()
    );

    // A per-issuer secret, then the shared one the fake generated.
    let geo = fake.acting_as_service("geo", JsonObject::new(), None).await?;
    app.get("/api/caller")
        .token(&geo.token)
        .await
        .assert_ok()
        .assert_see("geo");
    let other = fake
        .acting_as_service("billing", JsonObject::new(), Some("elsewhere"))
        .await?;
    app.get("/api/caller").token(&other.token).await.assert_status(401);
    fake.assert_nothing_issued_to_services();
    Ok(())
}

#[laravel::test(app = create)]
#[should_panic(expected = "Expected a matching user token to be minted, but none was.")]
async fn assert_minted_fails_without_a_mint(app: Application) {
    let fake = fake(&app);
    tokio::task::yield_now().await;
    fake.assert_minted();
}

#[laravel::test(app = create)]
#[should_panic(expected = "Expected no user token to be minted, but 1 were.")]
async fn assert_nothing_minted_fails_after_a_mint(app: Application) {
    let fake = fake(&app);
    fake.mint_access_token(AccessTokenRequest::new("1")).await.unwrap();
    fake.assert_nothing_minted();
}

#[laravel::test(app = create)]
#[should_panic(expected = "Expected a matching service token to be issued for [geo], but none was.")]
async fn assert_service_token_issued_names_the_audience(app: Application) {
    let fake = fake(&app);
    fake.issue_service_token(ServiceTokenRequest::to("billing"))
        .await
        .unwrap();
    fake.assert_service_token_issued(Some("geo"));
}

#[laravel::test(app = create)]
#[should_panic(expected = "Expected no service token to be issued, but 1 were.")]
async fn assert_nothing_issued_fails_after_an_issue(app: Application) {
    let fake = fake(&app);
    fake.issue_service_token(ServiceTokenRequest::to("billing"))
        .await
        .unwrap();
    fake.assert_nothing_issued_to_services();
}

#[laravel::test(app = create)]
#[should_panic(expected = "Expected token [abc] to be denylisted, but it was not.")]
async fn assert_denied_names_the_jti(app: Application) {
    let fake = fake(&app);
    tokio::task::yield_now().await;
    fake.assert_denied(Some("abc"));
}

#[laravel::test(app = create)]
#[should_panic(expected = "Expected nothing to be denylisted, but 1 token(s) were.")]
async fn assert_nothing_denied_fails_after_a_denial(app: Application) {
    let fake = fake(&app);
    let token = fake.mint_access_token(AccessTokenRequest::new("1")).await.unwrap();
    fake.denylist().await.unwrap().deny_token(&token).await.unwrap();
    fake.assert_nothing_denied();
}

/// A host's own denylist that already holds `held`.
struct HostDenylist(jwt_for_rust_laravel::InMemoryDenylist);

#[jwt_for_rust_laravel::async_trait]
impl jwt_for_rust_laravel::Denylist for HostDenylist {
    async fn has(&self, jti: &str) -> Result<bool, JwtError> {
        self.0.has(jti).await
    }

    async fn deny(&self, jti: &str, until: laravel::time::Timestamp) -> Result<(), JwtError> {
        self.0.deny(jti, until).await
    }
}

#[laravel::test(app = create)]
async fn the_fake_keeps_a_host_denylist_and_records_through_it(app: Application) -> laravel::Result<()> {
    let host = Arc::new(HostDenylist(jwt_for_rust_laravel::InMemoryDenylist::new(0)));
    let until = laravel::time::Timestamp::from_second(laravel::now().timestamp().as_second() + 600)?;
    jwt_for_rust_laravel::Denylist::deny(&*host, "held", until).await?;
    app.swap_as(host.clone() as Arc<dyn jwt_for_rust_laravel::Denylist>);
    let fake = fake(&app);

    assert!(jwt().await?.denylist().await?.has("held").await?);
    jwt().await?.denylist().await?.deny("fresh", until).await?;
    assert!(jwt_for_rust_laravel::Denylist::has(&*host, "fresh").await?);
    fake.assert_denied(Some("fresh"));
    Ok(())
}
