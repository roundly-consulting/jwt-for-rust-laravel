//! Claim-based authorization (`JWT_AUTHORIZE_FROM_CLAIMS`, PHP's `Gate::before` hook), called
//! from a policy's `before`.

#![allow(
    clippy::used_underscore_binding,
    reason = "policy methods that decide without the user"
)]

mod common;

use std::time::Duration;

use jwt_for_rust_laravel::{
    AccessTokenRequest, Claims, Json, JsonObject, JwtGuard, JwtGuardServiceProvider, JwtUser, MintRequest, TokenUser,
    authorize_from_claims, authorize_from_token, jwt,
};
use laravel::auth::{Authenticatable, Authenticate, Authorizable, policy};
use laravel::hash::PasswordHash;
use laravel::testing::prelude::*;

/// A host user looked up by its integer id (PHP's Eloquent user, provider mode).
#[derive(Debug, Clone)]
struct Member {
    id: i64,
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
    // A host lookup would await a query; this one reads the claims alone.
    #[allow(clippy::unused_async_trait_impl)]
    async fn from_claims(claims: &Claims) -> laravel::Result<Option<Self>> {
        Ok(claims.subject_key().map(|id| Self { id }))
    }
}

struct TokenPostPolicy;

#[policy]
impl TokenPostPolicy {
    fn before(user: &TokenUser, ability: &str) -> Option<bool> {
        authorize_from_claims(user, &format!("posts.{ability}"))
    }

    pub fn view(_user: &TokenUser) -> bool {
        false
    }

    pub fn delete(_user: &TokenUser) -> bool {
        false
    }

    pub fn publish(_user: &TokenUser) -> bool {
        true
    }
}

struct MemberPostPolicy;

#[policy]
impl MemberPostPolicy {
    fn before(user: &Member, ability: &str) -> Option<bool> {
        authorize_from_token(user, &format!("posts.{ability}"))
    }

    pub fn edit(_user: &Member) -> bool {
        false
    }

    pub fn delete(_user: &Member) -> bool {
        false
    }
}

fn token_user(permissions: &[&str]) -> TokenUser {
    let mut claims = JsonObject::new();
    claims.insert("sub", Json::from("user-1"));
    claims.insert(
        "permissions",
        Json::Array(permissions.iter().map(|permission| Json::from(*permission)).collect()),
    );
    TokenUser::from_claims(&Claims::new(claims)).unwrap()
}

async fn abilities(Authenticated(user): Authenticated<Member>) -> laravel::Result<String> {
    let other = Member { id: user.id + 1 };
    Ok(format!(
        "edit={} delete={} other={}",
        user.can(MemberPostPolicy::edit, ()).await?,
        user.can(MemberPostPolicy::delete, ()).await?,
        other.can(MemberPostPolicy::edit, ()).await?,
    ))
}

/// What the guard left in the request's hidden context (which queued jobs carry along).
async fn hidden(Authenticated(_user): Authenticated<Member>) -> laravel::Result<String> {
    Ok(
        laravel::context::get_hidden::<serde_json::Value>("jwt.authorize_from_claims")
            .map_or_else(|| "none".to_owned(), |value| value.to_string()),
    )
}

fn configure(on: bool) -> laravel::foundation::ApplicationBuilder {
    common::configure()
        .with_envs([("JWT_AUTHORIZE_FROM_CLAIMS", if on { "true" } else { "false" })])
        .with_providers(|providers| {
            providers.add(JwtGuardServiceProvider::<Member>::new("members"));
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .middleware(Authenticate::via::<JwtGuard<Member>>())
                    .group(|route| {
                        route.get("/abilities", abilities);
                        route.get("/hidden", hidden);
                    });
            });
        })
}

fn enabled() -> Application {
    configure(true).create()
}

fn disabled() -> Application {
    configure(false).create()
}

#[laravel::test(app = enabled)]
async fn claims_mode_grants_a_listed_ability_and_falls_through_on_a_miss(app: Application) -> laravel::Result<()> {
    let _ = &app;
    assert!(token_user(&["posts.view"]).can(TokenPostPolicy::view, ()).await?);
    assert!(!token_user(&["posts.view"]).can(TokenPostPolicy::delete, ()).await?);
    // A miss returns `None`, so the policy's own method still decides.
    assert!(token_user(&[]).can(TokenPostPolicy::publish, ()).await?);
    assert_eq!(
        authorize_from_claims(&token_user(&["posts.view"]), "posts.view"),
        Some(true)
    );
    assert_eq!(
        authorize_from_claims(&token_user(&["posts.view"]), "posts.delete"),
        None
    );
    Ok(())
}

#[laravel::test(app = disabled)]
async fn nothing_is_granted_from_claims_when_switched_off(app: Application) -> laravel::Result<()> {
    assert!(!token_user(&["posts.view"]).can(TokenPostPolicy::view, ()).await?);
    let token = jwt()
        .await?
        .mint_access_token(AccessTokenRequest::new("7").permissions(["posts.edit"]))
        .await?
        .token;
    app.get("/api/abilities")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("edit=false delete=false other=false");
    Ok(())
}

#[laravel::test(app = enabled)]
async fn provider_mode_grants_from_the_token_that_authenticated_the_user(app: Application) -> laravel::Result<()> {
    let token = jwt()
        .await?
        .mint_access_token(AccessTokenRequest::new("7").permissions(["posts.edit"]))
        .await?
        .token;
    app.get("/api/abilities")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("edit=true delete=false other=false");
    Ok(())
}

#[laravel::test(app = enabled)]
async fn provider_mode_grants_nothing_from_a_mistyped_claim(app: Application) -> laravel::Result<()> {
    let mut claims = JsonObject::new();
    claims.insert("permissions", Json::from("posts.edit"));
    let token = jwt()
        .await?
        .mint(MintRequest::new("7", "access", Duration::from_secs(60)).claims(claims))
        .await?
        .token;
    app.get("/api/abilities")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("edit=false delete=false other=false");
    Ok(())
}

#[laravel::test(app = enabled)]
async fn provider_mode_grants_nothing_without_a_jwt_request(app: Application) -> laravel::Result<()> {
    let _ = &app;
    assert!(!Member { id: 7 }.can(MemberPostPolicy::edit, ()).await?);
    assert_eq!(authorize_from_token(&Member { id: 7 }, "posts.edit"), None);
    Ok(())
}

fn junk() -> Application {
    common::configure()
        .with_envs([("JWT_AUTHORIZE_FROM_CLAIMS", "disabled")])
        .create()
}

/// Strict, as PHP: a value that isn't a boolean stops the application instead of reading as off.
#[test]
fn a_switch_that_is_not_a_boolean_stops_the_application() {
    let panic = std::panic::catch_unwind(junk).unwrap_err();
    let message = panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
        .unwrap_or_default();
    assert!(message.contains("JWT_AUTHORIZE_FROM_CLAIMS"), "{message}");
}

#[laravel::test(app = disabled)]
async fn nothing_is_kept_in_hidden_context_when_switched_off(app: Application) -> laravel::Result<()> {
    let token = jwt()
        .await?
        .mint_access_token(AccessTokenRequest::new("7").permissions(["posts.edit"]))
        .await?
        .token;
    app.get("/api/hidden")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("none");
    Ok(())
}

#[laravel::test(app = enabled)]
async fn the_hidden_grants_hold_no_rust_type_path(app: Application) -> laravel::Result<()> {
    let token = jwt()
        .await?
        .mint_access_token(AccessTokenRequest::new("7").permissions(["posts.edit"]))
        .await?
        .token;
    let response = app.get("/api/hidden").token(&token).await;
    response.assert_ok().assert_see("posts.edit");
    let body = response.text();
    assert!(!body.contains("::") && !body.contains("Member"), "{body}");
    Ok(())
}
