//! Claim-based authorization (`JWT_AUTHORIZE_FROM_CLAIMS`): PHP's `Gate::before` hook. Laravel
//! Rust has no global gate hook, so a policy's `before` calls these, and they answer only while
//! the switch is on:
//!
//! ```ignore
//! #[policy]
//! impl PostPolicy {
//!     fn before(user: &TokenUser, ability: &str) -> Option<bool> {
//!         jwt_for_rust_laravel::authorize_from_claims(user, &format!("posts.{ability}"))
//!     }
//!     // ...
//! }
//! ```
//!
//! Both return `Some(true)` on a grant and `None` otherwise (never `Some(false)`), so the
//! policy's own method still decides on a miss, as PHP's hook returns `null`.

use std::any::TypeId;
use std::hash::{DefaultHasher, Hash, Hasher};

use laravel::auth::Authenticatable;
use laravel::context::{self, Context};
use serde::{Deserialize, Serialize};

use crate::claims::Claims;
use crate::guards::{ChecksPermissions, identifier};

/// Claims mode: grants `ability` when it is in the user's own permissions (a [`TokenUser`]'s
/// `permissions` claim, or any [`ChecksPermissions`] identity).
///
/// `None` while `JWT_AUTHORIZE_FROM_CLAIMS` is off, outside the application, or on a miss.
///
/// [`TokenUser`]: crate::TokenUser
pub fn authorize_from_claims<U: ChecksPermissions + ?Sized>(user: &U, ability: &str) -> Option<bool> {
    (enabled() && user.has_permission(ability)).then_some(true)
}

/// Provider mode: a host user looked up from the token's `sub` carries no permissions of its
/// own, so this reads the `permissions` claim of the token a `jwt` guard authenticated this user
/// with on the current request.
///
/// It grants only within that request, for the guard's user type `U` and the user whose id is
/// the token's `sub`; a mistyped claim grants nothing. `None` while `JWT_AUTHORIZE_FROM_CLAIMS`
/// is off, outside a request (a job, a command), or on a miss.
pub fn authorize_from_token<U: Authenticatable>(user: &U, ability: &str) -> Option<bool> {
    if !enabled() {
        return None;
    }
    if !in_request() {
        return None;
    }
    let subject = identifier(&user.auth_id())?;
    let user_type = user_key::<U>();
    context::get_hidden::<Vec<Grant>>(GRANTS)?
        .iter()
        .any(|grant| {
            grant.user == user_type
                && grant.subject == subject
                && grant.permissions.iter().any(|permission| permission == ability)
        })
        .then_some(true)
}

/// The hidden context key of the request's grants.
const GRANTS: &str = "jwt.authorize_from_claims";

/// Remembers the permissions of the token a `jwt` guard just authenticated a `U` with, as a
/// hidden context value, only while `JWT_AUTHORIZE_FROM_CLAIMS` is on. A job dispatched from the
/// request carries it along, but only a request context reads it, so it never grants outside the
/// request. The user type is stored as an opaque key, never as a Rust type path.
pub(crate) fn remember<U: 'static>(subject: &str, claims: &Claims) {
    if !in_request() || !enabled() {
        return;
    }
    let permissions = if claims.has("permissions") {
        claims.list("permissions").unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut grants = context::get_hidden::<Vec<Grant>>(GRANTS).unwrap_or_default();
    grants.push(Grant {
        user: user_key::<U>(),
        subject: subject.to_owned(),
        permissions,
    });
    context::add_hidden(GRANTS, grants);
}

/// An opaque key for user type `U`, unique within this build (`type_name` isn't unique, and it
/// would put a Rust type path into the hidden context that queued jobs carry).
fn user_key<U: 'static>() -> String {
    let mut hasher = DefaultHasher::new();
    TypeId::of::<U>().hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn in_request() -> bool {
    Context::current().is_some_and(|context| context.is_request())
}

fn enabled() -> bool {
    Context::current().is_some() && laravel::config().section::<crate::JwtConfig>().authorize_from_claims
}

#[derive(Serialize, Deserialize)]
struct Grant {
    user: String,
    subject: String,
    permissions: Vec<String>,
}
