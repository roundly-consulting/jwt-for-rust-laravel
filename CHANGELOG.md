# Changelog

All notable changes to `jwt-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- Port of `jwt-for-laravel` 2.1.0: RS256 user tokens (access, `2fa_pending`, `email_verify`, custom scopes) with
  `kid`, HS256 service tokens (shared or per-issuer secrets, per-call TTL and subject, issuer allow-list), and a
  wire format pinned byte for byte by the PHP twin's contract goldens.
- `JwtGuard<U>` + `JwtGuardServiceProvider<U>` (`jwt` guards per host user type, token-version checks) and
  `ServiceGuard` for `Authenticate::via`.
- `jti` denylist on a cache store, `TokenRevoked` with the `token_revoked` code (en + sk).
- Events `UserTokenIssued`, `ServiceTokenIssued`, `TokenDenied`, `TokenVerificationFailed`.
- `jwt:generate-keys {--force}`.
- `JwtFake` with `acting_as` / `acting_as_service` and `assert_*` helpers.
