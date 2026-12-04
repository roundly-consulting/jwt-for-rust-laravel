//! The compact-JWS boundary: [`Encoder`] signs a claim set, [`Decoder`] verifies a token.
//!
//! The serialisation and signature math are crypto's (`Jws`); this module pairs the key with the
//! algorithm (an RS256 token only with an RSA key, an HS256 token only with an HMAC secret), adds
//! the two JWT header policies (`crit` refused, `typ` must say JWT when present), and turns every
//! crypto failure into the PHP twin's exception and message.

use std::time::Duration;

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::error::CryptoError;
use crypto_for_rust_laravel::jose::{Json, JsonObject, Jws};
use crypto_for_rust_laravel::signature::keys::{HmacSecret, RsaKey};
use crypto_for_rust_laravel::signature::{Algorithm, Hs, Rs, Signer, Verifier};

use crate::claims::Claims;
use crate::error::{AlgorithmMismatch, JwtError, MalformedToken, claim_error};

/// The longest compact token the package reads, in bytes.
pub const MAX_ENCODED_BYTES: usize = Jws::MAX_ENCODED_BYTES;

/// A key a token is signed or verified with.
#[derive(Debug, Clone, Copy)]
pub enum Key<'a> {
    /// An RSA key (RS256).
    Rsa(&'a RsaKey),
    /// An HMAC secret (HS256).
    Hmac(&'a HmacSecret),
}

/// Signs claim sets into compact JWS tokens.
#[derive(Debug, Clone, Copy, Default)]
pub struct Encoder;

impl Encoder {
    /// Signs `claims` with `key` under `algorithm` (RS256 or HS256), with a `kid` header when
    /// given. The header is `{"typ":"JWT", "kid"?, "alg"}`, byte for byte the PHP twin's.
    ///
    /// Fails with `AlgorithmMismatch` when the key doesn't fit the algorithm,
    /// `UnencodableClaims` when a claim can't be written as JSON, and `MalformedToken` when the
    /// signature can't be produced (a public key, say).
    pub fn encode(
        &self,
        claims: &JsonObject,
        key: Key<'_>,
        algorithm: Algorithm,
        kid: Option<&str>,
    ) -> Result<String, JwtError> {
        let signer = signer(key, algorithm)?;
        if claims.to_php_json().is_none() {
            return Err(JwtError::UnencodableClaims);
        }
        let mut header = JsonObject::new();
        if let Some(kid) = kid {
            header.insert("kid", Json::from(kid));
        }
        Jws.sign(&header, claims, signer.as_ref()).map_err(|error| match error {
            CryptoError::MalformedToken(crypto_for_rust_laravel::error::MalformedToken::Unencodable) => {
                JwtError::UnencodableClaims
            }
            _ => JwtError::MalformedToken(MalformedToken::Signing(algorithm)),
        })
    }
}

/// Verifies compact JWS tokens.
#[derive(Debug, Clone, Copy, Default)]
pub struct Decoder;

impl Decoder {
    /// Verifies `token` against `key` under exactly `expected` and returns its claims.
    ///
    /// The checks run in the PHP twin's order: key/algorithm pairing, length (8192 bytes),
    /// three segments, the header (base64url, JSON, an object), `crit`, `typ`, the pinned `alg`,
    /// the payload, the signature, `exp`, then `nbf`/`iat`, each with `leeway` seconds of grace.
    /// The header never picks the key or the algorithm.
    ///
    /// Fails with the package error for the first check that doesn't hold.
    pub fn decode(&self, token: &str, key: Key<'_>, expected: Algorithm, leeway: u64) -> Result<Claims, JwtError> {
        let verifier = verifier(key, expected)?;
        assert_header_policy(token)?;
        let claims = Jws
            .verify(token, verifier.as_ref(), expected)
            .map_err(|error| match error {
                CryptoError::AlgorithmMismatch(_) => JwtError::AlgorithmMismatch(AlgorithmMismatch::Pinned),
                CryptoError::InvalidSignature => JwtError::InvalidSignature(expected),
                other => JwtError::MalformedToken(MalformedToken::Crypto(other)),
            })?;
        claims
            .assert_temporal(Duration::from_secs(leeway))
            .map_err(|error| match error {
                CryptoError::TokenExpired => JwtError::TokenExpired,
                CryptoError::TokenNotYetValid(reason) => JwtError::TokenNotYetValid(reason),
                other => claim_error(other),
            })?;
        Ok(Claims::from(claims))
    }
}

/// The two JWT header policies, read before the signature so the caller gets the precise reason.
fn assert_header_policy(token: &str) -> Result<(), JwtError> {
    if token.len() > MAX_ENCODED_BYTES {
        return Err(JwtError::MalformedToken(MalformedToken::TooLong));
    }
    let mut parts = token.split('.');
    let (Some(header), Some(_), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(JwtError::MalformedToken(MalformedToken::Segments));
    };
    let bytes = base64url::decode(header).map_err(|_| JwtError::MalformedToken(MalformedToken::HeaderEncoding))?;
    let header = std::str::from_utf8(&bytes)
        .ok()
        .and_then(Json::parse)
        .ok_or(JwtError::MalformedToken(MalformedToken::HeaderJson))?;
    let header = match header {
        // PHP reads `[]` as an empty array, which passes here; crypto refuses it next.
        Json::Array(items) if items.is_empty() => return Ok(()),
        Json::Object(object) if !is_php_list(&object) => object,
        _ => return Err(JwtError::MalformedToken(MalformedToken::HeaderObject)),
    };
    if header.contains_key("crit") {
        return Err(JwtError::UnexpectedCriticalHeader);
    }
    match header.get("typ") {
        None => Ok(()),
        Some(Json::String(typ)) if matches!(typ.to_ascii_lowercase().as_str(), "jwt" | "application/jwt") => Ok(()),
        Some(_) => Err(JwtError::UnexpectedTokenType),
    }
}

/// Whether PHP decodes the object to a non-empty list (`{"0": …, "1": …}`), which it refuses
/// as a header.
fn is_php_list(object: &JsonObject) -> bool {
    !object.is_empty()
        && object
            .iter()
            .enumerate()
            .all(|(index, (key, _))| key == index.to_string())
}

fn signer(key: Key<'_>, algorithm: Algorithm) -> Result<Box<dyn Signer>, JwtError> {
    match (key, algorithm) {
        (Key::Rsa(key), Algorithm::RS256) => Ok(Box::new(Rs::with_key(key.clone()))),
        (Key::Hmac(secret), Algorithm::HS256) => hs(secret).map(|hs| Box::new(hs) as Box<dyn Signer>),
        _ => Err(JwtError::AlgorithmMismatch(AlgorithmMismatch::KeyForAlgorithm(
            algorithm,
        ))),
    }
}

fn verifier(key: Key<'_>, algorithm: Algorithm) -> Result<Box<dyn Verifier>, JwtError> {
    match (key, algorithm) {
        (Key::Rsa(key), Algorithm::RS256) => Ok(Box::new(Rs::with_key(key.clone()))),
        (Key::Hmac(secret), Algorithm::HS256) => hs(secret).map(|hs| Box::new(hs) as Box<dyn Verifier>),
        _ => Err(JwtError::AlgorithmMismatch(AlgorithmMismatch::KeyForAlgorithm(
            algorithm,
        ))),
    }
}

fn hs(secret: &HmacSecret) -> Result<Hs, JwtError> {
    Hs::new(secret, Algorithm::HS256).map_err(JwtError::WeakSecret)
}

/// Reads `value` as an HMAC secret, with the PHP twin's three refusals.
///
/// Fails with `EmptySecret`, `PemAsHmacSecret` (PEM text, after a BOM and whitespace) or
/// `WeakSecret` (crypto's reason: too short, one repeated byte, key material).
pub fn hmac_secret(value: &str) -> Result<HmacSecret, JwtError> {
    HmacSecret::from_bytes(value).map_err(|error| {
        if value.is_empty() {
            JwtError::EmptySecret
        } else if looks_like_pem(value) {
            JwtError::PemAsHmacSecret
        } else {
            JwtError::WeakSecret(error)
        }
    })
}

fn looks_like_pem(value: &str) -> bool {
    let text = value.strip_prefix('\u{feff}').unwrap_or(value);
    // PHP's ltrim(): space, tab, newline, carriage return, NUL and vertical tab.
    text.trim_start_matches([' ', '\t', '\n', '\r', '\0', '\x0b'])
        .starts_with("-----BEGIN")
}
