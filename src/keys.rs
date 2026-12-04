//! The RS256 key pair user tokens are signed and verified with, and its JWK Set.

use std::path::{Path, PathBuf};

use crypto_for_rust_laravel::jose::Jwk;
use crypto_for_rust_laravel::signature::Algorithm;
use crypto_for_rust_laravel::signature::keys::{PublicKey, RsaKey};
use serde::Serialize;
use tokio::sync::OnceCell;

use crate::error::{JwtError, KeyLoadFailed};

/// The RFC 7517 JWK Set publishing the public key, ready to serve as `/.well-known/jwks.json`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Jwks {
    /// One key: `kty`, `n`, `e`, `alg` (`RS256`), `use` (`sig`) and the `kid` when configured.
    pub keys: Vec<Jwk>,
}

/// The user-token key pair: read lazily from the configured files (each once), or held in
/// memory (what the fake uses).
#[derive(Debug)]
pub struct KeyRepository {
    private_path: Option<PathBuf>,
    public_path: Option<PathBuf>,
    kid: Option<String>,
    private_key: OnceCell<RsaKey>,
    public_key: OnceCell<RsaKey>,
}

impl KeyRepository {
    /// A repository over key files. `None` (or an empty path) means the key isn't configured.
    pub fn new(private_path: Option<PathBuf>, public_path: Option<PathBuf>, kid: Option<String>) -> Self {
        Self {
            private_path: private_path.filter(|path| !path.as_os_str().is_empty()),
            public_path: public_path.filter(|path| !path.as_os_str().is_empty()),
            kid: kid.filter(|kid| !kid.is_empty()),
            private_key: OnceCell::new(),
            public_key: OnceCell::new(),
        }
    }

    /// A repository over an already-loaded private key, with no files behind it. The public half
    /// is derived from it.
    ///
    /// Fails when the key is public only.
    pub fn in_memory(private_key: RsaKey, kid: Option<String>) -> Result<Self, JwtError> {
        if !private_key.is_private() {
            return Err(JwtError::KeyLoadFailed(KeyLoadFailed::PrivateKeyNotConfigured));
        }
        let public = RsaKey::public(private_key.public_pem())
            .map_err(|source| JwtError::KeyLoadFailed(KeyLoadFailed::Unusable { kind: "public", source }))?;
        let repository = Self::new(None, None, kid);
        let _ = repository.private_key.set(private_key);
        let _ = repository.public_key.set(public);
        Ok(repository)
    }

    /// The `kid` minted into token headers and published in the JWK Set.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// The private key.
    ///
    /// Fails with `KeyLoadFailed` when no path is configured, the file is missing or unreadable,
    /// or crypto refuses the key.
    pub async fn private_key(&self) -> Result<&RsaKey, JwtError> {
        self.private_key
            .get_or_try_init(|| async {
                let path = self
                    .private_path
                    .as_deref()
                    .ok_or(JwtError::KeyLoadFailed(KeyLoadFailed::PrivateKeyNotConfigured))?;
                let pem = read(path, "private").await?;
                RsaKey::private(pem).map_err(|source| {
                    JwtError::KeyLoadFailed(KeyLoadFailed::Unusable {
                        kind: "private",
                        source,
                    })
                })
            })
            .await
    }

    /// The public key.
    ///
    /// Fails as [`private_key`](Self::private_key) does.
    pub async fn public_key(&self) -> Result<&RsaKey, JwtError> {
        self.public_key
            .get_or_try_init(|| async {
                let path = self
                    .public_path
                    .as_deref()
                    .ok_or(JwtError::KeyLoadFailed(KeyLoadFailed::PublicKeyNotConfigured))?;
                let pem = read(path, "public").await?;
                RsaKey::public(pem)
                    .map_err(|source| JwtError::KeyLoadFailed(KeyLoadFailed::Unusable { kind: "public", source }))
            })
            .await
    }

    /// The JWK Set of the public key, with `alg: RS256`, `use: sig` and the `kid`.
    ///
    /// Fails as [`public_key`](Self::public_key) does.
    pub async fn jwks(&self) -> Result<Jwks, JwtError> {
        let key = self.public_key().await?;
        let unusable = |source| JwtError::KeyLoadFailed(KeyLoadFailed::Unusable { kind: "public", source });
        let jwk = Jwk::from_public_key(&PublicKey::Rsa(key.clone()))
            .with_alg(Some(Algorithm::RS256))
            .and_then(|jwk| jwk.with_use(Some("sig")))
            .and_then(|jwk| jwk.with_kid(self.kid.as_deref()))
            .map_err(unusable)?;
        Ok(Jwks { keys: vec![jwk] })
    }
}

async fn read(path: &Path, kind: &'static str) -> Result<Vec<u8>, JwtError> {
    let shown = path.display().to_string();
    match tokio::fs::metadata(path).await {
        Ok(metadata) if metadata.is_file() => {}
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(JwtError::KeyLoadFailed(KeyLoadFailed::Unreadable { kind, path: shown }));
        }
        _ => {
            return Err(JwtError::KeyLoadFailed(if kind == "private" {
                KeyLoadFailed::PrivateKeyMissing(shown)
            } else {
                KeyLoadFailed::PublicKeyMissing(shown)
            }));
        }
    }
    tokio::fs::read(path)
        .await
        .map_err(|_| JwtError::KeyLoadFailed(KeyLoadFailed::Unreadable { kind, path: shown }))
}
