//! Small helpers: the clock, token ids and key paths.

use std::path::{Path, PathBuf};

use laravel::time::Timestamp;

use crate::error::JwtError;

/// The current time: the application's clock (which tests travel) inside an application, the
/// system clock outside one.
pub(crate) fn now() -> Timestamp {
    if laravel::context::Context::current().is_some() {
        return laravel::now().timestamp();
    }
    Timestamp::now()
}

/// A random version 4 UUID, the PHP twin's `Str::uuid()`, from crypto's CSPRNG.
pub(crate) fn uuid() -> Result<String, JwtError> {
    let bytes =
        crypto_for_rust_laravel::random::bytes(16).map_err(|error| JwtError::Framework(laravel::Error::from(error)))?;
    let mut uuid = [0_u8; 16];
    for (slot, byte) in uuid.iter_mut().zip(bytes) {
        *slot = byte;
    }
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    Ok(laravel::str::Uuid::from_bytes(uuid).hyphenated().to_string())
}

/// A key path anchored at the application's base path when relative, as the PHP twin's
/// `KeyPath::resolve`: an absolute path (`/…`, `C:\…`, `C:/…`) and an empty one stay as given.
pub fn resolve_key_path(path: &str, base: &Path) -> PathBuf {
    if path.is_empty() || is_absolute(path) {
        return PathBuf::from(path);
    }
    base.join(path)
}

fn is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || (cfg!(windows) && path.starts_with('\\'))
        || (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/'))
}
