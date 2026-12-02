//! Encryption at rest of the secrets kept in the state file (mailbox passwords and refresh tokens): XChaCha20-Poly1305
//! with a 32-byte key in `state.key` next to the state, created at the first start with mode 0600. A sealed value reads
//! `enc:v1:<base64 of nonce (24 bytes) + ciphertext>`.
//!
//! The key sits in the same directory as the file it protects, so a copy of the whole directory (a Home Assistant
//! backup) holds both: this keeps a copy of `state.json` alone, or a screenshot of it, from giving the secrets away.

use crate::util::{self, Res};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use std::path::Path;

pub const PREFIX: &str = "enc:v1:";
pub type SealKey = [u8; 32];

/// Whether a stored value is sealed (as opposed to a secret still in clear, from an earlier version).
pub fn is_sealed(v: &str) -> bool {
    v.starts_with(PREFIX)
}

pub fn seal(key: &SealKey, plain: &str) -> Res<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    let nonce = util::random_bytes::<24>();
    let ct = XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(XNonce::from_slice(&nonce), plain.as_bytes())
        .map_err(|_| "cannot encrypt a secret".to_string())?;
    let mut blob = nonce.to_vec();
    blob.extend(ct);
    Ok(format!("{PREFIX}{}", STANDARD.encode(blob)))
}

/// The clear text of a sealed value. A value that is not sealed is returned as it is (the file of an earlier version).
pub fn unseal(key: &SealKey, v: &str) -> Res<String> {
    let Some(b64) = v.strip_prefix(PREFIX) else {
        return Ok(v.to_string());
    };
    let wrong = || "a stored secret cannot be decrypted: state.key does not match state.json".to_string();
    let blob = STANDARD.decode(b64).map_err(|_| wrong())?;
    if blob.len() < 24 + 16 {
        return Err(wrong());
    }
    let (nonce, ct) = blob.split_at(24);
    let plain = XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(XNonce::from_slice(nonce), ct)
        .map_err(|_| wrong())?;
    String::from_utf8(plain).map_err(|_| wrong())
}

/// The key of `path`. If there is none yet it is made, unless `must_exist`: the state already holds sealed values, and a
/// new key would make them unreadable for good, so that is an error and not a silent new start.
///
/// A key file that is not 32 bytes (an empty one left by a crash, say) protects nothing if no secret is sealed yet, and
/// is then made again; if secrets are sealed it is an explicit error, since they cannot be read without the real key.
pub fn load_key(path: &Path, must_exist: bool) -> Res<SealKey> {
    if path.exists() {
        let raw = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if let Ok(k) = <SealKey>::try_from(raw.as_slice()) {
            return Ok(k);
        }
        if must_exist {
            return Err(format!(
                "{} must hold exactly 32 bytes ({} found) and the state holds encrypted secrets: restore it from the backup",
                path.display(),
                raw.len()
            ));
        }
    } else if must_exist {
        return Err(format!(
            "{} is missing but the state holds encrypted secrets: restore it from the backup",
            path.display()
        ));
    }
    let key = util::random_bytes::<32>();
    util::write_private_atomic(path, &key)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documents_describe_the_encryption_and_no_longer_claim_clear_storage() {
        let sec = include_str!("../SECURITY.md");
        let docs = include_str!("../ha-addon/mailcp/DOCS.md");
        for (name, t) in [("SECURITY.md", sec), ("DOCS.md", docs)] {
            assert!(t.contains("XChaCha20-Poly1305") && t.contains("state.key"), "{name}");
            assert!(t.contains("backup"), "{name} says the key is in the backups");
            for stale in ["in clear, in `state.json`", "**in clear**", "kept the same way (clear"] {
                assert!(!t.contains(stale), "{name} still says: {stale}");
            }
        }
        assert!(sec.contains("stops the start") && sec.contains("Migration is automatic"));
        assert!(docs.contains("must start with `https://`") && docs.contains("even `localhost`"));
    }

    #[test]
    fn a_secret_round_trips_and_each_seal_is_different() {
        let key = util::random_bytes::<32>();
        let a = seal(&key, "1//refresh-token-fake").expect("seal");
        let b = seal(&key, "1//refresh-token-fake").expect("seal");
        assert!(a.starts_with("enc:v1:") && !a.contains("refresh-token"));
        assert_ne!(a, b, "a fresh nonce every time");
        assert_eq!(unseal(&key, &a).expect("open"), "1//refresh-token-fake");
        assert_eq!(seal(&key, "").expect("empty"), "", "nothing to hide");
        assert_eq!(
            unseal(&key, "plain old password").expect("legacy"),
            "plain old password"
        );
    }

    #[test]
    fn a_wrong_key_or_a_damaged_value_is_an_error_never_an_empty_secret() {
        let (k1, k2) = (util::random_bytes::<32>(), util::random_bytes::<32>());
        let s = seal(&k1, "secret").expect("seal");
        assert!(unseal(&k2, &s).is_err());
        assert!(unseal(&k1, &format!("{}A", s)).is_err() || unseal(&k1, &s[..s.len() - 4]).is_err());
        assert!(unseal(&k1, "enc:v1:AAAA").is_err());
        assert!(unseal(&k1, "enc:v1:!!!").is_err());
    }

    #[test]
    fn the_key_is_made_once_with_mode_0600_and_never_replaced() {
        let dir = std::env::temp_dir().join(format!("mailcp-seal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let p = dir.join("state.key");
        assert!(load_key(&p, true).is_err(), "sealed values but no key: not a new start");
        let k = load_key(&p, false).expect("made");
        assert_eq!(std::fs::read(&p).expect("read").len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).expect("meta").permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(load_key(&p, false).expect("again"), k);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_or_cut_key_left_by_a_crash_is_remade_only_when_nothing_is_sealed() {
        let dir = std::env::temp_dir().join(format!("mailcp-seal-crash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let p = dir.join("state.key");
        for junk in [&b""[..], b"short"] {
            std::fs::write(&p, junk).expect("write");
            // Secrets are sealed: an explicit error, and the file is left as it is.
            let e = load_key(&p, true).expect_err("explicit error");
            assert!(e.contains("32 bytes") && e.contains("restore"), "{e}");
            assert_eq!(std::fs::read(&p).expect("read"), junk);
            // Nothing sealed: a new key, written whole and private.
            let k = load_key(&p, false).expect("remade");
            assert_eq!(std::fs::read(&p).expect("read"), k);
            assert_eq!(load_key(&p, true).expect("kept"), k);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&p).expect("meta").permissions().mode() & 0o777, 0o600);
            }
            assert!(!dir.join("state.key.tmp").exists(), "no temp file left");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
