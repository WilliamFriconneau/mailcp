//! Encryption at rest of the secrets kept in the state file (mailbox passwords and refresh tokens): XChaCha20-Poly1305
//! with a 32-byte key in `state.key` next to the state, created at the first start with mode 0600. A sealed value reads
//! `enc:v2:<base64 of nonce (24 bytes) + ciphertext>`. The ciphertext is bound to where it is kept (the account and the
//! field, as associated data), so that a sealed value copied into another account or field does not open there. The
//! first version, `enc:v1:`, had no such binding: it is still read, and is written again as `enc:v2:` at the next start.
//!
//! The key sits in the same directory as the file it protects, so a copy of the whole directory (a Home Assistant
//! backup) holds both: this keeps a copy of `state.json` alone, or a screenshot of it, from giving the secrets away.

use crate::util::{self, Res};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use std::path::Path;

const PREFIX_V1: &str = "enc:v1:";
const PREFIX: &str = "enc:v2:";
pub type SealKey = [u8; 32];

/// Whether a stored value is sealed (as opposed to a secret still in clear, from an earlier version).
pub fn is_sealed(v: &str) -> bool {
    v.starts_with(PREFIX) || v.starts_with(PREFIX_V1)
}

/// Whether a stored non-empty value must be written again: in clear, or sealed without the binding of `enc:v2:`.
pub fn needs_rewrite(v: &str) -> bool {
    !v.is_empty() && !v.starts_with(PREFIX)
}

/// `aad`: where the value is kept, e.g. `account/ann/gmail/password`.
pub fn seal(key: &SealKey, aad: &str, plain: &str) -> Res<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    let nonce = util::random_bytes::<24>();
    let ct = XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "cannot encrypt a secret".to_string())?;
    let mut blob = nonce.to_vec();
    blob.extend(ct);
    Ok(format!("{PREFIX}{}", STANDARD.encode(blob)))
}

/// A value as the first version wrote it (no associated data), to test the reading of the old files.
#[cfg(test)]
pub fn seal_v1(key: &SealKey, plain: &str) -> String {
    let nonce = util::random_bytes::<24>();
    let ct = XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(XNonce::from_slice(&nonce), plain.as_bytes())
        .expect("encrypt");
    let mut blob = nonce.to_vec();
    blob.extend(ct);
    format!("{PREFIX_V1}{}", STANDARD.encode(blob))
}

/// The clear text of a sealed value. A value that is not sealed is returned as it is (the file of an earlier version).
pub fn unseal(key: &SealKey, aad: &str, v: &str) -> Res<String> {
    let (b64, aad) = if let Some(b) = v.strip_prefix(PREFIX) {
        (b, aad)
    } else if let Some(b) = v.strip_prefix(PREFIX_V1) {
        (b, "")
    } else {
        return Ok(v.to_string());
    };
    let wrong = || "a stored secret cannot be decrypted: state.key does not match state.json".to_string();
    let blob = STANDARD.decode(b64).map_err(|_| wrong())?;
    if blob.len() < 24 + 16 {
        return Err(wrong());
    }
    let (nonce, ct) = blob.split_at(24);
    let plain = XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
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
        let a = seal(&key, "a/f", "1//refresh-token-fake").expect("seal");
        let b = seal(&key, "a/f", "1//refresh-token-fake").expect("seal");
        assert!(a.starts_with("enc:v2:") && !a.contains("refresh-token"));
        assert_ne!(a, b, "a fresh nonce every time");
        assert_eq!(unseal(&key, "a/f", &a).expect("open"), "1//refresh-token-fake");
        assert_eq!(seal(&key, "a/f", "").expect("empty"), "", "nothing to hide");
        assert_eq!(
            unseal(&key, "a/f", "plain old password").expect("legacy"),
            "plain old password"
        );
    }

    #[test]
    fn a_value_is_bound_to_its_place_and_the_first_version_is_still_read() {
        let key = util::random_bytes::<32>();
        let s = seal(&key, "account/ann/gmail/password", "pw-fake").expect("seal");
        assert_eq!(unseal(&key, "account/ann/gmail/password", &s).expect("here"), "pw-fake");
        // Copied to another account or another field of the same account: it does not open.
        assert!(unseal(&key, "account/ann/other/password", &s).is_err());
        assert!(unseal(&key, "account/ann/gmail/refresh_token", &s).is_err());
        // A value of the first version (no associated data) is read wherever it is, and flagged for a rewrite.
        let v1 = seal_v1(&key, "old-fake");
        assert_eq!(unseal(&key, "account/ann/gmail/password", &v1).expect("v1"), "old-fake");
        assert!(needs_rewrite(&v1) && needs_rewrite("clear") && !needs_rewrite(&s) && !needs_rewrite(""));
        assert!(is_sealed(&v1) && is_sealed(&s));
    }

    #[test]
    fn a_wrong_key_or_a_damaged_value_is_an_error_never_an_empty_secret() {
        let (k1, k2) = (util::random_bytes::<32>(), util::random_bytes::<32>());
        let s = seal(&k1, "x", "secret").expect("seal");
        assert!(unseal(&k2, "x", &s).is_err());
        assert!(unseal(&k1, "x", &format!("{}A", s)).is_err() || unseal(&k1, "x", &s[..s.len() - 4]).is_err());
        assert!(unseal(&k1, "x", "enc:v1:AAAA").is_err());
        assert!(unseal(&k1, "x", "enc:v2:!!!").is_err());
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
