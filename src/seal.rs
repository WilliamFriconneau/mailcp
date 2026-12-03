//! Encryption at rest of the secrets kept in the state file (mailbox passwords and refresh tokens) and of the safety
//! copies of what the tools change or delete: XChaCha20-Poly1305 with a 32-byte key in a key file (by default
//! `state.key` next to the state; the Home Assistant add-on keeps it in `/share/mailcp`, outside its own backups),
//! created at the first start with mode 0600 in a folder of mode 0700. A sealed value reads
//! `enc:v2:<base64 of nonce (24 bytes) + ciphertext>`. The ciphertext is bound to where it is kept (the account and the
//! field, as associated data), so that a sealed value copied into another account or field does not open there. The
//! first version, `enc:v1:`, had no such binding: it is still read, and is written again as `enc:v2:` at the next start.
//!
//! Where the key is kept is a choice of the deployment (`MAILCP_KEY_FILE`). With the key next to the state, a copy of the
//! whole directory holds both; with the key elsewhere, a copy of the data directory alone (the add-on backup) does not
//! give the secrets away. Either way a copy of `state.json` alone, or a screenshot of it, does not.

use crate::util::{self, Res};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use std::path::{Path, PathBuf};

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
    let wrong = || {
        "a stored secret cannot be decrypted: the key file does not match state.json (restore the key that goes with it, or see reset_secrets in the documentation)"
            .to_string()
    };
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

/// Where the key lives and what to do about it at the start.
#[derive(Clone, Debug)]
pub struct KeyPlan {
    /// The key file.
    pub file: PathBuf,
    /// The place earlier versions kept the key (`<data dir>/state.key`), moved to `file` at the start when `file` is
    /// elsewhere and does not exist yet.
    pub legacy: Option<PathBuf>,
    /// The escape hatch: if the key cannot open the secrets, start over with a new key and empty secrets.
    pub reset: bool,
}

impl KeyPlan {
    /// The key next to the state, as before: no move, no reset.
    #[cfg(test)]
    pub fn beside(dir: &Path) -> KeyPlan {
        KeyPlan {
            file: dir.join("state.key"),
            legacy: None,
            reset: false,
        }
    }
}

/// Creates `dir` with mode 0700 when it is missing; a folder that exists is left as it is.
pub fn ensure_private_dir(dir: &Path) -> Res<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))
}

fn sync_dir(path: &Path) {
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        // Some file systems refuse it: a removal or a rename that is done must not become an error.
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
}

fn write_new_key(path: &Path) -> Res<SealKey> {
    let key = util::random_bytes::<32>();
    if let Some(dir) = path.parent() {
        ensure_private_dir(dir)?;
    }
    util::write_private_atomic(path, &key)?;
    Ok(key)
}

/// Whether two paths lead to ONE file on disk: the same canonical path (`..`, symlinks resolved), or the same device and
/// inode (hard links). A path that does not exist is the same as nothing.
fn same_file(a: &Path, b: &Path) -> bool {
    if let (Ok(x), Ok(y)) = (std::fs::canonicalize(a), std::fs::canonicalize(b))
        && x == y
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(x), Ok(y)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return x.dev() == y.dev() && x.ino() == y.ino();
        }
    }
    false
}

/// Moves the key of an earlier version to the configured place: copied whole (written and synced), read back and
/// compared, and only then is the old file removed. A crash between the two leaves both files, equal: the next start
/// finishes the removal. Two different keys are an error and nothing is touched.
fn migrate_legacy(plan: &KeyPlan) -> Res<()> {
    let Some(old) = plan.legacy.as_ref().filter(|o| o.exists()) else {
        return Ok(());
    };
    // The same file under another spelling (`<data>/../data/state.key`, a symlinked folder, a link to the file, a hard
    // link) is not "an old copy": removing it would destroy the key. Nothing is touched.
    if same_file(old, &plan.file) {
        return Ok(());
    }
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("cannot read {}: {e}", p.display()));
    let old_raw = read(old)?;
    if SealKey::try_from(old_raw.as_slice()).is_err() {
        eprintln!(
            "the old key file {} does not hold 32 bytes: it is left as it is and not used",
            old.display()
        );
        return Ok(());
    }
    if plan.file.exists() {
        if read(&plan.file)? != old_raw {
            return Err(format!(
                "two different encryption keys exist, {} and {}: nothing was changed. Keep the one that goes with state.json and delete the other",
                plan.file.display(),
                old.display()
            ));
        }
        std::fs::remove_file(old).map_err(|e| format!("cannot remove {}: {e}", old.display()))?;
        sync_dir(old);
        eprintln!("the old key file {} was a copy of the key file: removed", old.display());
        return Ok(());
    }
    if let Some(dir) = plan.file.parent() {
        ensure_private_dir(dir)?;
    }
    util::write_private_atomic(&plan.file, &old_raw)?;
    if read(&plan.file)? != old_raw {
        let _ = std::fs::remove_file(&plan.file);
        return Err(format!(
            "the copy of the key to {} did not read back the same: nothing was changed",
            plan.file.display()
        ));
    }
    std::fs::remove_file(old).map_err(|e| format!("cannot remove {}: {e}", old.display()))?;
    sync_dir(old);
    eprintln!(
        "the encryption key moved from {} to {}",
        old.display(),
        plan.file.display()
    );
    Ok(())
}

/// What `open_key` did, besides giving the key.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyOutcome {
    /// The key is the one of the file (made now if there was none and nothing was sealed).
    Ready,
    /// A new key replaced one that could not open the secrets: every sealed secret is to be emptied.
    Reset,
}

/// The key to use at the start: the earlier place is migrated, then the key file is read (or made when nothing is sealed
/// yet). If the secrets cannot be opened (the key is missing, damaged or another one) it is an error that says what to do,
/// unless `plan.reset`: then a new key is made and `Reset` says every sealed secret must be emptied. `opens` tells whether a
/// key opens the sealed secrets; a reset is not done when the key does, so that an option left on does not empty the
/// secrets at every start.
pub fn open_key(plan: &KeyPlan, sealed: bool, opens: &dyn Fn(&SealKey) -> bool) -> Res<(SealKey, KeyOutcome)> {
    migrate_legacy(plan)?;
    if plan.reset && sealed {
        if let Ok(raw) = std::fs::read(&plan.file)
            && let Ok(k) = SealKey::try_from(raw.as_slice())
            && opens(&k)
        {
            eprintln!(
                "reset_secrets is on but the key opens the stored secrets: nothing was emptied. Set it back to false"
            );
            return Ok((k, KeyOutcome::Ready));
        }
        let key = write_new_key(&plan.file)?;
        return Ok((key, KeyOutcome::Reset));
    }
    Ok((load_key(&plan.file, sealed)?, KeyOutcome::Ready))
}

/// The key of `path`. If there is none yet it is made, unless `must_exist`: the state already holds sealed values, and a
/// new key would make them unreadable for good, so that is an error and not a silent new start.
///
/// A key file that is not 32 bytes (an empty one left by a crash, say) protects nothing if no secret is sealed yet, and
/// is then made again; if secrets are sealed it is an explicit error, since they cannot be read without the real key.
pub fn load_key(path: &Path, must_exist: bool) -> Res<SealKey> {
    let how = "restore the key file from where it was kept (the add-on keeps it at /share/mailcp/state.key), or, to start over without those secrets, turn on reset_secrets (MAILCP_RESET_SECRETS=1): that makes a new key, empties every stored password and token and marks the mailboxes to reconnect; turn it off again after the start";
    if path.exists() {
        let raw = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if let Ok(k) = <SealKey>::try_from(raw.as_slice()) {
            return Ok(k);
        }
        if must_exist {
            return Err(format!(
                "{} must hold exactly 32 bytes ({} found) and the state holds encrypted secrets: {how}",
                path.display(),
                raw.len()
            ));
        }
    } else if must_exist {
        return Err(format!(
            "{} is missing but the state holds encrypted secrets: {how}",
            path.display()
        ));
    }
    write_new_key(path)
}

/// The key of an existing file, never making one (to read a safety copy by hand).
pub fn read_key(path: &Path) -> Res<SealKey> {
    let raw = std::fs::read(path).map_err(|e| format!("cannot read the key file {}: {e}", path.display()))?;
    SealKey::try_from(raw.as_slice()).map_err(|_| format!("{} does not hold exactly 32 bytes", path.display()))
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
    fn the_add_on_keeps_the_key_in_share_and_the_documents_say_so() {
        let config = include_str!("../ha-addon/mailcp/config.yaml");
        let run = include_str!("../ha-addon/mailcp/run.sh");
        let sec = include_str!("../SECURITY.md");
        let docs = include_str!("../ha-addon/mailcp/DOCS.md");
        let readme = include_str!("../README.md");
        assert!(config.contains("map:\n  - share:rw"));
        assert!(config.contains("reset_secrets: false") && config.contains("reset_secrets: bool"));
        assert!(run.contains("export MAILCP_KEY_FILE=/share/mailcp/state.key"));
        for (name, t) in [("SECURITY.md", sec), ("DOCS.md", docs)] {
            for want in [
                "/share/mailcp/state.key",
                "reset_secrets",
                "full backup",
                "Share",
                "30 days",
                "180",
                "backup-show",
                "Renew",
            ] {
                assert!(t.contains(want), "{name} must mention {want}");
            }
        }
        assert!(docs.contains("Restore on another machine") && docs.contains("Going back"));
        assert!(
            readme.contains("MAILCP_KEY_FILE")
                && readme.contains("MAILCP_RESET_SECRETS")
                && readme.contains("backup-show")
        );
    }

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mailcp-seal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    fn plan_of(file: PathBuf, legacy: PathBuf) -> KeyPlan {
        KeyPlan {
            file,
            legacy: Some(legacy),
            reset: false,
        }
    }

    /// The names a leftover file of a crash gets: `<name>.old-<stamp>` in the same folder.
    fn set_aside_files(dir: &Path, name: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("dir")
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with(&format!("{name}.old-")))
            })
            .collect();
        v.sort();
        v
    }

    #[cfg(unix)]
    #[test]
    fn the_same_key_file_under_another_name_is_never_removed() {
        use std::os::unix::fs::symlink;
        // Each case: the configured key file and the key of an earlier version are ONE file, written two ways.
        type Make = fn(&Path) -> (PathBuf, PathBuf);
        let cases: [(&str, Make); 6] = [
            ("the same path", |d| (d.join("data/state.key"), d.join("data/state.key"))),
            ("an alias with ..", |d| {
                (d.join("data/../data/state.key"), d.join("data/state.key"))
            }),
            ("an alias with .. on the old side", |d| {
                (d.join("data/state.key"), d.join("data/../data/state.key"))
            }),
            ("a symlinked folder", |d| {
                symlink(d.join("data"), d.join("alias")).expect("link");
                (d.join("alias/state.key"), d.join("data/state.key"))
            }),
            ("a symlink to the file itself", |d| {
                std::fs::create_dir_all(d.join("share")).expect("dir");
                symlink(d.join("data/state.key"), d.join("share/state.key")).expect("link");
                (d.join("share/state.key"), d.join("data/state.key"))
            }),
            ("a hard link", |d| {
                std::fs::create_dir_all(d.join("share")).expect("dir");
                std::fs::hard_link(d.join("data/state.key"), d.join("share/state.key")).expect("link");
                (d.join("share/state.key"), d.join("data/state.key"))
            }),
        ];
        for (i, (what, make)) in cases.iter().enumerate() {
            let d = temp(&format!("alias{i}"));
            std::fs::create_dir_all(d.join("data")).expect("dir");
            let key = util::random_bytes::<32>();
            std::fs::write(d.join("data/state.key"), key).expect("key");
            let (file, legacy) = make(&d);
            let got = open_key(&plan_of(file.clone(), legacy.clone()), true, &|k| *k == key)
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(got.0, key, "{what}");
            assert_eq!(std::fs::read(&file).expect("the key is still there"), key, "{what}");
            assert_eq!(std::fs::read(&legacy).expect("the old name too"), key, "{what}");
            assert_eq!(
                std::fs::read(d.join("data/state.key")).expect("the real file"),
                key,
                "{what}"
            );
            let _ = std::fs::remove_dir_all(&d);
        }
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
