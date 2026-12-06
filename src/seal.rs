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

/// Where the Home Assistant add-on keeps the key (`run.sh` exports it as `MAILCP_KEY_FILE`).
pub const ADDON_KEY_FILE: &str = "/share/mailcp/state.key";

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
        return Err(wrong().into());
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
    String::from_utf8(plain).map_err(|_| wrong().into())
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
        .map_err(|e| format!("cannot create {}: {e}", dir.display()).into())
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
pub fn same_file(a: &Path, b: &Path) -> bool {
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

/// Renames a file that must not be overwritten without a trace to `<name>.old-<date>-<time>` (mode 0600), in the same
/// folder; a name already taken gets `-2`, `-3`... Returns the new name. The mode is set on the file BEFORE the rename,
/// so that the key is never readable by others under its new name; a mode that cannot be set is said on the error output.
fn set_aside(path: &Path) -> Res<PathBuf> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let mut target = path.with_file_name(format!("{name}.old-{stamp}"));
    let mut n = 2;
    while std::fs::symlink_metadata(&target).is_ok() {
        target = path.with_file_name(format!("{name}.old-{stamp}-{n}"));
        n += 1;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A symlink is renamed as it is; the permissions of what it points to are not ours to change.
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
            && let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        {
            eprintln!(
                "warning: cannot set the mode 0600 on {} before keeping it as {}: {e}",
                path.display(),
                target.display()
            );
        }
    }
    std::fs::rename(path, &target)
        .map_err(|e| format!("cannot rename {} to {}: {e}", path.display(), target.display()))?;
    sync_dir(path);
    Ok(target)
}

/// What is encrypted with a key, and whether a key opens it: the secrets of `state.json` and the safety copies. A copy
/// is checked on one sample, which bounds the cost; a key that opens it is taken to open them all.
pub struct Probe<'a> {
    /// `state.json` holds at least one sealed secret.
    pub secrets: bool,
    /// At least one sealed safety copy exists.
    pub copies: bool,
    /// Whether a key opens every sealed secret of `state.json`.
    pub opens_secrets: &'a dyn Fn(&SealKey) -> bool,
    /// Whether a key opens the sample sealed copy.
    pub opens_copy: &'a dyn Fn(&SealKey) -> bool,
}

impl Probe<'_> {
    /// Anything is encrypted: a new key would make it unreadable for good.
    pub fn sealed(&self) -> bool {
        self.secrets || self.copies
    }

    /// The key opens everything that is encrypted.
    fn opens(&self, k: &SealKey) -> bool {
        (!self.secrets || (self.opens_secrets)(k)) && (!self.copies || (self.opens_copy)(k))
    }

    /// For the messages: "the stored secrets", "the safety copies" or both.
    fn what(&self) -> &'static str {
        match (self.secrets, self.copies) {
            (true, true) => "the stored secrets and the safety copies",
            (false, true) => "the safety copies",
            _ => "the stored secrets",
        }
    }
}

#[cfg(test)]
impl<'a> Probe<'a> {
    /// Only the secrets of `state.json` (no safety copy), as the first tests of the key had it.
    pub fn secrets(sealed: bool, opens: &'a dyn Fn(&SealKey) -> bool) -> Probe<'a> {
        Probe {
            secrets: sealed,
            copies: false,
            opens_secrets: opens,
            opens_copy: &|_| true,
        }
    }
}

/// What to say when the two key files differ: what each key opens (checked, not guessed), which one to keep and what to
/// delete.
fn two_keys_error(plan: &KeyPlan, old: &Path, old_key: &SealKey, new_key: &SealKey, probe: &Probe) -> String {
    let (file, old) = (plan.file.display(), old.display());
    let head = format!("two different encryption keys exist, {file} and {old}: nothing was changed.");
    let tail = "Note that reset_secrets does not resolve this state: one of the two files has to be deleted.";
    if !probe.sealed() {
        return format!(
            "{head} Nothing is encrypted yet (no secret in state.json, no sealed safety copy), so neither key is in use: delete {old} to keep {file}. {tail}"
        );
    }
    let opens_of = |k: &SealKey| {
        let word = |ok: bool| if ok { "opens" } else { "does not open" };
        let mut parts = Vec::new();
        if probe.secrets {
            parts.push(format!("{} the stored secrets", word((probe.opens_secrets)(k))));
        }
        if probe.copies {
            parts.push(format!("{} a safety copy", word((probe.opens_copy)(k))));
        }
        parts.join(" and ")
    };
    let facts = format!("{old} {}; {file} {}.", opens_of(old_key), opens_of(new_key));
    let all = format!("opens everything that is encrypted ({})", probe.what());
    match (probe.opens(old_key), probe.opens(new_key)) {
        (true, false) => format!(
            "{head} {facts} {old} is the one that {all}: keep it and delete {file}; the next start moves {old} to {file}. {tail}"
        ),
        (false, true) => format!("{head} {facts} {file} is the one that {all}: keep it and delete {old}. {tail}"),
        _ if probe.secrets => format!(
            "{head} {facts} Neither opens everything. Keep the key that opens the stored secrets and delete the other; what the other one encrypted (the safety copies, for example) can then no longer be read, so keep a copy of that file apart to read them with `MAILCP_KEY_FILE=<that file> mailcp backup-show <copy>` until they are removed (30 days). If neither opens the secrets, restore the key that goes with state.json. {tail}"
        ),
        _ => format!(
            "{head} {facts} Neither opens the safety copy that was checked, so those copies cannot be read whichever you keep: keep one and delete the other. {tail}"
        ),
    }
}

/// Moves the key of an earlier version to the configured place: copied whole (written and synced), read back and
/// compared, and only then is the old file removed. A crash between the two leaves both files, equal: the next start
/// finishes the removal. Two different keys are an error and nothing is touched. The same file under two spellings is
/// left alone. A file at the new place that is not 32 bytes is the leftover of a crash: it is set aside as
/// `.old-<date>-<time>` and the migration goes on.
fn migrate_legacy(plan: &KeyPlan, probe: &Probe) -> Res<()> {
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
    let Ok(old_key) = SealKey::try_from(old_raw.as_slice()) else {
        eprintln!(
            "the old key file {} does not hold 32 bytes: it is left as it is and not used",
            old.display()
        );
        return Ok(());
    };
    if plan.file.exists() {
        let new_raw = read(&plan.file)?;
        if let Ok(new_key) = SealKey::try_from(new_raw.as_slice()) {
            if new_raw != old_raw {
                return Err(two_keys_error(plan, old, &old_key, &new_key, probe).into());
            }
            std::fs::remove_file(old).map_err(|e| format!("cannot remove {}: {e}", old.display()))?;
            sync_dir(old);
            eprintln!("the old key file {} was a copy of the key file: removed", old.display());
            return Ok(());
        }
        // Not a key (empty, cut): what a crash left. The valid old key is the one in use; keep this file, then migrate.
        let aside = set_aside(&plan.file)?;
        eprintln!(
            "the key file {} held {} byte(s), not 32 (a crash, say): kept as {}, and the key of {} is moved in its place",
            plan.file.display(),
            new_raw.len(),
            aside.display(),
            old.display()
        );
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
        )
        .into());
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

/// The key to use at the start: the earlier place is migrated, then the key file is read (or made when nothing at all is
/// encrypted yet: no secret in `state.json`, no sealed safety copy). If what is encrypted cannot be opened (the key is
/// missing, damaged or another one) it is an error that says what to do, unless `plan.reset`: then a new key is made, the
/// old file is kept aside, and `Reset` says every sealed secret must be emptied (the safety copies made with the lost key
/// cannot be read any more). A reset is not done when the key file holds a valid key that opens the stored secrets (or
/// there are none), so that an option left on does not empty them at every start.
pub fn open_key(plan: &KeyPlan, probe: &Probe) -> Res<(SealKey, KeyOutcome)> {
    migrate_legacy(plan, probe)?;
    if plan.reset && probe.sealed() {
        if let Ok(raw) = std::fs::read(&plan.file)
            && let Ok(k) = SealKey::try_from(raw.as_slice())
            && (!probe.secrets || (probe.opens_secrets)(&k))
        {
            eprintln!(
                "reset_secrets is on but the key file holds a valid key that opens the stored secrets: nothing was emptied. Set it back to false"
            );
            return Ok((k, KeyOutcome::Ready));
        }
        // The file that could not open what is encrypted is not overwritten without a trace: it may be the right key,
        // damaged or restored late.
        if std::fs::symlink_metadata(&plan.file).is_ok() {
            let aside = set_aside(&plan.file)?;
            eprintln!(
                "reset_secrets: the key file {} was kept as {}",
                plan.file.display(),
                aside.display()
            );
        }
        let key = write_new_key(&plan.file)?;
        return Ok((key, KeyOutcome::Reset));
    }
    Ok((
        load_key_for(&plan.file, probe.sealed().then(|| probe.what()))?,
        KeyOutcome::Ready,
    ))
}

/// The key files that were set aside next to `path` (`<name>.old-...`), for the messages.
fn kept_next_to(path: &Path) -> Vec<PathBuf> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some(dir) = path
        .parent()
        .map(|d| if d.as_os_str().is_empty() { Path::new(".") } else { d })
    else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with(&format!("{name}.old-")))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The key of `path`. If there is none yet it is made, unless `must_exist`: the state already holds sealed values, and a
/// new key would make them unreadable for good, so that is an error and not a silent new start.
///
/// A key file that is not 32 bytes (an empty one left by a crash, say) protects nothing if nothing is sealed yet, and
/// is then made again; if something is sealed it is an explicit error, since it cannot be read without the real key.
#[cfg(test)]
pub fn load_key(path: &Path, must_exist: bool) -> Res<SealKey> {
    load_key_for(path, must_exist.then_some("the stored secrets"))
}

/// The same, with `sealed` telling what is encrypted (for the message), or `None` when nothing is.
fn load_key_for(path: &Path, sealed: Option<&str>) -> Res<SealKey> {
    let how = |kept: &[PathBuf]| {
        let mut t = "restore the key file from where it was kept (the add-on keeps it at /share/mailcp/state.key), or, to start over without what it protects, turn on reset_secrets (MAILCP_RESET_SECRETS=1): that makes a new key (the old file is kept as state.key.old-<date>-<time>), empties every stored password and token and marks the mailboxes to reconnect, and the safety copies made with the lost key can no longer be read; turn it off again after the start".to_string();
        if !kept.is_empty() {
            let list: Vec<String> = kept.iter().map(|p| p.display().to_string()).collect();
            t.push_str(&format!(
                ". A key file kept earlier is next to it: {} (it may be the right one: put it back under the name {} to try it)",
                list.join(", "),
                path.display()
            ));
        }
        t
    };
    if path.exists() {
        let raw = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if let Ok(k) = <SealKey>::try_from(raw.as_slice()) {
            return Ok(k);
        }
        if let Some(what) = sealed {
            return Err(format!(
                "{} must hold exactly 32 bytes ({} found) and {what} are encrypted: {}",
                path.display(),
                raw.len(),
                how(&kept_next_to(path))
            )
            .into());
        }
    } else if let Some(what) = sealed {
        return Err(format!(
            "{} is missing but {what} are encrypted: {}",
            path.display(),
            how(&kept_next_to(path))
        )
        .into());
    }
    write_new_key(path)
}

/// The key of an existing file, never making one (to read a safety copy by hand).
pub fn read_key(path: &Path) -> Res<SealKey> {
    let raw = std::fs::read(path).map_err(|e| format!("cannot read the key file {}: {e}", path.display()))?;
    SealKey::try_from(raw.as_slice()).map_err(|_| format!("{} does not hold exactly 32 bytes", path.display()).into())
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
    fn the_add_on_files_agree_with_the_code_on_where_the_key_is_and_how_to_read_a_copy() {
        let config = include_str!("../ha-addon/mailcp/config.yaml");
        let run = include_str!("../ha-addon/mailcp/run.sh");
        let docs = include_str!("../ha-addon/mailcp/DOCS.md");
        let sec = include_str!("../SECURITY.md");
        // The start script exports the place the program falls back to for `backup-show`, and the add-on maps Share.
        assert!(
            run.lines()
                .any(|l| l.trim() == format!("export MAILCP_KEY_FILE={ADDON_KEY_FILE}"))
        );
        assert!(config.contains("map:\n  - share:rw"));
        // The option the program reads is offered by the add-on, off by default, as a boolean.
        assert!(config.contains("reset_secrets: false") && config.contains("reset_secrets: bool"));
        for (name, t) in [("DOCS.md", docs), ("SECURITY.md", sec)] {
            assert!(t.contains(ADDON_KEY_FILE), "{name} gives the place of the key");
        }
        // Every command the documentation gives for reading a copy is the one the program takes (a path ending with
        // <person>/<mailbox>/<file>), and the explicit form names the key file the add-on uses.
        let commands: Vec<&str> = docs
            .match_indices("mailcp backup-show ")
            .map(|(i, m)| docs[i + m.len()..].split(['`', ' ', '\n']).next().unwrap_or(""))
            .collect();
        assert!(commands.len() >= 2, "{commands:?}");
        for c in &commands {
            assert_eq!(*c, "/data/backups/<person>/<mailbox>/<file>");
        }
        assert!(docs.contains(&format!(
            "MAILCP_KEY_FILE={ADDON_KEY_FILE} mailcp backup-show /data/backups/<person>/<mailbox>/<file>"
        )));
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
            ("the same path", |d| {
                (d.join("data/state.key"), d.join("data/state.key"))
            }),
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
            let got = open_key(
                &plan_of(file.clone(), legacy.clone()),
                &Probe::secrets(true, &|k| *k == key),
            )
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

    #[cfg(unix)]
    fn mode_of(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).expect("meta").permissions().mode() & 0o777
    }

    #[test]
    fn a_key_file_of_the_wrong_length_at_the_new_place_is_set_aside_and_the_old_key_is_moved() {
        // The leftover of a crash at the new place, a valid key at the old one: not "two different keys" without a way out.
        for junk in [&b""[..], b"short", &[7u8; 33]] {
            let d = temp("junk-new");
            let (data, share) = (d.join("data"), d.join("share"));
            std::fs::create_dir_all(&data).expect("dir");
            std::fs::create_dir_all(&share).expect("dir");
            let key = util::random_bytes::<32>();
            std::fs::write(data.join("state.key"), key).expect("old");
            std::fs::write(share.join("state.key"), junk).expect("junk");
            let plan = plan_of(share.join("state.key"), data.join("state.key"));
            let (got, outcome) = open_key(&plan, &Probe::secrets(true, &|k| *k == key)).expect("migrates");
            assert_eq!((got, outcome), (key, KeyOutcome::Ready), "{} byte(s)", junk.len());
            assert_eq!(std::fs::read(share.join("state.key")).expect("new"), key);
            assert!(!data.join("state.key").exists(), "the old place is emptied");
            let aside = set_aside_files(&share, "state.key");
            assert_eq!(aside.len(), 1, "{aside:?}");
            assert_eq!(
                std::fs::read(&aside[0]).expect("kept"),
                junk,
                "the leftover is kept, not lost"
            );
            #[cfg(unix)]
            assert_eq!((mode_of(&aside[0]), mode_of(&share.join("state.key"))), (0o600, 0o600));
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_valid_key_at_the_new_place_is_never_set_aside_and_a_junk_old_key_is_left_alone() {
        let d = temp("junk-old");
        let (data, share) = (d.join("data"), d.join("share"));
        std::fs::create_dir_all(&data).expect("dir");
        std::fs::create_dir_all(&share).expect("dir");
        let key = util::random_bytes::<32>();
        std::fs::write(share.join("state.key"), key).expect("new");
        std::fs::write(data.join("state.key"), b"junk").expect("old");
        let plan = plan_of(share.join("state.key"), data.join("state.key"));
        assert_eq!(
            open_key(&plan, &Probe::secrets(true, &|k| *k == key)).expect("opens").0,
            key
        );
        assert_eq!(std::fs::read(data.join("state.key")).expect("old"), b"junk");
        assert!(set_aside_files(&share, "state.key").is_empty() && set_aside_files(&data, "state.key").is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn two_different_keys_say_what_each_one_opens_which_to_keep_and_what_to_delete() {
        let d = temp("two-keys");
        let (data, share) = (d.join("data"), d.join("share"));
        std::fs::create_dir_all(&data).expect("dir");
        std::fs::create_dir_all(&share).expect("dir");
        let (old, new) = (util::random_bytes::<32>(), util::random_bytes::<32>());
        std::fs::write(data.join("state.key"), old).expect("old");
        std::fs::write(share.join("state.key"), new).expect("new");
        let (o, n) = (data.join("state.key"), share.join("state.key"));
        let plan = plan_of(n.clone(), o.clone());
        let ask = |secrets: bool, copies: bool, s: SealKey, c: SealKey| {
            let (os, oc) = (move |k: &SealKey| *k == s, move |k: &SealKey| *k == c);
            open_key(
                &plan,
                &Probe {
                    secrets,
                    copies,
                    opens_secrets: &os,
                    opens_copy: &oc,
                },
            )
            .expect_err("two keys")
        };
        let (keep_n, keep_o) = (
            format!("keep it and delete {}", n.display()),
            format!("keep it and delete {}", o.display()),
        );
        let reset_note = "reset_secrets does not resolve this state";
        // Secrets sealed with the old key (a way back to an earlier version that made its own key in the data folder).
        let e = ask(true, false, old, old);
        assert!(
            e.contains(&format!("{} is the one that opens everything", o.display())) && e.contains(&keep_n),
            "{e}"
        );
        assert!(
            e.contains("the stored secrets") && !e.contains("safety copy") && e.contains(reset_note),
            "{e}"
        );
        // The other way round.
        let e = ask(true, false, new, new);
        assert!(
            e.contains(&format!("{} is the one that opens everything", n.display())) && e.contains(&keep_o),
            "{e}"
        );
        // Only a safety copy is encrypted (no secret in state.json): the key that opens it is the one in use. This is the
        // case that was told "no secret is encrypted yet, neither is in use".
        let e = ask(false, true, old, old);
        assert!(
            !e.contains("Nothing is encrypted") && !e.contains("neither key is in use"),
            "{e}"
        );
        assert!(
            e.contains(&keep_n) && e.contains("a safety copy") && e.contains("the safety copies"),
            "{e}"
        );
        let e = ask(false, true, new, new);
        assert!(e.contains(&keep_o), "{e}");
        // Secrets with one key, a safety copy with the other: neither opens everything, and each fact is said.
        let e = ask(true, true, old, new);
        assert!(
            e.contains("Neither opens everything")
                && e.contains("opens the stored secrets and does not open a safety copy"),
            "{e}"
        );
        assert!(e.contains("backup-show") && e.contains(reset_note), "{e}");
        // Neither opens anything that is encrypted.
        let e = ask(true, false, [1; 32], [1; 32]);
        assert!(
            e.contains("Neither opens everything") && e.contains("restore the key that goes with state.json"),
            "{e}"
        );
        let e = ask(false, true, [1; 32], [1; 32]);
        assert!(e.contains("Neither opens the safety copy"), "{e}");
        // Nothing encrypted at all (checked): the only case where neither is in use.
        let e = ask(false, false, old, old);
        assert!(
            e.contains("Nothing is encrypted yet")
                && e.contains(&format!("delete {} to keep {}", o.display(), n.display())),
            "{e}"
        );
        // Nothing was touched by any of them.
        assert_eq!(
            (std::fs::read(&o).expect("o"), std::fs::read(&n).expect("n")),
            (old.to_vec(), new.to_vec())
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_or_cut_key_with_only_sealed_copies_stops_the_start_and_names_the_key_files_kept_earlier() {
        let d = temp("copies-only");
        let file = d.join("state.key");
        let kept = d.join("state.key.old-20261201-101500");
        std::fs::write(&kept, [3u8; 32]).expect("kept");
        let plan = KeyPlan {
            file: file.clone(),
            legacy: None,
            reset: false,
        };
        let probe = |secrets, copies| Probe {
            secrets,
            copies,
            opens_secrets: &|_| false,
            opens_copy: &|_| false,
        };
        // Missing, then cut: an error that says the safety copies depend on the key, and where the old file is.
        for junk in [None, Some(&b""[..]), Some(&b"abc"[..])] {
            if let Some(j) = junk {
                std::fs::write(&file, j).expect("junk");
            }
            let e = open_key(&plan, &probe(false, true)).expect_err("stops");
            assert!(
                e.contains("the safety copies are encrypted") && !e.contains("stored secrets"),
                "{e}"
            );
            assert!(
                e.contains(&kept.display().to_string()) && e.contains("reset_secrets"),
                "{e}"
            );
        }
        let e = open_key(&plan, &probe(true, true)).expect_err("stops");
        assert!(
            e.contains("the stored secrets and the safety copies are encrypted"),
            "{e}"
        );
        assert_eq!(std::fs::read(&file).expect("untouched"), b"abc");
        // Nothing encrypted: a new key is made, as for a first start.
        std::fs::remove_file(&file).expect("rm");
        assert!(open_key(&plan, &probe(false, false)).is_ok());
        assert_eq!(std::fs::read(&file).expect("new").len(), 32);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_set_aside_is_private_when_it_is_renamed_not_after() {
        use std::os::unix::fs::PermissionsExt;
        let d = temp("aside-mode");
        let file = d.join("state.key");
        std::fs::write(&file, [1u8; 32]).expect("key");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("mode");
        let kept = set_aside(&file).expect("aside");
        assert_eq!(mode_of(&kept), 0o600);
        // A link is renamed as it is, and what it points to keeps its mode.
        let target = d.join("target");
        std::fs::write(&target, [2u8; 32]).expect("target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("mode");
        std::os::unix::fs::symlink(&target, &file).expect("link");
        let kept = set_aside(&file).expect("aside link");
        assert!(std::fs::symlink_metadata(&kept).expect("meta").file_type().is_symlink());
        assert_eq!(mode_of(&target), 0o644);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn reset_secrets_keeps_the_key_file_it_replaces_as_old_with_a_time_stamp() {
        // An unreadable key (cut, empty) and a key that is the wrong one: both are kept aside, private, before the new key.
        for (what, junk) in [("cut", vec![9u8; 5]), ("empty", vec![]), ("wrong", vec![5u8; 32])] {
            let d = temp("reset-aside");
            let file = d.join("state.key");
            std::fs::write(&file, &junk).expect("junk");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("mode");
            }
            let plan = KeyPlan {
                file: file.clone(),
                legacy: None,
                reset: true,
            };
            let (key, outcome) = open_key(&plan, &Probe::secrets(true, &|k| k != &[5u8; 32])).expect("reset");
            assert_eq!(outcome, KeyOutcome::Reset, "{what}");
            assert_eq!(std::fs::read(&file).expect("new"), key, "{what}");
            assert_ne!(key.to_vec(), junk, "{what}");
            let aside = set_aside_files(&d, "state.key");
            assert_eq!(aside.len(), 1, "{what}: {aside:?}");
            assert_eq!(std::fs::read(&aside[0]).expect("kept"), junk, "{what}");
            let name = aside[0].file_name().expect("name").to_string_lossy().into_owned();
            let stamp = name.strip_prefix("state.key.old-").expect("name");
            assert!(
                chrono::NaiveDateTime::parse_from_str(stamp, "%Y%m%d-%H%M%S").is_ok(),
                "{name}"
            );
            #[cfg(unix)]
            assert_eq!((mode_of(&aside[0]), mode_of(&file)), (0o600, 0o600), "{what}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn reset_secrets_sets_nothing_aside_when_the_key_opens_the_secrets_or_when_there_is_no_key_file() {
        let d = temp("reset-none");
        let file = d.join("state.key");
        let key = util::random_bytes::<32>();
        std::fs::write(&file, key).expect("key");
        let plan = KeyPlan {
            file: file.clone(),
            legacy: None,
            reset: true,
        };
        assert_eq!(
            open_key(&plan, &Probe::secrets(true, &|k| *k == key))
                .expect("left on")
                .1,
            KeyOutcome::Ready
        );
        assert_eq!(std::fs::read(&file).expect("same"), key);
        std::fs::remove_file(&file).expect("lost");
        assert_eq!(
            open_key(&plan, &Probe::secrets(true, &|_| false)).expect("reset").1,
            KeyOutcome::Reset
        );
        assert!(set_aside_files(&d, "state.key").is_empty(), "no file, nothing to keep");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn two_files_set_aside_in_the_same_second_do_not_overwrite_each_other() {
        let d = temp("aside-twice");
        let file = d.join("state.key");
        let mut kept = Vec::new();
        for i in 0u8..3 {
            std::fs::write(&file, [i; 3]).expect("write");
            kept.push(set_aside(&file).expect("aside"));
        }
        kept.sort();
        kept.dedup();
        assert_eq!(kept.len(), 3);
        let mut bodies: Vec<Vec<u8>> = kept.iter().map(|p| std::fs::read(p).expect("read")).collect();
        bodies.sort();
        assert_eq!(bodies, [vec![0u8; 3], vec![1; 3], vec![2; 3]]);
        let _ = std::fs::remove_dir_all(&d);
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
