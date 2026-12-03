//! The safety copies kept before an event, task or contact is changed or deleted. Each copy is sealed with the key of the
//! state (`enc:v2:`, see `seal`), bound to its place `backup/<person>/<account>/<file name>` so that a copy moved to
//! another account or renamed does not open. A copy is kept for 30 days (the time stamp in its name, or failing that the
//! date of the file), then removed: at the start, with every new copy, and once a day while the program runs. Copies
//! written in clear by an earlier version are sealed in place at the start. To read one by hand: `mailcp backup-show FILE`.

use crate::seal::{self, SealKey};
use crate::util::{self, Res};
use std::path::Path;
use std::sync::Mutex;

/// How long a copy is kept.
pub const KEEP_DAYS: i64 = 30;
const KEEP: i64 = KEEP_DAYS * 86_400;
const PREFIX: &str = "enc:v2:";

/// One writer at a time: a sweep never meets the temporary file of a copy being written.
static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a sweep did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub purged: usize,
    pub sealed: usize,
    /// Files that could not be read, sealed or removed: left as they are.
    pub failed: usize,
}

/// The associated data of a copy: where it is kept, relative to the backups folder.
pub fn place(person: &str, account: &str, file: &str) -> String {
    format!("backup/{person}/{account}/{file}")
}

/// When a copy was made: the time stamp of its name (`20261203-101500-event-1.ics`), or the date of the file.
fn made_at(name: &str, path: &Path) -> Option<i64> {
    let stamp = name.get(..15).filter(|_| name.as_bytes().get(15) == Some(&b'-'));
    if let Some(s) = stamp
        && let Ok(t) = chrono::NaiveDateTime::parse_from_str(s, "%Y%m%d-%H%M%S")
    {
        return Some(t.and_utc().timestamp());
    }
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let secs = modified.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(secs).ok()
}

/// Writes one sealed copy (a private file, written whole), then removes the copies of this account that are too old.
/// An error means no copy was made: the caller must not go on with the change.
pub fn write(dir: &Path, person: &str, account: &str, key: &SealKey, file: &str, content: &str) -> Res<()> {
    let sealed = seal::seal(key, &place(person, account, file), content)?;
    {
        let _guard = lock();
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        util::write_private_atomic(&dir.join(file), sealed.as_bytes())?;
    }
    // The copy is made; a purge that fails must not stop the change it protects.
    sweep_dir(dir, person, account, key, crate::state::now());
    Ok(())
}

/// Seals the copies in clear and removes the ones older than 30 days, for every account under `root`.
pub fn sweep(root: &Path, key: &SealKey, now: i64) -> Report {
    let mut total = Report::default();
    let dirs = |p: &Path| -> Vec<std::path::PathBuf> {
        std::fs::read_dir(p)
            .map(|d| d.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect())
            .unwrap_or_default()
    };
    for person in dirs(root) {
        for account in dirs(&person) {
            let name = |p: &Path| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            };
            let r = sweep_dir(&account, &name(&person), &name(&account), key, now);
            total.purged += r.purged;
            total.sealed += r.sealed;
            total.failed += r.failed;
        }
    }
    total
}

/// The same for the copies of one account.
pub fn sweep_dir(dir: &Path, person: &str, account: &str, key: &SealKey, now: i64) -> Report {
    let _guard = lock();
    let mut r = Report::default();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return r;
    };
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if !path.is_file() {
            continue;
        }
        // A temporary file is what a crash left in the middle of a write (no writer runs while the lock is held).
        let old = name.ends_with(".tmp") || made_at(&name, &path).is_some_and(|t| now - t > KEEP);
        if old {
            match std::fs::remove_file(&path) {
                Ok(()) => r.purged += 1,
                Err(_) => r.failed += 1,
            }
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(text) if !text.is_empty() && !text.trim_end().starts_with(PREFIX) => {
                let done = seal::seal(key, &place(person, account, &name), &text)
                    .and_then(|s| util::write_private_atomic(&path, s.as_bytes()));
                match done {
                    Ok(()) => r.sealed += 1,
                    Err(_) => r.failed += 1,
                }
            }
            Ok(_) => {}
            Err(_) => r.failed += 1,
        }
    }
    r
}

/// The clear text of a copy, sealed or not. `path` must end with `<person>/<account>/<file>`, as the copies are kept:
/// the place is part of what the seal is bound to.
pub fn show(path: &Path, key: &SealKey) -> Res<String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let part = |p: Option<&Path>| p.and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned());
    let (file, account, person) = (
        part(Some(path)),
        part(path.parent()),
        part(path.parent().and_then(Path::parent)),
    );
    let (Some(file), Some(account), Some(person)) = (file, account, person) else {
        return Err("expected a path ending with <person>/<account>/<file>, as the copies are kept".into());
    };
    if !text.trim_end().starts_with(PREFIX) {
        return Ok(text);
    }
    seal::unseal(key, &place(&person, &account, &file), text.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mailcp-bk-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    fn stamp(now: i64, days: i64) -> String {
        chrono::DateTime::from_timestamp(now - days * 86_400, 0)
            .expect("time")
            .format("%Y%m%d-%H%M%S")
            .to_string()
    }

    #[test]
    fn a_copy_is_sealed_and_read_back_and_the_clear_text_is_not_in_the_file() {
        let root = dir("seal");
        let box_dir = root.join("ann").join("home");
        let key = util::random_bytes::<32>();
        write(
            &box_dir,
            "ann",
            "home",
            &key,
            "20261203-101500-event-1.ics",
            "SUMMARY:Dentist with Bob Example",
        )
        .expect("copy");
        let file = box_dir.join("20261203-101500-event-1.ics");
        let raw = std::fs::read_to_string(&file).expect("file");
        assert!(
            raw.starts_with("enc:v2:") && !raw.contains("Dentist") && !raw.contains("Bob"),
            "{raw}"
        );
        assert_eq!(show(&file, &key).expect("shown"), "SUMMARY:Dentist with Bob Example");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).expect("meta").permissions().mode() & 0o777,
                0o600
            );
        }
        // Bound to its place: moved to another account or renamed, it does not open.
        let other = root.join("ann").join("work");
        std::fs::create_dir_all(&other).expect("dir");
        std::fs::copy(&file, other.join("20261203-101500-event-1.ics")).expect("copy");
        assert!(show(&other.join("20261203-101500-event-1.ics"), &key).is_err());
        std::fs::copy(&file, box_dir.join("renamed.ics")).expect("copy");
        assert!(show(&box_dir.join("renamed.ics"), &key).is_err());
        // Another key does not open it either.
        assert!(show(&file, &util::random_bytes::<32>()).is_err());
        // A copy in clear is shown as it is.
        std::fs::write(box_dir.join("old.ics"), "SUMMARY:Old").expect("write");
        assert_eq!(show(&box_dir.join("old.ics"), &key).expect("clear"), "SUMMARY:Old");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copies_older_than_30_days_are_removed_by_their_name_and_recent_ones_are_kept() {
        let root = dir("purge");
        let d = root.join("ann").join("home");
        let key = util::random_bytes::<32>();
        let now = crate::state::now();
        for days in [31, 29, 400, 1] {
            let name = format!("{}-event-{days}.ics", stamp(now, days));
            let s = seal::seal(&key, &place("ann", "home", &name), "x").expect("seal");
            std::fs::create_dir_all(&d).expect("dir");
            std::fs::write(d.join(name), s).expect("write");
        }
        let r = sweep(&root, &key, now);
        assert_eq!((r.purged, r.sealed, r.failed), (2, 0, 0));
        let mut left: Vec<String> = std::fs::read_dir(&d)
            .expect("dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left.len(), 2);
        assert!(left.iter().any(|n| n.ends_with("event-29.ics")) && left.iter().any(|n| n.ends_with("event-1.ics")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_name_without_a_stamp_falls_back_to_the_date_of_the_file() {
        let root = dir("mtime");
        let d = root.join("ann").join("home");
        std::fs::create_dir_all(&d).expect("dir");
        let key = util::random_bytes::<32>();
        std::fs::write(d.join("no-stamp.ics"), "").expect("write");
        // The file was just written: kept now, too old once the clock is 31 days later.
        let now = crate::state::now();
        assert_eq!(sweep(&root, &key, now).purged, 0);
        assert!(d.join("no-stamp.ics").exists());
        assert_eq!(sweep(&root, &key, now + 31 * 86_400).purged, 1);
        assert!(!d.join("no-stamp.ics").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copies_in_clear_from_an_earlier_version_are_sealed_in_place_and_old_ones_are_removed() {
        let root = dir("clear");
        let d = root.join("ann").join("home");
        std::fs::create_dir_all(&d).expect("dir");
        let key = util::random_bytes::<32>();
        let now = crate::state::now();
        let recent = format!("{}-contact-bob.vcf", stamp(now, 3));
        let old = format!("{}-contact-eve.vcf", stamp(now, 45));
        std::fs::write(d.join(&recent), "FN:Bob Example").expect("write");
        std::fs::write(d.join(&old), "FN:Eve Example").expect("write");
        // The leftover of a crash in the middle of a sealing.
        std::fs::write(d.join(format!("{recent}.tmp")), "FN:Bob Exa").expect("write");
        let r = sweep(&root, &key, now);
        assert_eq!((r.sealed, r.purged, r.failed), (1, 2, 0));
        let raw = std::fs::read_to_string(d.join(&recent)).expect("file");
        assert!(raw.starts_with("enc:v2:") && !raw.contains("Bob"));
        assert_eq!(show(&d.join(&recent), &key).expect("shown"), "FN:Bob Example");
        assert!(!d.join(&old).exists() && !d.join(format!("{recent}.tmp")).exists());
        // A second sweep has nothing left to do.
        assert_eq!(sweep(&root, &key, now), Report::default());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_new_copy_purges_the_old_ones_of_its_account() {
        let root = dir("onwrite");
        let d = root.join("ann").join("home");
        std::fs::create_dir_all(&d).expect("dir");
        let key = util::random_bytes::<32>();
        let now = crate::state::now();
        let old = format!("{}-event-old.ics", stamp(now, 40));
        std::fs::write(d.join(&old), "x").expect("write");
        write(
            &d,
            "ann",
            "home",
            &key,
            &format!("{}-event-new.ics", stamp(now, 0)),
            "y",
        )
        .expect("copy");
        assert!(!d.join(old).exists());
        assert_eq!(std::fs::read_dir(&d).expect("dir").count(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }
}
