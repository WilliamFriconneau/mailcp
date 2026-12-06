//! Google Drive, read only: the text of a Google Doc, for the meeting notes tool.
//!
//! The only request is `GET /files/{id}/export` (Drive API v3), with the scope `drive.meet.readonly`. Nothing here
//! writes, shares or deletes a file, and no address other than the Drive server's own is ever followed. An access
//! token is only sent to that server, and never appears in an error text.

use crate::auth::{Resource, Session};
use crate::httpc;
use crate::util;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

pub const BASE: &str = "https://www.googleapis.com/drive/v3";

/// The most that is read of an exported document (Drive itself stops exports at 10 MB). The add-on may run on a small
/// machine and a document is copied several times in memory, so less is read.
pub const MAX_EXPORT: usize = 5 * 1024 * 1024;

/// Documents are Google's: their ids are letters, digits, `-` and `_`. The length is a sanity bound, not a format.
pub fn valid_doc_id(id: &str) -> bool {
    (10..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// At most `max` characters of `text`, and whether something was cut off.
pub fn cut_chars(text: &str, max: usize) -> (String, bool) {
    match text.char_indices().nth(max) {
        Some((i, _)) => (text[..i].to_string(), true),
        None => (text.to_string(), false),
    }
}

pub struct Doc {
    pub text: String,
    pub truncated: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DriveError {
    /// The Drive scope was not granted (or no longer is).
    NotGranted,
    InvalidId,
    /// Not found, or not readable by this account.
    Inaccessible,
    /// Drive does not take this export type (400 or 415). Only seen inside `export_text`, which then asks for plain text.
    Refused(u16),
    /// The Drive API is not turned on in the Google project of the application.
    ApiNotEnabled,
    TooLarge,
    Failed(String),
}

impl DriveError {
    /// The short `error` of an item.
    pub fn code(&self) -> &'static str {
        match self {
            DriveError::NotGranted => "drive_access_not_granted",
            DriveError::InvalidId => "invalid_doc_id",
            DriveError::Inaccessible => "doc_not_accessible",
            DriveError::Refused(_) => "doc_not_exportable",
            DriveError::ApiNotEnabled => "drive_api_not_enabled",
            DriveError::TooLarge => "doc_too_large",
            DriveError::Failed(_) => "drive_error",
        }
    }

    /// What to do about it, for the assistant.
    pub fn note(&self) -> String {
        match self {
            DriveError::NotGranted => not_granted_note(),
            DriveError::InvalidId => "The link in the mail does not hold a usable document id.".into(),
            DriveError::ApiNotEnabled => "The Google Drive API is not enabled in the Google project of this mailCP application: enable it in the Google Cloud console (APIs & Services, Library), then ask again.".into(),
            DriveError::Inaccessible => "The Google Doc could not be opened with this account: it may be deleted, not shared with it, or not made by Google Meet (the granted scope reaches Meet files only). The link is given so that it can be opened by hand.".into(),
            DriveError::Refused(_) => "Drive cannot export this file as text.".into(),
            DriveError::TooLarge => format!("The document is larger than {} MB, the most that is read.", MAX_EXPORT / 1024 / 1024),
            DriveError::Failed(m) => util::truncate(m, 200),
        }
    }
}

/// The sentence for a mailbox whose sign-in has no access to Drive.
pub fn not_granted_note() -> String {
    "This account has not given mailCP read access to the Drive files of Google Meet. Reconnect it on the mailCP page with the option \"Notes de réunion (Drive, lecture seule)\" / \"Meeting notes (Drive, read only)\" ticked, then ask again.".into()
}

/// A Drive client for one signed-in Google mailbox.
pub struct Drive {
    session: Arc<Session>,
    base: String,
    /// The sign-in was made with the meeting notes option.
    granted: bool,
}

/// Whether Google's error answer says the token lacks the scope (not that the file is out of reach).
fn scope_missing(v: &Value) -> bool {
    let e = &v["error"];
    let reasons = e["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(e["details"].as_array().into_iter().flatten())
        .filter_map(|x| x["reason"].as_str());
    let mut hit = reasons
        .into_iter()
        .any(|r| matches!(r, "insufficientPermissions" | "ACCESS_TOKEN_SCOPE_INSUFFICIENT"));
    hit |= e["message"]
        .as_str()
        .is_some_and(|m| m.to_ascii_lowercase().contains("insufficient authentication scopes"));
    hit
}

/// Whether Google says the Drive API is switched off in the project (not a problem of the account).
fn api_disabled(v: &Value) -> bool {
    let e = &v["error"];
    e["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(e["details"].as_array().into_iter().flatten())
        .filter_map(|x| x["reason"].as_str())
        .any(|r| matches!(r, "accessNotConfigured" | "SERVICE_DISABLED"))
}

fn rate_limited(v: &Value) -> bool {
    v["error"]["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["reason"].as_str())
        .any(|r| matches!(r, "rateLimitExceeded" | "userRateLimitExceeded" | "dailyLimitExceeded"))
}

/// The meaning of a Drive answer that is not a success.
fn classify(status: u16, body: &[u8]) -> DriveError {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    match status {
        401 => DriveError::NotGranted,
        403 if api_disabled(&v) => DriveError::ApiNotEnabled,
        403 if scope_missing(&v) => DriveError::NotGranted,
        403 if rate_limited(&v) => DriveError::Failed("Drive is limiting requests: try again in a minute".into()),
        400 | 415 => DriveError::Refused(status),
        403 | 404 => DriveError::Inaccessible,
        s => DriveError::Failed(format!("Drive answered {s}")),
    }
}

impl Drive {
    pub fn new(session: Arc<Session>, granted: bool) -> Drive {
        let base = crate::auth::test_override("GOOGLE_DRIVE_URL").unwrap_or_else(|| BASE.to_string());
        Drive::with_base(session, &base, granted)
    }

    pub fn with_base(session: Arc<Session>, base: &str, granted: bool) -> Drive {
        Drive {
            session,
            base: base.trim_end_matches('/').to_string(),
            granted,
        }
    }

    /// Whether the sign-in of the mailbox carries the Drive scope (the meeting notes option).
    pub fn granted(&self) -> bool {
        self.granted
    }

    /// One export of the document in a text type. A token that is refused is renewed once.
    fn get(&self, id: &str, mime: &str) -> Result<Vec<u8>, DriveError> {
        let url = format!(
            "{}/files/{id}/export?mimeType={}",
            self.base,
            util::percent_encode(mime)
        );
        let mut renewed = false;
        loop {
            let token = self
                .session
                .token(Resource::Drive)
                .map_err(|e| DriveError::Failed(e.to_string()))?;
            let a = httpc::request_capped(
                &url,
                &[
                    ("Authorization".to_string(), format!("Bearer {token}")),
                    ("Accept".to_string(), "*/*".to_string()),
                ],
                Duration::from_secs(60),
                MAX_EXPORT,
            )
            .map_err(|e| {
                if e.contains("too large") {
                    DriveError::TooLarge
                } else {
                    DriveError::Failed(e.to_string())
                }
            })?;
            if a.status == 401 && !renewed {
                self.session.invalidate(Resource::Drive);
                renewed = true;
                continue;
            }
            return if a.status == 200 {
                Ok(a.body)
            } else {
                Err(classify(a.status, &a.body))
            };
        }
    }

    /// The text of a Google Doc: Markdown, or plain text when Drive refuses that type; at most `max_chars` of it.
    pub fn export_text(&self, id: &str, max_chars: usize) -> Result<Doc, DriveError> {
        if !self.granted {
            return Err(DriveError::NotGranted);
        }
        if !valid_doc_id(id) {
            return Err(DriveError::InvalidId);
        }
        let body = match self.get(id, "text/markdown") {
            Err(DriveError::Refused(_)) => self.get(id, "text/plain")?,
            other => other?,
        };
        // Invisible formatting characters go too: a document is a third party's, and hidden text is not for a model.
        let text = util::without_format_chars(&util::plain_text(&String::from_utf8_lossy(&body), usize::MAX));
        let (text, truncated) = cut_chars(&text, max_chars);
        Ok(Doc { text, truncated })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Seen, fake_server};

    fn drive_on(base: &str, token_url: &str, granted: bool) -> Drive {
        Drive::with_base(crate::testutil::google_session(token_url), base, granted)
    }

    fn token_answers(n: usize) -> Vec<(u16, String)> {
        (0..n)
            .map(|i| (200, format!(r#"{{"access_token":"at-{i}","expires_in":3600}}"#)))
            .collect()
    }

    fn requests(seen: &Seen) -> Vec<String> {
        seen.lock()
            .expect("seen")
            .iter()
            .map(|r| r.lines().next().unwrap_or("").to_string())
            .collect()
    }

    const ID: &str = "1AbC_defGHI-jklMNOpqrSTU0123456789abcdEFGhij";

    #[test]
    fn a_document_id_is_letters_digits_dash_and_underscore_of_a_sane_length() {
        assert!(valid_doc_id(ID));
        for bad in [
            "",
            "short",
            "has space 0123456789",
            "../../etc/passwd0000",
            "abc?mimeType=x00000",
            "id/with/slash000000",
            "caf\u{e9}0123456789",
            "line\nbreak0123456789",
        ] {
            assert!(!valid_doc_id(bad), "{bad:?}");
        }
        assert!(valid_doc_id(&"a".repeat(128)) && !valid_doc_id(&"a".repeat(129)));
    }

    #[test]
    fn text_is_cut_on_a_character_boundary_and_says_so() {
        assert_eq!(cut_chars("abcdef", 3), ("abc".to_string(), true));
        assert_eq!(cut_chars("abc", 3), ("abc".to_string(), false));
        assert_eq!(cut_chars("abc", 10), ("abc".to_string(), false));
        assert_eq!(
            cut_chars("\u{e9}\u{e9}\u{e9}\u{e9}", 2),
            ("\u{e9}\u{e9}".to_string(), true)
        );
        assert_eq!(cut_chars("", 0), (String::new(), false));
    }

    #[test]
    fn google_errors_are_told_apart() {
        let scope = br#"{"error":{"code":403,"message":"Insufficient Permission","errors":[{"reason":"insufficientPermissions"}]}}"#;
        let detail = br#"{"error":{"code":403,"status":"PERMISSION_DENIED","message":"x","details":[{"reason":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}"#;
        let words = br#"{"error":{"code":403,"message":"Request had insufficient authentication scopes."}}"#;
        let file = br#"{"error":{"code":403,"message":"nope","errors":[{"reason":"insufficientFilePermissions"}]}}"#;
        let rate = br#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}}"#;
        assert_eq!(classify(403, scope), DriveError::NotGranted);
        assert_eq!(classify(403, detail), DriveError::NotGranted);
        assert_eq!(classify(403, words), DriveError::NotGranted);
        assert_eq!(classify(401, b"{}"), DriveError::NotGranted);
        let off = br#"{"error":{"code":403,"message":"Google Drive API has not been used in project 1 before","errors":[{"reason":"accessNotConfigured"}]}}"#;
        let off2 = br#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"reason":"SERVICE_DISABLED"}]}}"#;
        assert_eq!(
            classify(403, file),
            DriveError::Inaccessible,
            "a file out of reach is not a type refusal"
        );
        assert_eq!(classify(403, off), DriveError::ApiNotEnabled);
        assert_eq!(classify(403, off2), DriveError::ApiNotEnabled);
        assert!(matches!(classify(403, rate), DriveError::Failed(_)));
        assert_eq!(classify(404, b"{}"), DriveError::Inaccessible);
        assert_eq!(classify(400, b"not json"), DriveError::Refused(400));
        assert!(matches!(classify(503, b""), DriveError::Failed(m) if m.contains("503")));
        assert_eq!(DriveError::Inaccessible.code(), "doc_not_accessible");
        assert_eq!(DriveError::Refused(400).code(), "doc_not_exportable");
        assert_eq!(DriveError::ApiNotEnabled.code(), "drive_api_not_enabled");
        assert!(
            DriveError::ApiNotEnabled
                .note()
                .contains("not enabled in the Google project")
        );
        assert_eq!(DriveError::NotGranted.code(), "drive_access_not_granted");
    }

    #[test]
    fn a_doc_is_exported_as_markdown_with_a_read_only_request() {
        let (tok, _) = fake_server(token_answers(2));
        let (base, seen) = fake_server(vec![(200, "# Notes\n\n- point one\n".into())]);
        let d = drive_on(&format!("{base}/drive/v3"), &format!("{tok}/token"), true);
        let doc = d.export_text(ID, 1000).expect("doc");
        assert_eq!(doc.text, "# Notes\n\n- point one");
        assert!(!doc.truncated);
        let got = seen.lock().expect("seen")[0].clone();
        assert!(
            got.starts_with(&format!(
                "GET /drive/v3/files/{ID}/export?mimeType=text%2Fmarkdown HTTP/1.1"
            )),
            "{got}"
        );
        assert!(got.contains("Authorization: Bearer at-0"), "{got}");
    }

    #[test]
    fn plain_text_is_asked_when_drive_refuses_markdown() {
        let (tok, _) = fake_server(token_answers(2));
        let refuse = r#"{"error":{"code":400,"message":"The requested conversion is not supported"}}"#;
        let (base, seen) = fake_server(vec![(400, refuse.into()), (200, "plain words".into())]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        assert_eq!(d.export_text(ID, 1000).expect("doc").text, "plain words");
        let r = requests(&seen);
        assert!(
            r[0].contains("text%2Fmarkdown") && r[1].contains("text%2Fplain"),
            "{r:?}"
        );
        assert!(r.iter().all(|l| l.starts_with("GET ")), "only reads: {r:?}");
    }

    #[test]
    fn plain_text_is_asked_only_for_a_refused_type_not_for_a_file_out_of_reach() {
        let (tok, _) = fake_server(token_answers(1));
        let file = r#"{"error":{"code":403,"errors":[{"reason":"insufficientFilePermissions"}]}}"#;
        let (base, seen) = fake_server(vec![(403, file.into())]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        assert_eq!(d.export_text(ID, 100).err(), Some(DriveError::Inaccessible));
        assert_eq!(requests(&seen).len(), 1, "no second try");
        let (tok, _) = fake_server(token_answers(1));
        let (base, seen) = fake_server(vec![(415, "{}".into()), (200, "ok words".into())]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        assert_eq!(d.export_text(ID, 100).expect("doc").text, "ok words");
        assert_eq!(requests(&seen).len(), 2, "415 asks for plain text");
    }

    #[test]
    fn a_disabled_drive_api_has_its_own_error() {
        let (tok, _) = fake_server(token_answers(1));
        let off = r#"{"error":{"code":403,"errors":[{"reason":"accessNotConfigured"}]}}"#;
        let (base, seen) = fake_server(vec![(403, off.into())]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        assert_eq!(d.export_text(ID, 100).err(), Some(DriveError::ApiNotEnabled));
        assert_eq!(requests(&seen).len(), 1);
    }

    #[test]
    fn invisible_characters_are_removed_from_the_text() {
        let (tok, _) = fake_server(token_answers(1));
        // Tag characters spelling a hidden word, zero-width and word-joiner marks, a soft hyphen, a bidi override.
        let sneaky = "Plan\u{e0069}\u{e0067}\u{e006e}\u{200b}\u{2060}\u{ad} ok\u{202e}!\nsecond line";
        let (base, _) = fake_server(vec![(200, sneaky.to_string())]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        let text = d.export_text(ID, 1000).expect("doc").text;
        assert_eq!(text, "Plan ok!\nsecond line");
    }

    #[test]
    fn a_long_document_is_cut_at_max_chars_and_flagged() {
        let (tok, _) = fake_server(token_answers(1));
        let (base, _) = fake_server(vec![(200, "x".repeat(500))]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        let doc = d.export_text(ID, 120).expect("doc");
        assert_eq!(doc.text.chars().count(), 120);
        assert!(doc.truncated);
    }

    #[test]
    fn a_missing_scope_is_reported_and_a_missing_option_makes_no_call() {
        let (tok, _) = fake_server(token_answers(1));
        let scope = r#"{"error":{"code":403,"errors":[{"reason":"insufficientPermissions"}]}}"#;
        let (base, seen) = fake_server(vec![(403, scope.into())]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        assert_eq!(d.export_text(ID, 100).err(), Some(DriveError::NotGranted));
        assert_eq!(
            requests(&seen).len(),
            1,
            "no second try with plain text for a missing scope"
        );
        // The option was never ticked: Drive is not even asked.
        let (base, seen) = fake_server(vec![]);
        let d = drive_on(&base, "http://127.0.0.1:1/token", false);
        assert_eq!(d.export_text(ID, 100).err(), Some(DriveError::NotGranted));
        assert!(seen.lock().expect("seen").is_empty());
    }

    #[test]
    fn a_bad_id_is_refused_before_any_call() {
        let (base, seen) = fake_server(vec![]);
        let d = drive_on(&base, "http://127.0.0.1:1/token", true);
        assert_eq!(d.export_text("../x", 100).err(), Some(DriveError::InvalidId));
        assert!(seen.lock().expect("seen").is_empty());
    }

    #[test]
    fn a_refused_token_is_renewed_once_then_reported() {
        let (tok, tseen) = fake_server(token_answers(3));
        let (base, seen) = fake_server(vec![(401, "{}".into()), (200, "fine".into())]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        assert_eq!(d.export_text(ID, 100).expect("doc").text, "fine");
        assert_eq!(tseen.lock().expect("seen").len(), 2, "a new token after the 401");
        let r = seen.lock().expect("seen").clone();
        assert!(r[0].contains("Bearer at-0") && r[1].contains("Bearer at-1"));
        let (base, _) = fake_server(vec![(401, "{}".into()), (401, "{}".into())]);
        let (tok, _) = fake_server(token_answers(3));
        let d = drive_on(&base, &format!("{tok}/token"), true);
        assert_eq!(d.export_text(ID, 100).err(), Some(DriveError::NotGranted));
    }

    #[test]
    fn an_answer_over_the_cap_is_an_error_not_a_crash() {
        let e = DriveError::TooLarge;
        assert_eq!(e.code(), "doc_too_large");
        assert!(e.note().contains("5 MB"));
    }

    #[test]
    fn errors_hold_no_token() {
        let (tok, _) = fake_server(token_answers(1));
        let (base, _) = fake_server(vec![(500, "secret-looking at-0".into())]);
        let d = drive_on(&base, &format!("{tok}/token"), true);
        let e = d.export_text(ID, 100).err().expect("error");
        assert!(!e.note().contains("at-0") && !format!("{e:?}").contains("at-0"));
    }
}
