//! Settings: a JSON file (the Home Assistant add-on options, `/data/options.json`) overridden by `MAILCP_*`
//! environment variables. Nothing about a person is built in: mailboxes are added by each person on the
//! web page, or listed in the `accounts` option. The defaults below are those of a provider, and each
//! mailbox can override every one of them.

use crate::util::Res;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Config {
    pub defaults: ServerDefaults,
    pub timezone: chrono_tz::Tz,
    /// Public address of the MCP listener (what clients see), for the OAuth metadata.
    pub public_url: String,
    /// Other public addresses the same server answers on (each also a connector address of its own).
    pub extra_public_urls: Vec<String>,
    /// Address of the consent and admin page, reachable only from the private network. Empty: the consent
    /// page is the public one and asks for an invitation code.
    pub consent_url: String,
    pub listen: String,
    pub consent_listen: String,
    pub ingress_listen: String,
    /// The address of the Home Assistant proxy, the only one whose `X-Remote-User-*` headers are believed.
    pub ingress_trust: String,
    /// The addresses allowed to tell who is behind the consent page (the machine running Tailscale serve).
    pub identity_trust: Vec<String>,
    /// Tailscale login (lowercase) -> person. A login without `=person` is its own person.
    pub tailnet_users: HashMap<String, String>,
    /// People (lowercase) who see every mailbox and connection, for support. Empty: nobody.
    pub admins: Vec<String>,
    pub data_dir: PathBuf,
    /// The encryption key (`MAILCP_KEY_FILE`): `<data_dir>/state.key` unless set. The add-on keeps it in `/share/mailcp`,
    /// which its own backups do not contain.
    pub key_file: PathBuf,
    /// Whether `MAILCP_KEY_FILE` (or `key_file` in the options) was given, as opposed to the default next to the state.
    pub key_file_set: bool,
    /// The escape hatch for a key that cannot open the stored secrets (`MAILCP_RESET_SECRETS=1` or the add-on option).
    pub reset_secrets: bool,
    pub extra_redirects: Vec<String>,
    /// Account sign-in (OpenID Connect) for who connects an assistant: the issuer, the client registered there, its
    /// secret if it has one (none for a public client, PKCE alone), and the accounts let in as (identity, person).
    pub oidc_issuer: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: String,
    pub oidc_people: Vec<(String, String)>,
    pub max_attachment: usize,
    /// Mailboxes listed in the options: the page shows them read-only.
    pub seeds: Vec<Seed>,
    pub google_client_id: String,
    pub google_client_secret: String,
    /// Microsoft: a public client (PKCE), so no secret.
    pub microsoft_client_id: String,
    /// Where Google and Microsoft send the person back; empty: the private address of the page + `/connect/callback`.
    pub oauth_redirect_uri: String,
}

/// Where a mailbox lives unless it says otherwise.
#[derive(Clone, Debug)]
pub struct ServerDefaults {
    pub imap_host: String,
    pub imap_port: u16,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub dav_url: String,
}

#[derive(Clone, Debug, Default)]
pub struct Seed {
    pub person: String,
    pub label: String,
    pub user: String,
    pub password: String,
    pub display_name: String,
    pub imap_host: String,
    pub imap_port: u16,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub dav_url: String,
    pub timezone: String,
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

fn num(v: &Value, key: &str) -> Option<u16> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n > 0)
}

fn list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

impl Config {
    /// `path` is the options file, if there is one.
    pub fn load(path: Option<&str>) -> Res<Config> {
        let file: Value = match path {
            Some(p) if std::path::Path::new(p).exists() => {
                let raw = std::fs::read_to_string(p).map_err(|e| format!("cannot read {p}: {e}"))?;
                serde_json::from_str(&raw).map_err(|e| format!("invalid JSON in {p}: {e}"))?
            }
            _ => Value::Null,
        };
        let env = |key: &str| -> Option<String> {
            std::env::var(format!("MAILCP_{}", key.to_ascii_uppercase()))
                .ok()
                .filter(|s| !s.is_empty())
        };
        let get = |key: &str| env(key).or_else(|| text(&file, key));
        let get_list = |key: &str| -> Vec<String> {
            match env(key) {
                Some(s) => s.split(',').map(|x| x.trim().to_string()).collect(),
                None => list(&file, key),
            }
        };
        let flag = |key: &str| -> bool {
            let on = |s: &str| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            match env(key) {
                Some(s) => on(&s),
                None => file
                    .get(key)
                    .is_some_and(|v| v.as_bool().unwrap_or_else(|| v.as_str().is_some_and(on))),
            }
        };
        let tz = get("timezone").unwrap_or_else(|| "UTC".into());
        let timezone: chrono_tz::Tz = tz
            .parse()
            .map_err(|_| format!("unknown time zone `{tz}` (use a name like Europe/Paris)"))?;
        let defaults = ServerDefaults {
            imap_host: get("imap_host").unwrap_or_else(|| "imap.mailbox.org".into()),
            imap_port: env("imap_port")
                .and_then(|s| s.parse().ok())
                .or_else(|| num(&file, "imap_port"))
                .unwrap_or(993),
            smtp_host: get("smtp_host").unwrap_or_else(|| "smtp.mailbox.org".into()),
            smtp_port: env("smtp_port")
                .and_then(|s| s.parse().ok())
                .or_else(|| num(&file, "smtp_port"))
                .unwrap_or(465),
            dav_url: get("dav_url")
                .unwrap_or_else(|| "https://dav.mailbox.org".into())
                .trim_end_matches('/')
                .to_string(),
        };
        let seeds: Vec<Seed> = file
            .get("accounts")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| {
                        let user = text(s, "user")?;
                        let password = text(s, "password")?;
                        let person = text(s, "person")?.to_lowercase();
                        Some(Seed {
                            label: text(s, "name").unwrap_or_else(|| user.clone()),
                            person,
                            user,
                            password,
                            display_name: text(s, "display_name").unwrap_or_default(),
                            imap_host: text(s, "imap_host").unwrap_or_default(),
                            imap_port: num(s, "imap_port").unwrap_or(0),
                            smtp_host: text(s, "smtp_host").unwrap_or_default(),
                            smtp_port: num(s, "smtp_port").unwrap_or(0),
                            dav_url: text(s, "dav_url").unwrap_or_default(),
                            timezone: text(s, "timezone").unwrap_or_default(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        // A calendar and contacts server is reached over HTTPS only: the login travels to it.
        let plain = |u: &str| !u.is_empty() && !u.starts_with("https://");
        if plain(&defaults.dav_url) {
            return Err(format!("dav_url must start with https:// (got {})", defaults.dav_url).into());
        }
        if let Some(s) = seeds.iter().find(|s| plain(&s.dav_url)) {
            return Err(format!("the dav_url of the mailbox `{}` must start with https://", s.label).into());
        }
        let tailnet_users = get_list("tailnet_users")
            .into_iter()
            .map(|e| match e.split_once('=') {
                Some((l, p)) => (l.trim().to_lowercase(), p.trim().to_lowercase()),
                None => (e.trim().to_lowercase(), e.trim().to_lowercase()),
            })
            .collect();
        let data_dir = PathBuf::from(get("data_dir").unwrap_or_else(|| "/data".into()));
        let key_file_set = get("key_file").is_some();
        let key_file = get("key_file")
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("state.key"));
        Ok(Config {
            defaults,
            timezone,
            public_url: get("public_url").unwrap_or_default().trim_end_matches('/').to_string(),
            extra_public_urls: get_list("extra_public_urls")
                .into_iter()
                .map(|u| u.trim_end_matches('/').to_string())
                .filter(|u| u.starts_with("https://"))
                .collect(),
            consent_url: get("consent_url").unwrap_or_default().trim_end_matches('/').to_string(),
            listen: get("listen").unwrap_or_else(|| "0.0.0.0:8795".into()),
            consent_listen: get("consent_listen").unwrap_or_else(|| "0.0.0.0:8796".into()),
            ingress_listen: get("ingress_listen").unwrap_or_else(|| "0.0.0.0:8099".into()),
            ingress_trust: get("ingress_trust").unwrap_or_else(|| "172.30.32.2".into()),
            identity_trust: get_list("identity_trust"),
            tailnet_users,
            admins: get_list("admins").into_iter().map(|a| a.to_lowercase()).collect(),
            data_dir,
            key_file,
            key_file_set,
            reset_secrets: flag("reset_secrets"),
            extra_redirects: get_list("extra_redirects"),
            oidc_issuer: get("oidc_issuer").unwrap_or_default(),
            oidc_client_id: get("oidc_client_id").unwrap_or_default(),
            oidc_client_secret: get("oidc_client_secret").unwrap_or_default(),
            oidc_people: get_list("oidc_people")
                .iter()
                .filter_map(|e| e.rsplit_once('='))
                .map(|(id, p)| (id.trim().to_string(), p.trim().to_lowercase()))
                .filter(|(id, p)| !id.is_empty() && !p.is_empty())
                .collect(),
            max_attachment: 5_000_000,
            seeds,
            google_client_id: get("google_client_id").unwrap_or_default(),
            google_client_secret: get("google_client_secret").unwrap_or_default(),
            microsoft_client_id: get("microsoft_client_id").unwrap_or_default(),
            oauth_redirect_uri: get("oauth_redirect_uri").unwrap_or_default(),
        })
    }

    /// The public address: the option, or the one the add-on's own Tailscale node wrote once its Funnel was up.
    pub fn public_url(&self) -> String {
        self.or_file(&self.public_url, "public_url")
    }

    /// The public address to give back for a request: the one the visitor used if it is the main address or one of
    /// `extra_public_urls` (a fixed list: a forged Host or X-Forwarded-Host is never echoed), else the main one.
    pub fn public_url_for(&self, host: &str) -> String {
        let main = self.public_url();
        let host = host.trim().to_lowercase();
        if host.is_empty() || host.contains(['/', '@', ' ']) {
            return main;
        }
        let candidate = format!("https://{host}");
        if candidate.eq_ignore_ascii_case(&main) {
            return main;
        }
        self.extra_public_urls
            .iter()
            .find(|u| u.eq_ignore_ascii_case(&candidate))
            .cloned()
            .unwrap_or(main)
    }

    pub fn consent_url(&self) -> String {
        self.or_file(&self.consent_url, "consent_url")
    }

    fn or_file(&self, own: &str, name: &str) -> String {
        if !own.is_empty() {
            return own.to_string();
        }
        std::fs::read_to_string(self.data_dir.join(name))
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .unwrap_or_default()
    }

    /// The address Google and Microsoft send the browser back to after the sign-in. It must be declared as is in the
    /// provider's console. Without a private address of the page it is `http://localhost/...`: the page then
    /// does not load, but the address of the tab carries the code, which the person pastes on the page.
    pub fn redirect_uri(&self) -> String {
        if !self.oauth_redirect_uri.is_empty() {
            return self.oauth_redirect_uri.clone();
        }
        let page = self.consent_url();
        if page.is_empty() {
            "http://localhost/connect/callback".to_string()
        } else {
            format!("{page}/connect/callback")
        }
    }

    /// Where the key is, and where earlier versions kept it (moved at the start when the two differ).
    pub fn key_plan(&self) -> crate::seal::KeyPlan {
        crate::seal::KeyPlan {
            file: self.key_file.clone(),
            legacy: Some(self.data_dir.join("state.key")),
            reset: self.reset_secrets,
        }
    }

    pub fn backups_dir(&self) -> PathBuf {
        crate::backups::root_of(&self.data_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(json: &str, name: &str) -> Res<Config> {
        let dir = std::env::temp_dir().join(format!("mailcp-cfg-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let f = dir.join("options.json");
        std::fs::write(&f, json).expect("write");
        let r = Config::load(f.to_str());
        let _ = std::fs::remove_dir_all(&dir);
        r
    }

    #[test]
    fn a_plain_http_dav_address_from_the_options_is_refused() {
        let seed = |u: &str| {
            format!(
                r#"{{"accounts":[{{"name":"A","person":"ann","user":"a@example.org","password":"pw","dav_url":"{u}"}}]}}"#
            )
        };
        for (i, u) in ["http://127.0.0.1:1", "http://[::1]/", "http://dav.example.org"]
            .iter()
            .enumerate()
        {
            let e = load(&seed(u), &format!("seed{i}")).expect_err(u);
            assert!(e.contains("https://"), "{e}");
        }
        assert!(load(&seed("https://dav.example.org"), "ok").is_ok());
        assert!(load(r#"{"dav_url":"http://127.0.0.1:1"}"#, "default").is_err());
    }

    #[test]
    fn the_key_file_defaults_next_to_the_state_and_the_reset_flag_is_off() {
        let c = load(r#"{"data_dir":"/srv/state"}"#, "keydefault").expect("config");
        assert_eq!(c.key_file, PathBuf::from("/srv/state/state.key"));
        assert!(!c.reset_secrets);
        let plan = c.key_plan();
        assert_eq!(plan.file, PathBuf::from("/srv/state/state.key"));
        assert_eq!(plan.legacy, Some(PathBuf::from("/srv/state/state.key")));
    }

    #[test]
    fn the_key_file_and_the_reset_flag_can_be_set_in_the_options() {
        let c = load(
            r#"{"data_dir":"/srv/state","key_file":"/srv/share/mailcp/state.key","reset_secrets":true}"#,
            "keyset",
        )
        .expect("config");
        assert_eq!(c.key_file, PathBuf::from("/srv/share/mailcp/state.key"));
        assert!(c.reset_secrets);
        let plan = c.key_plan();
        assert_eq!(plan.legacy, Some(PathBuf::from("/srv/state/state.key")));
        assert!(plan.reset);
        assert!(
            !load(r#"{"reset_secrets":false}"#, "keyoff")
                .expect("config")
                .reset_secrets
        );
    }
}
