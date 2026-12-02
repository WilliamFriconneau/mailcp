//! The language of the page: French unless the browser asks for English (`Accept-Language`).

use crate::http::Req;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Fr,
    En,
}

impl Lang {
    /// The language of the person behind a request.
    pub fn of(req: &Req) -> Lang {
        Lang::from_header(req.header("accept-language"))
    }

    /// Reads an `Accept-Language` value. Only French and English exist: the one with the higher quality wins, the first
    /// listed wins a tie, and anything else (or nothing) gives French.
    pub fn from_header(h: &str) -> Lang {
        let mut best: Option<(f32, Lang)> = None;
        for part in h.split(',') {
            let mut it = part.split(';');
            let tag = it.next().unwrap_or("").trim().to_ascii_lowercase();
            let q = it
                .find_map(|p| {
                    p.trim()
                        .strip_prefix("q=")
                        .map(|v| v.trim().parse::<f32>().unwrap_or(0.0))
                })
                .unwrap_or(1.0);
            let lang = match tag.split('-').next().unwrap_or("") {
                "fr" => Lang::Fr,
                "en" => Lang::En,
                _ => continue,
            };
            if q > 0.0 && best.is_none_or(|(b, _)| q > b) {
                best = Some((q, lang));
            }
        }
        best.map_or(Lang::Fr, |(_, l)| l)
    }

    /// The `lang` attribute of the page.
    pub fn code(self) -> &'static str {
        match self {
            Lang::Fr => "fr",
            Lang::En => "en",
        }
    }

    /// One of two fixed texts.
    pub fn t(self, fr: &'static str, en: &'static str) -> &'static str {
        match self {
            Lang::Fr => fr,
            Lang::En => en,
        }
    }
}

/// A text with values in it, in both languages: `tr!(l, "{n} boîtes", "{n} mailboxes")`.
#[macro_export]
macro_rules! tr {
    ($l:expr, $fr:literal, $en:literal $(, $($arg:tt)*)?) => {
        match $l {
            $crate::i18n::Lang::Fr => format!($fr $(, $($arg)*)?),
            $crate::i18n::Lang::En => format!($en $(, $($arg)*)?),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn french_by_default_english_when_the_browser_asks() {
        assert_eq!(Lang::from_header(""), Lang::Fr);
        assert_eq!(Lang::from_header("fr-FR,fr;q=0.9,en;q=0.8"), Lang::Fr);
        assert_eq!(Lang::from_header("en-US,en;q=0.9"), Lang::En);
        assert_eq!(Lang::from_header("en"), Lang::En);
        assert_eq!(Lang::from_header("en;q=0.5, fr;q=0.9"), Lang::Fr);
        assert_eq!(Lang::from_header("fr;q=0.3, en;q=0.8"), Lang::En);
        // First listed wins a tie; languages that do not exist here are skipped.
        assert_eq!(Lang::from_header("en, fr"), Lang::En);
        assert_eq!(Lang::from_header("de-DE,de;q=0.9,en;q=0.5"), Lang::En);
        assert_eq!(Lang::from_header("de-DE,es"), Lang::Fr);
        assert_eq!(Lang::from_header("*"), Lang::Fr);
        // q=0 means "not acceptable".
        assert_eq!(Lang::from_header("en;q=0, fr;q=0.1"), Lang::Fr);
        assert_eq!(Lang::from_header("fr;q=0, en;q=0.1"), Lang::En);
        assert_eq!(Lang::from_header("garbage;;;q=x,,"), Lang::Fr);
    }

    #[test]
    fn the_macro_picks_and_formats() {
        let n = 2;
        assert_eq!(tr!(Lang::Fr, "{n} boîtes", "{n} mailboxes"), "2 boîtes");
        assert_eq!(tr!(Lang::En, "{} boîtes", "{} mailboxes", n), "2 mailboxes");
        assert_eq!(Lang::Fr.t("a", "b"), "a");
        assert_eq!(Lang::En.code(), "en");
    }
}
