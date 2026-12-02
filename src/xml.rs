//! A small namespace-blind XML tree, enough to read WebDAV multistatus answers.

use crate::util::Res;
use quick_xml::Reader;
use quick_xml::events::Event;

#[derive(Debug, Default, Clone)]
pub struct Node {
    /// Local name, without prefix.
    pub name: String,
    pub text: String,
    /// Attributes, local names.
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Node {
    pub fn parse(xml: &str) -> Res<Node> {
        let mut reader = Reader::from_str(xml);
        let mut stack: Vec<Node> = vec![Node::default()];
        loop {
            match reader.read_event().map_err(|e| format!("invalid XML: {e}"))? {
                Event::Start(e) => stack.push(Node {
                    name: local(e.local_name().as_ref()),
                    attrs: attributes(&e),
                    ..Node::default()
                }),
                Event::Empty(e) => {
                    let n = Node {
                        name: local(e.local_name().as_ref()),
                        attrs: attributes(&e),
                        ..Node::default()
                    };
                    if let Some(top) = stack.last_mut() {
                        top.children.push(n);
                    }
                }
                Event::End(_) => {
                    if stack.len() > 1
                        && let Some(n) = stack.pop()
                        && let Some(top) = stack.last_mut()
                    {
                        top.children.push(n);
                    }
                }
                Event::Text(t) => {
                    if let Some(top) = stack.last_mut() {
                        top.text.push_str(&t.xml10_content());
                    }
                }
                // Since quick-xml 0.38 an entity or character reference is an event of its own.
                Event::GeneralRef(r) => {
                    let c = match r.resolve_char_ref() {
                        Ok(Some(c)) => Some(c),
                        _ => match r.xml10_content().as_ref() {
                            "amp" => Some('&'),
                            "lt" => Some('<'),
                            "gt" => Some('>'),
                            "quot" => Some('"'),
                            "apos" => Some('\''),
                            _ => None,
                        },
                    };
                    if let (Some(c), Some(top)) = (c, stack.last_mut()) {
                        top.text.push(c);
                    }
                }
                Event::CData(c) => {
                    if let Some(top) = stack.last_mut() {
                        top.text.push_str(&c.xml10_content());
                    }
                }
                Event::Eof => break,
                _ => {}
            }
        }
        let mut root = stack.swap_remove(0);
        if root.children.len() == 1 {
            Ok(root.children.swap_remove(0))
        } else {
            Ok(root)
        }
    }

    /// The value of an attribute (by local name).
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    /// First descendant (depth first) with this local name.
    pub fn find(&self, name: &str) -> Option<&Node> {
        for c in &self.children {
            if c.name == name {
                return Some(c);
            }
            if let Some(f) = c.find(name) {
                return Some(f);
            }
        }
        None
    }

    pub fn find_text(&self, name: &str) -> Option<String> {
        self.find(name).map(|n| n.text.trim().to_string())
    }

    pub fn iter_named<'a>(&'a self, name: &'a str, out: &mut Vec<&'a Node>) {
        for c in &self.children {
            if c.name == name {
                out.push(c);
            }
            c.iter_named(name, out);
        }
    }
}

fn attributes(e: &quick_xml::events::BytesStart) -> Vec<(String, String)> {
    e.attributes()
        .flatten()
        .filter_map(|a| {
            let v = a.normalized_value(quick_xml::XmlVersion::Implicit1_0).ok()?;
            Some((local(a.key.local_name().as_ref()), v.into_owned()))
        })
        .collect()
}

fn local(b: &str) -> String {
    b.to_string()
}

/// One `<response>` of a multistatus: its address and the properties we read.
#[derive(Debug, Clone, Default)]
pub struct DavItem {
    pub href: String,
    pub etag: Option<String>,
    pub name: String,
    /// The local names found inside `resourcetype`.
    pub types: Vec<String>,
    /// Text of calendar-data or address-data.
    pub data: Option<String>,
}

pub fn multistatus(xml: &str) -> Res<Vec<DavItem>> {
    let root = Node::parse(xml)?;
    let mut items = Vec::new();
    let mut responses = Vec::new();
    if root.name == "response" {
        responses.push(&root);
    }
    root.iter_named("response", &mut responses);
    for r in responses {
        let href = r.child("href").map(|h| h.text.trim().to_string()).unwrap_or_default();
        let data = r
            .find("calendar-data")
            .or_else(|| r.find("address-data"))
            .map(|n| n.text.clone())
            .filter(|t| !t.trim().is_empty());
        items.push(DavItem {
            href,
            etag: r.find_text("getetag").filter(|e| !e.is_empty()),
            name: r.find_text("displayname").unwrap_or_default(),
            types: r
                .find("resourcetype")
                .map(|t| t.children.iter().map(|c| c.name.clone()).collect())
                .unwrap_or_default(),
            data,
        });
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_multistatus() {
        let xml = r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
<d:response><d:href>/caldav/a/</d:href><d:propstat><d:prop><d:displayname>Home &amp; away</d:displayname>
<d:resourcetype><d:collection/><c:calendar/></d:resourcetype></d:prop></d:propstat></d:response>
<d:response><d:href>/caldav/a/1.ics</d:href><d:propstat><d:prop><d:getetag>"x1"</d:getetag>
<c:calendar-data>BEGIN:VCALENDAR
END:VCALENDAR</c:calendar-data></d:prop></d:propstat></d:response></d:multistatus>"#;
        let items = multistatus(xml).expect("parse");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "Home & away");
        assert!(items[0].types.contains(&"calendar".to_string()));
        assert_eq!(items[1].etag.as_deref(), Some("\"x1\""));
        assert!(items[1].data.as_deref().unwrap_or("").contains("VCALENDAR"));
    }
}
