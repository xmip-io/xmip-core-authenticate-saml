//! Exclusive XML canonicalization (XML-EXC-C14N 1.0) for a signed assertion.
//!
//! The rendering the second gate hashes and the one it verifies the
//! `SignedInfo` under, for the common case: no comments, no
//! `InclusiveNamespaces` prefix list, namespace declarations emitted where
//! visibly used and not already rendered by an ancestor, attributes ordered
//! by namespace then local name, text and attribute values escaped as the
//! specification says, over values the estate's one XML reader normalized
//! as XML 1.0 does. It does not implement the `xml:` attribute inheritance
//! rule; an assertion needing it does not verify, and the crate
//! documentation says so.

use crate::xml::{Element, Node};

impl Element {
    /// Exclusive canonical form, given the namespaces in scope from ancestors
    /// this element is being canonicalized apart from, prefix then URI
    /// (empty for a whole document).
    #[must_use]
    pub fn canonical(&self, in_scope: &[(&str, &str)]) -> String {
        let mut out = String::new();
        self.render(in_scope, &[], None, &mut out);
        out
    }

    /// Exclusive canonical form with `left_out`, one of this element's own
    /// children, left out: the enveloped-signature transform, which takes
    /// the assertion's `Signature` out before the digest.
    #[must_use]
    pub fn canonical_without(&self, in_scope: &[(&str, &str)], left_out: &Self) -> String {
        let mut out = String::new();
        self.render(in_scope, &[], Some(left_out), &mut out);
        out
    }

    /// This element into `out`, `inherited` the namespaces in scope above
    /// it and `rendered` those an ancestor already declared; `left_out`, a
    /// child, is not rendered.
    fn render<'a>(
        &'a self,
        inherited: &[(&'a str, &'a str)],
        rendered: &[(&'a str, &'a str)],
        left_out: Option<&Self>,
        out: &mut String,
    ) {
        let mut scope = inherited.to_vec();
        for (prefix, uri) in &self.namespaces {
            let prefix = prefix.as_str();
            scope.retain(|&(known, _)| known != prefix);
            scope.push((prefix, uri.as_str()));
        }

        let mut used = vec![self.prefix()];
        used.extend(
            self.attributes
                .iter()
                .filter_map(|(name, _)| name.split_once(':').map(|(prefix, _)| prefix)),
        );
        let mut emit: Vec<(&str, &str)> = Vec::new();
        for prefix in used {
            if let Some(&(_, uri)) = scope.iter().rev().find(|&&(known, _)| known == prefix) {
                let already = rendered.iter().any(|&(p, u)| p == prefix && u == uri);
                let queued = emit.iter().any(|&(p, _)| p == prefix);
                let empty_default = prefix.is_empty() && uri.is_empty();
                if !(already || queued || empty_default) {
                    emit.push((prefix, uri));
                }
            }
        }
        emit.sort_by_key(|&(prefix, _)| prefix);

        out.push('<');
        out.push_str(&self.name);
        for &(prefix, uri) in &emit {
            if prefix.is_empty() {
                out.push_str(" xmlns=\"");
            } else {
                out.push_str(" xmlns:");
                out.push_str(prefix);
                out.push_str("=\"");
            }
            escape_attribute(uri, out);
            out.push('"');
        }
        let mut attributes: Vec<&(String, String)> = self.attributes.iter().collect();
        attributes.sort_by(|(a, _), (b, _)| sort_key(a, &scope).cmp(&sort_key(b, &scope)));
        for (name, value) in attributes {
            out.push(' ');
            out.push_str(name);
            out.push_str("=\"");
            escape_attribute(value, out);
            out.push('"');
        }
        out.push('>');

        let mut child_rendered = rendered.to_vec();
        for &(prefix, uri) in &emit {
            child_rendered.retain(|&(p, _)| p != prefix);
            child_rendered.push((prefix, uri));
        }
        for child in &self.children {
            match child {
                Node::Element(element)
                    if left_out.is_some_and(|skipped| core::ptr::eq(element, skipped)) => {}
                Node::Element(element) => element.render(&scope, &child_rendered, None, out),
                Node::Text(text) => escape_text(text, out),
            }
        }
        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
    }
}

/// The exc-c14n sort key: namespace URI then local name.
fn sort_key<'a>(name: &'a str, scope: &[(&'a str, &'a str)]) -> (&'a str, &'a str) {
    match name.split_once(':') {
        Some((prefix, local)) => {
            let uri = scope
                .iter()
                .rev()
                .find(|&&(known, _)| known == prefix)
                .map_or_default(|&(_, uri)| uri);
            (uri, local)
        }
        None => ("", name),
    }
}

fn escape_text(text: &str, out: &mut String) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

fn escape_attribute(value: &str, out: &mut String) {
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::xml::Element;

    #[test]
    fn exclusive_c14n_emits_only_the_namespaces_an_element_uses() {
        let element = Element::parse(concat!(
            r##"<saml:Assertion xmlns:saml="urn:s" xmlns:x="urn:x">"##,
            r##"<ds:SignedInfo xmlns:ds="urn:d"><ds:Reference URI="#_1"/>"##,
            r##"</ds:SignedInfo></saml:Assertion>"##
        ))
        .expect("the document should parse");
        let signed_info = element
            .child("SignedInfo")
            .expect("the assertion should hold a SignedInfo");

        let canonical = signed_info.canonical(&[("saml", "urn:s"), ("ds", "urn:d")]);

        // ds is used and emitted; saml and x are in scope but not used.
        assert!(canonical.starts_with(r#"<ds:SignedInfo xmlns:ds="urn:d">"#));
        assert!(!canonical.contains("urn:s"));
        assert!(canonical.contains(r##"<ds:Reference URI="#_1"></ds:Reference>"##));
    }

    #[test]
    fn text_and_attribute_values_are_escaped_the_canonical_way() {
        let element = Element::parse(r#"<a xmlns="urn:a" t="x&amp;&quot;y">1 &lt; 2 &amp; 3</a>"#)
            .expect("the document should parse");

        let canonical = element.canonical(&[]);

        assert_eq!(
            canonical,
            r#"<a xmlns="urn:a" t="x&amp;&quot;y">1 &lt; 2 &amp; 3</a>"#
        );
    }

    #[test]
    fn a_child_left_out_is_rendered_as_if_it_were_removed() {
        let mut element =
            Element::parse(r#"<A xmlns="u"><Signature>s</Signature><Subject>who</Subject></A>"#)
                .expect("the document should parse");
        let signature = element
            .child("Signature")
            .expect("the element should hold a Signature");

        let without = element.canonical_without(&[], signature);
        element.remove_child(&|child| child.local() == "Signature");

        assert_eq!(without, element.canonical(&[]));
        assert_eq!(without, r#"<A xmlns="u"><Subject>who</Subject></A>"#);
    }
}
