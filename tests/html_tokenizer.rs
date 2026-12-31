use moxml::html_tokenizer::{tokenize, tokenize_json, HtmlToken, TokenizerError};
use serde_json::json;

fn tok(input: &str) -> Vec<HtmlToken> {
    tokenize(input, "data", None, false).expect("tokenize")
}

#[test]
fn start_end_tags_attributes_and_duplicates() {
    let tokens = tok(r#"<a href="x" HREF="y" data-x=1>text</a>"#);
    assert_eq!(
        tokens,
        vec![
            HtmlToken::StartTag {
                name: "a".into(),
                attrs: vec![("href".into(), "x".into()), ("data-x".into(), "1".into())],
                self_closing: false,
            },
            HtmlToken::Character("text".into()),
            HtmlToken::EndTag("a".into()),
        ]
    );
    let tokens = tok("<br/>");
    assert_eq!(
        tokens,
        vec![HtmlToken::StartTag {
            name: "br".into(),
            attrs: vec![],
            self_closing: true,
        }]
    );
}

#[test]
fn comments_doctype_and_bogus() {
    assert_eq!(
        tok("<!-- hi --><!DOCTYPE html>"),
        vec![
            HtmlToken::Comment(" hi ".into()),
            HtmlToken::Doctype {
                name: Some("html".into()),
                public_id: None,
                system_id: None,
                correctness: true,
            },
        ]
    );
    assert_eq!(
        tok("<!DOCTYPE html PUBLIC \"pub\" \"sys\">"),
        vec![HtmlToken::Doctype {
            name: Some("html".into()),
            public_id: Some("pub".into()),
            system_id: Some("sys".into()),
            correctness: true,
        }]
    );
    assert_eq!(tok("<!DOCTYPE><??>"), {
        vec![
            HtmlToken::Doctype {
                name: None,
                public_id: None,
                system_id: None,
                correctness: false,
            },
            HtmlToken::Comment("??".into()),
        ]
    });
}

#[test]
fn character_references_and_windows_1252() {
    assert_eq!(
        tok("a&amp;b&#x1F600;c&#128;d&#0;e&nbsp;f"),
        vec![HtmlToken::Character(
            "a&b\u{1F600}c\u{20AC}d\u{FFFD}e\u{00A0}f".into()
        )]
    );
    // Legacy semicolon-less entity in an attribute is not expanded when
    // followed by alphanumeric or '='.
    assert_eq!(
        tok(r#"<a title="&copy=x" href="&copy;">x</a>"#),
        vec![
            HtmlToken::StartTag {
                name: "a".into(),
                attrs: vec![
                    ("title".into(), "&copy=x".into()),
                    ("href".into(), "\u{00A9}".into())
                ],
                self_closing: false,
            },
            HtmlToken::Character("x".into()),
            HtmlToken::EndTag("a".into()),
        ]
    );
}

#[test]
fn rawtext_rcdata_script_plaintext_and_cdata_states() {
    assert_eq!(
        tokenize("<b>hi</b>", "RCDATA state", Some("b"), false).unwrap(),
        vec![
            HtmlToken::Character("<b>hi".into()),
            HtmlToken::EndTag("b".into()),
        ]
    );
    assert_eq!(
        tokenize("x<y>", "RAWTEXT state", None, false).unwrap(),
        vec![HtmlToken::Character("x<y>".into())]
    );
    assert_eq!(
        tokenize("a\0b", "PLAINTEXT state", None, false).unwrap(),
        vec![HtmlToken::Character("a\u{FFFD}b".into())]
    );
    assert_eq!(
        tokenize("x]]>y", "CDATA section state", None, false).unwrap(),
        vec![HtmlToken::Character("xy".into())]
    );
    assert_eq!(
        tokenize("<script>a</script>", "data", None, false).unwrap(),
        vec![
            HtmlToken::StartTag {
                name: "script".into(),
                attrs: vec![],
                self_closing: false,
            },
            HtmlToken::Character("a".into()),
            HtmlToken::EndTag("script".into()),
        ]
    );
}

#[test]
fn xml_coercion_and_unknown_state() {
    let tokens = tokenize_json("a<!--x--y-->\u{FFFF}", "data", None, true).unwrap();
    assert_eq!(
        tokens,
        vec![
            json!(["Character", "a"]),
            json!(["Comment", "x- -y"]),
            json!(["Character", "\u{FFFD}"]),
        ]
    );
    assert_eq!(
        tokenize("x", "bogus state", None, false).unwrap_err(),
        TokenizerError::UnknownState("bogus state".into())
    );
}

#[test]
fn double_escaped_entities_and_doctype_quirks() {
    // Numeric reference without digits is not a reference.
    assert_eq!(tok("&#x;"), vec![HtmlToken::Character("&#x;".into())]);
    // Surrogate code points are replaced.
    assert_eq!(
        tok("&#xD800;"),
        vec![HtmlToken::Character("\u{FFFD}".into())]
    );
    // Non-ASCII character names pass through as tokens.
    let tokens = tok("</>tail");
    assert_eq!(tokens, vec![HtmlToken::Character("tail".into())]);
}
