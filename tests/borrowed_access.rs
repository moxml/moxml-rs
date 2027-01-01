//! Borrowed (zero-copy) accessors on parsed documents (moxml-rs#128).
//!
//! Covers decoded-vs-owned semantics for entities, CDATA and mixed content,
//! borrowed attribute iteration, raw source-slice accessors, mutation
//! visibility, and a counting-allocator proof that a borrowed walk allocates
//! nothing.

use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::cell::Cell;

use moxml::document::{
    Document, EntityMode, Error, NodeId, NodeKind, ParseConfig, ParserPolicy, QName,
};

// ---- thread-local allocation counter for the zero-allocation walk ------

struct CountingAlloc;

thread_local! {
    static ALLOC_CALLS: Cell<usize> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.with(|calls| calls.set(calls.get() + 1));
        ALLOC_BYTES.with(|bytes| bytes.set(bytes.get() + layout.size()));
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.with(|calls| calls.set(calls.get() + 1));
        ALLOC_BYTES.with(|bytes| bytes.set(bytes.get() + layout.size()));
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.with(|calls| calls.set(calls.get() + 1));
        ALLOC_BYTES.with(|bytes| {
            bytes.set(bytes.get() + new_size.saturating_sub(layout.size()));
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn alloc_snapshot() -> (usize, usize) {
    (ALLOC_CALLS.with(Cell::get), ALLOC_BYTES.with(Cell::get))
}

fn measure_allocations(f: impl FnOnce()) -> (usize, usize) {
    let before = alloc_snapshot();
    f();
    let after = alloc_snapshot();
    (after.0 - before.0, after.1 - before.1)
}

fn element_ids(doc: &Document) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack = vec![doc.root()];
    while let Some(id) = stack.pop() {
        out.push(id);
        if let Ok(children) = doc.child_ids(id) {
            for child in children.into_iter().rev() {
                if doc.node_kind(child).unwrap() == NodeKind::Element {
                    stack.push(child);
                }
            }
        }
    }
    out
}

fn leaf_ids(doc: &Document, kind: NodeKind) -> Vec<NodeId> {
    let mut out = Vec::new();
    for id in element_ids(doc) {
        if let Ok(children) = doc.child_ids(id) {
            for child in children {
                if doc.node_kind(child).unwrap() == kind {
                    out.push(child);
                }
            }
        }
    }
    out
}

// ---- text / CDATA / mixed content --------------------------------------

#[test]
fn text_ref_matches_text_and_borrows_where_possible() {
    let doc = Document::parse(b"<r><a>hello</a><b></b><c><![CDATA[raw < &]]></c></r>").unwrap();
    let ids = element_ids(&doc);
    let (root, a, b, c) = (ids[0], ids[1], ids[2], ids[3]);

    assert_eq!(doc.text_ref(root).unwrap(), doc.text(root).unwrap());
    assert!(matches!(doc.text_ref(root).unwrap(), Cow::Borrowed("")));
    assert_eq!(doc.text_ref(a).unwrap(), doc.text(a).unwrap());
    assert!(matches!(doc.text_ref(a).unwrap(), Cow::Borrowed("hello")));
    assert!(matches!(doc.text_ref(b).unwrap(), Cow::Borrowed("")));
    assert_eq!(doc.text_ref(c).unwrap(), doc.text(c).unwrap());
    assert!(matches!(doc.text_ref(c).unwrap(), Cow::Borrowed("raw < &")));
}

#[test]
fn text_ref_concatenates_adjacent_runs_and_ignores_markup() {
    let cases = [
        ("<r>one<![CDATA[two]]>three</r>", "onetwothree"),
        ("<r>one<!--c-->two<?p d?></r>", "onetwo"),
        ("<r>one<b>inner</b>two</r>", "onetwo"),
    ];
    for (xml, expected) in cases {
        let doc = Document::parse(xml.as_bytes()).unwrap();
        let root = doc.root();
        assert_eq!(doc.text(root).unwrap(), expected, "{xml}");
        let borrowed = doc.text_ref(root).unwrap();
        assert_eq!(borrowed, expected, "{xml}");
        assert!(matches!(borrowed, Cow::Owned(_)), "{xml}: {borrowed:?}");
    }

    // A single direct text run beside child markup is still borrowed.
    let doc = Document::parse(b"<r>one<b>inner</b></r>").unwrap();
    let borrowed = doc.text_ref(doc.root()).unwrap();
    assert_eq!(borrowed, "one");
    assert!(matches!(borrowed, Cow::Borrowed("one")));
}

#[test]
fn text_ref_reflects_decoded_entities_and_normalized_line_endings() {
    // Predefined and numeric references are decoded into the stored text.
    let doc = Document::parse(b"<r>x &amp; y &#65;&#x42; z\r\nend\rold</r>").unwrap();
    let root = doc.root();
    assert_eq!(doc.text(root).unwrap(), "x & y AB z\nend\nold");
    assert_eq!(doc.text_ref(root).unwrap(), "x & y AB z\nend\nold");
    assert!(matches!(
        doc.text_ref(root).unwrap(),
        Cow::Borrowed("x & y AB z\nend\nold")
    ));

    // Expanded internal entity: one decoded text node, borrowed.
    let xml = b"<!DOCTYPE r [<!ENTITY e \"expanded &amp; more\">]><r>a&e;b</r>";
    let policy = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    let doc = Document::parse_with(xml, &policy).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "aexpanded & moreb");
    assert!(matches!(
        doc.text_ref(doc.root()).unwrap(),
        Cow::Borrowed("aexpanded & moreb")
    ));
}

#[test]
fn text_ref_keep_mode_entity_references_drop_and_force_owned_join() {
    let xml = b"<!DOCTYPE r [<!ENTITY e \"X\">]><r>a&e;b</r>";
    let config = ParseConfig {
        allow_doctype: true,
        entity_mode: EntityMode::Keep,
        ..ParseConfig::default()
    };
    let doc = Document::parse_with_config(xml, &config).unwrap();
    let root = doc.root();
    // Owned text() concatenates direct Text/CDATA children and skips the
    // EntityReference node; the borrowed form returns the identical value.
    assert_eq!(doc.text(root).unwrap(), "ab");
    let borrowed = doc.text_ref(root).unwrap();
    assert_eq!(borrowed, "ab");
    assert!(matches!(borrowed, Cow::Owned(_)));

    // With only one text run beside the reference, the run is borrowed.
    let xml = b"<!DOCTYPE r [<!ENTITY e \"X\">]><r>a&e;</r>";
    let doc = Document::parse_with_config(xml, &config).unwrap();
    let borrowed = doc.text_ref(doc.root()).unwrap();
    assert_eq!(borrowed, "a");
    assert!(matches!(borrowed, Cow::Borrowed("a")));
}

#[test]
fn text_and_text_ref_reject_non_elements_like_text() {
    let doc = Document::parse(b"<r>hello<!--c--></r>").unwrap();
    let text_id = doc.first_child(doc.root()).unwrap().unwrap();
    assert_eq!(doc.node_kind(text_id).unwrap(), NodeKind::Text);
    assert_eq!(doc.text(text_id).unwrap_err(), Error::InvalidNode);
    assert_eq!(doc.text_ref(text_id).unwrap_err(), Error::InvalidNode);
}

// ---- node content / CDATA / PI / comments ------------------------------

#[test]
fn content_ref_borrows_leaf_content_and_single_descendant_runs() {
    let xml = b"<r>text<![CDATA[cdata <raw>]]><!--note--><?pi some data?></r>";
    let doc = Document::parse(xml).unwrap();
    let text_id = leaf_ids(&doc, NodeKind::Text)[0];
    let cdata_id = leaf_ids(&doc, NodeKind::CData)[0];
    let comment_id = leaf_ids(&doc, NodeKind::Comment)[0];
    let pi_id = leaf_ids(&doc, NodeKind::ProcessingInstruction)[0];

    let borrowed = doc.content_ref(text_id).unwrap();
    assert_eq!(borrowed, "text");
    assert!(matches!(borrowed, Cow::Borrowed("text")));

    let borrowed = doc.content_ref(cdata_id).unwrap();
    assert_eq!(borrowed, "cdata <raw>");
    assert!(matches!(borrowed, Cow::Borrowed("cdata <raw>")));

    let borrowed = doc.content_ref(comment_id).unwrap();
    assert_eq!(borrowed, "note");
    assert!(matches!(borrowed, Cow::Borrowed("note")));

    let borrowed = doc.content_ref(pi_id).unwrap();
    assert_eq!(borrowed, "some data");
    assert!(matches!(borrowed, Cow::Borrowed("some data")));

    // Element content is descendant text: one run stays borrowed, two runs
    // need a join, always equal to content().
    let doc = Document::parse(b"<r><a>hi</a><b>x<![CDATA[y]]></b><c>a<d>b</d></c></r>").unwrap();
    let ids = element_ids(&doc);
    let (root, a, b, c) = (ids[0], ids[1], ids[2], ids[3]);
    assert_eq!(doc.content_ref(a).unwrap(), doc.content(a).unwrap());
    assert!(matches!(doc.content_ref(a).unwrap(), Cow::Borrowed("hi")));
    let b_content = doc.content_ref(b).unwrap();
    assert_eq!(b_content, "xy");
    assert!(matches!(b_content, Cow::Owned(_)), "{b_content:?}");
    assert_eq!(doc.content_ref(c).unwrap(), doc.content(c).unwrap());
    assert_eq!(doc.content_ref(c).unwrap(), "ab");
    assert!(matches!(doc.content_ref(c).unwrap(), Cow::Owned(_)));
    assert_eq!(doc.content_ref(root).unwrap(), doc.content(root).unwrap());
    assert_eq!(doc.content_ref(root).unwrap().as_ref(), "hixyab");
    assert!(matches!(doc.content_ref(root).unwrap(), Cow::Owned(_)));

    // Keep-mode entity references have empty content.
    let config = ParseConfig {
        allow_doctype: true,
        entity_mode: EntityMode::Keep,
        ..ParseConfig::default()
    };
    let doc = Document::parse_with_config(b"<!DOCTYPE r [<!ENTITY e \"X\">]><r>a&e;b</r>", &config)
        .unwrap();
    let ref_id = leaf_ids(&doc, NodeKind::EntityReference)[0];
    assert_eq!(doc.content_ref(ref_id).unwrap(), "");
    assert!(matches!(
        doc.content_ref(ref_id).unwrap(),
        Cow::Borrowed("")
    ));
    assert_eq!(doc.descendant_text(doc.root()).unwrap(), "ab");
    assert_eq!(doc.descendant_text_ref(doc.root()).unwrap(), "ab");
}

// ---- names --------------------------------------------------------------

#[test]
fn name_refs_match_owned_names() {
    let xml = br#"<p:r xmlns:p="urn:p" xml:lang="en"><!--c--><?t d?></p:r>"#;
    let doc = Document::parse(xml).unwrap();
    let ids = element_ids(&doc);
    let root = ids[0];
    assert_eq!(
        doc.local_name_ref(root).unwrap(),
        doc.local_name(root).unwrap()
    );
    assert_eq!(doc.local_name_ref(root).unwrap(), "r");
    assert_eq!(doc.prefix_ref(root).unwrap(), Some("p"));
    assert_eq!(doc.prefix(root).unwrap().as_deref(), Some("p"));
    assert_eq!(doc.namespace_uri_ref(root).unwrap(), Some("urn:p"));
    assert_eq!(
        doc.namespace_uri_ref(root).unwrap().map(str::to_string),
        doc.namespace_uri(root).unwrap()
    );
    assert_eq!(
        doc.node_name_ref(root).unwrap(),
        doc.node_name(root).unwrap()
    );

    let leaves = element_ids(&doc);
    for child_kind in [NodeKind::Comment, NodeKind::ProcessingInstruction] {
        let leaf = leaf_ids(&doc, child_kind)[0];
        assert_eq!(
            doc.node_name_ref(leaf).unwrap(),
            doc.node_name(leaf).unwrap()
        );
        assert_eq!(
            doc.local_name_ref(leaf).unwrap(),
            doc.local_name(leaf).unwrap()
        );
        assert_eq!(doc.prefix_ref(leaf).unwrap(), None);
        assert_eq!(doc.namespace_uri_ref(leaf).unwrap(), None);
    }
    let _ = leaves;
}

// ---- attributes ---------------------------------------------------------

#[test]
fn attribute_refs_borrow_names_values_and_namespace_metadata() {
    let xml = br#"<r xmlns:p="urn:p" p:id="7" plain="v" q:x="1" xmlns:q="urn:q" xml:lang="en"/>"#;
    let doc = Document::parse(xml).unwrap();
    let root = doc.root();

    let attrs: Vec<_> = doc.attributes_ref(root).unwrap().collect();
    assert_eq!(attrs.len(), 4);
    assert_eq!(doc.attributes_ref(root).unwrap().len(), 4);
    assert_eq!(
        attrs.iter().map(|a| a.local).collect::<Vec<_>>(),
        vec!["id", "plain", "x", "lang"]
    );
    assert_eq!(
        attrs.iter().map(|a| a.prefix).collect::<Vec<_>>(),
        vec![Some("p"), None, Some("q"), Some("xml")]
    );
    assert_eq!(attrs[0].namespace, Some("urn:p"));
    assert_eq!(attrs[1].namespace, None);
    assert_eq!(attrs[2].namespace, Some("urn:q"));
    assert_eq!(
        attrs[3].namespace,
        Some("http://www.w3.org/XML/1998/namespace")
    );
    assert_eq!(
        attrs.iter().map(|a| a.value).collect::<Vec<_>>(),
        vec!["7", "v", "1", "en"]
    );
    // Qualified names: borrowed when unprefixed, owned only for prefixes.
    assert!(matches!(attrs[1].qualified(), Cow::Borrowed("plain")));
    assert!(matches!(attrs[0].qualified(), Cow::Owned(ref s) if s == "p:id"));

    // Double-ended and fused iteration agree.
    let mut back = doc.attributes_ref(root).unwrap().rev();
    assert_eq!(back.next().unwrap().local, "lang");
    assert_eq!(back.next_back().unwrap().local, "id");

    // Lookup by qualified and bare local name; xmlns declarations excluded.
    let id_attr = doc.attribute_ref(root, "p:id").unwrap().unwrap();
    assert_eq!(id_attr.value, "7");
    assert_eq!(doc.attribute_ref(root, "id").unwrap().unwrap().value, "7");
    assert_eq!(
        doc.attribute_ref(root, "plain").unwrap().unwrap().value,
        "v"
    );
    assert!(doc.attribute_ref(root, "missing").unwrap().is_none());
    assert!(doc.attribute_ref(root, "xmlns:p").unwrap().is_none());

    assert_eq!(doc.attribute_value_ref(root, "p:id").unwrap(), Some("7"));
    assert_eq!(doc.attribute_value_ref(root, "plain").unwrap(), Some("v"));
    assert_eq!(doc.attribute_value_ref(root, "missing").unwrap(), None);
    assert_eq!(doc.attribute_value(root, "p:id").unwrap(), Some("7".into()));
    assert_eq!(
        doc.attribute_value(root, "plain").unwrap(),
        Some("v".into())
    );

    // Borrowed pairs agree with the owned pair list.
    let borrowed_pairs = doc.attribute_pairs_ref(root).unwrap();
    let owned_pairs = doc.attribute_pairs(root).unwrap();
    assert_eq!(borrowed_pairs.len(), owned_pairs.len());
    for ((b_name, b_value), (o_name, o_value)) in borrowed_pairs.iter().zip(&owned_pairs) {
        assert_eq!(b_name.as_ref(), o_name);
        assert_eq!(*b_value, o_value);
    }
    assert_eq!(borrowed_pairs[1].0, "plain");
    assert!(matches!(borrowed_pairs[1].0, Cow::Borrowed("plain")));

    assert!(doc.attribute_ref(root, "missing").unwrap().is_none());
    let leaf_doc = Document::parse(b"<r>t</r>").unwrap();
    let leaf_id = leaf_doc.first_child(leaf_doc.root()).unwrap().unwrap();
    assert_eq!(
        leaf_doc.attribute_value_ref(leaf_id, "x").unwrap_err(),
        Error::InvalidNode
    );
    assert_eq!(
        leaf_doc.attribute_ref(leaf_id, "x").unwrap_err(),
        Error::InvalidNode
    );
    assert_eq!(
        leaf_doc.attributes_ref(leaf_id).unwrap_err(),
        Error::InvalidNode
    );
}

// ---- source-slice accessors --------------------------------------------

#[test]
fn source_slice_accessors_return_raw_parse_spans() {
    let xml =
        br#"<r a="x &amp; y" plain="z"><c>one &lt; two<![CDATA[&]]><!--c--><?t d?></c><e/></r>"#;
    let doc = Document::parse(xml).unwrap();
    let ids = element_ids(&doc);
    let (root, c, e) = (ids[0], ids[1], ids[2]);

    // Decoded attribute value vs raw source literal.
    assert_eq!(doc.attribute_value_ref(root, "a").unwrap(), Some("x & y"));
    assert_eq!(
        doc.attribute_value_source_ref(xml, root, "a"),
        Some("x &amp; y")
    );
    assert_eq!(
        doc.attribute_value_source_ref(xml, root, "plain"),
        Some("z")
    );
    assert_eq!(doc.attribute_value_source_ref(xml, root, "missing"), None);
    assert_eq!(doc.attribute_value_source_ref(xml, c, "a"), None);

    // Bare-local lookup matches attribute_value_ref for a prefixed attribute.
    let prefixed = br#"<p:r xmlns:p="urn:p" p:id="7"/>"#;
    let prefixed_doc = Document::parse(prefixed).unwrap();
    let prefixed_root = prefixed_doc.root();
    assert_eq!(
        prefixed_doc
            .attribute_value_ref(prefixed_root, "id")
            .unwrap(),
        Some("7")
    );
    assert_eq!(
        prefixed_doc.attribute_value_source_ref(prefixed, prefixed_root, "id"),
        Some("7")
    );
    assert_eq!(
        prefixed_doc.attribute_value_source_ref(prefixed, prefixed_root, "p:id"),
        Some("7")
    );

    // Whole-element and inner raw source slices.
    assert_eq!(
        doc.node_source_ref(xml, root),
        Some(std::str::from_utf8(xml).unwrap())
    );
    assert_eq!(
        doc.node_source_ref(xml, c),
        Some("<c>one &lt; two<![CDATA[&]]><!--c--><?t d?></c>")
    );
    assert_eq!(
        doc.inner_source_ref(xml, root),
        Some("<c>one &lt; two<![CDATA[&]]><!--c--><?t d?></c><e/>")
    );
    assert_eq!(
        doc.inner_source_ref(xml, c),
        Some("one &lt; two<![CDATA[&]]><!--c--><?t d?>")
    );
    // Decoded text differs from the raw spelling.
    assert_eq!(doc.text_ref(c).unwrap(), "one < two&");
    // Parsed self-closing element has an empty raw inner content.
    assert_eq!(doc.inner_source_ref(xml, e), Some(""));

    // Non-element handles, built documents and bad buffers return None.
    let text_id = leaf_ids(&doc, NodeKind::Text)[0];
    assert_eq!(doc.node_source_ref(xml, text_id), None);
    assert_eq!(doc.inner_source_ref(xml, text_id), None);
    assert_eq!(doc.attribute_value_source_ref(xml, text_id, "a"), None);

    let built = Document::build(
        moxml::document::ElementSpec::new(QName::local("r")).attr(QName::local("a"), "1"),
    )
    .unwrap();
    assert_eq!(built.node_source_ref(b"<r a=\"1\"/>", built.root()), None);
    assert_eq!(built.inner_source_ref(b"<r a=\"1\"/>", built.root()), None);
    assert_eq!(
        built.attribute_value_source_ref(b"<r a=\"1\"/>", built.root(), "a"),
        None
    );
    assert_eq!(
        built.attribute_value_ref(built.root(), "a").unwrap(),
        Some("1")
    );

    // Out-of-bounds or non-UTF-8 buffers yield None, never a panic or slice.
    assert_eq!(doc.node_source_ref(b"", root), None);
    assert_eq!(doc.inner_source_ref(b"", e), None);
    assert_eq!(doc.attribute_value_source_ref(b"", root, "a"), None);
    let mut broken = xml.to_vec();
    for byte in &mut broken[6..13] {
        *byte = 0xFF;
    }
    assert_eq!(doc.attribute_value_source_ref(&broken, root, "a"), None);
    assert_eq!(doc.node_source_ref(&broken, root), None);
}

#[test]
fn source_span_helpers_track_attribute_mutations() {
    let xml = br#"<r a="1" b="2"/>"#;
    let mut doc = Document::parse(xml).unwrap();
    let root = doc.root();
    assert_eq!(doc.attribute_value_source_ref(xml, root, "a"), Some("1"));

    doc.set_attribute(root, QName::local("a"), "new").unwrap();
    assert_eq!(doc.attribute_value_ref(root, "a").unwrap(), Some("new"));
    assert_eq!(doc.attribute_value_source_ref(xml, root, "a"), None);
    assert_eq!(doc.attribute_value_source_ref(xml, root, "b"), Some("2"));

    doc.remove_attribute(root, "b").unwrap();
    assert_eq!(doc.attribute_value_ref(root, "b").unwrap(), None);
    assert_eq!(doc.attribute_value_source_ref(xml, root, "b"), None);

    doc.clear_attributes(root).unwrap();
    assert!(doc.attributes_ref(root).unwrap().next().is_none());
}

#[test]
fn borrowed_accessors_see_mutations_after_reborrow() {
    let mut doc = Document::parse(b"<r a=\"old\">old</r>").unwrap();
    let root = doc.root();
    assert!(matches!(doc.text_ref(root).unwrap(), Cow::Borrowed("old")));
    assert_eq!(doc.attribute_value_ref(root, "a").unwrap(), Some("old"));

    doc.set_content(root, "new").unwrap();
    assert!(matches!(doc.text_ref(root).unwrap(), Cow::Borrowed("new")));
    assert_eq!(doc.text(root).unwrap(), "new");

    doc.append_text(root, " tail").unwrap();
    let joined = doc.text_ref(root).unwrap();
    assert_eq!(joined, "new tail");
    assert!(matches!(joined, Cow::Owned(_)));
    assert_eq!(doc.text(root).unwrap(), "new tail");

    doc.set_attribute(root, QName::local("a"), "updated")
        .unwrap();
    assert_eq!(doc.attribute_value_ref(root, "a").unwrap(), Some("updated"));
    assert_eq!(
        doc.attribute_ref(root, "a").unwrap().unwrap().value,
        "updated"
    );
}

#[test]
fn decoded_and_raw_attribute_slashes_and_whitespace_differ_as_documented() {
    let xml = br#"<r a="x&#10;y&#9;z&#13;w"/>"#;
    let doc = Document::parse(xml).unwrap();
    let root = doc.root();
    assert_eq!(
        doc.attribute_value_ref(root, "a").unwrap(),
        Some("x\ny\tz\rw")
    );
    assert_eq!(
        doc.attribute_value_source_ref(xml, root, "a"),
        Some("x&#10;y&#9;z&#13;w")
    );
    // Literal tabs/newlines normalise in the decoded value, not the raw slice.
    let xml = b"<r a=\"x\ty\r\nz\"/>";
    let doc = Document::parse(xml).unwrap();
    assert_eq!(
        doc.attribute_value_ref(doc.root(), "a").unwrap(),
        Some("x y z")
    );
    assert_eq!(
        doc.attribute_value_source_ref(xml, doc.root(), "a"),
        Some("x\ty\r\nz")
    );
}

// ---- zero-allocation borrowed walk -------------------------------------

fn walk_borrowed(doc: &Document, id: NodeId, checksum: &mut usize) {
    if let Ok(name) = doc.local_name_ref(id) {
        *checksum = checksum.wrapping_add(name.len());
    }
    if let Ok(Some(prefix)) = doc.prefix_ref(id) {
        *checksum = checksum.wrapping_add(prefix.len());
    }
    if let Ok(text) = doc.text_ref(id) {
        *checksum = checksum.wrapping_add(text.len());
    }
    if let Ok(attrs) = doc.attributes_ref(id) {
        for attr in attrs {
            let qualified_len = match attr.prefix {
                Some(prefix) => prefix.len() + 1 + attr.local.len(),
                None => attr.qualified().len(),
            };
            *checksum = checksum
                .wrapping_add(qualified_len)
                .wrapping_add(attr.value.len());
        }
    }
    if let Ok(Some(attr)) = doc.attribute_ref(id, "id") {
        *checksum = checksum.wrapping_add(attr.value.len());
    }
    let mut child = doc.first_child(id).ok().flatten();
    while let Some(child_id) = child {
        if doc.node_kind(child_id) == Ok(NodeKind::Element) {
            walk_borrowed(doc, child_id, checksum);
        }
        child = doc.next_sibling(child_id).ok().flatten();
    }
}

fn walk_owned(doc: &Document, id: NodeId, checksum: &mut usize) {
    if let Ok(name) = doc.local_name(id) {
        *checksum = checksum.wrapping_add(name.len());
    }
    if let Ok(prefix) = doc.prefix(id) {
        *checksum = checksum.wrapping_add(prefix.map_or(0, |p| p.len()));
    }
    if let Ok(text) = doc.text(id) {
        *checksum = checksum.wrapping_add(text.len());
    }
    if let Ok(pairs) = doc.attribute_pairs(id) {
        for (name, value) in pairs {
            *checksum = checksum.wrapping_add(name.len()).wrapping_add(value.len());
        }
    }
    if let Ok(Some(value)) = doc.attribute_value(id, "id") {
        *checksum = checksum.wrapping_add(value.len());
    }
    let mut child = doc.first_child(id).ok().flatten();
    while let Some(child_id) = child {
        if doc.node_kind(child_id) == Ok(NodeKind::Element) {
            walk_owned(doc, child_id, checksum);
        }
        child = doc.next_sibling(child_id).ok().flatten();
    }
}

fn walk_fixture() -> String {
    let mut xml = String::from(r#"<catalog xmlns="urn:catalog">"#);
    for i in 0..120 {
        xml.push_str(&format!(
            r#"<item id="i{i}" n="{i}"><name>Record {i}</name><description>Value {i} &amp; more</description><empty/></item>"#
        ));
    }
    xml.push_str("</catalog>");
    xml
}

#[test]
fn borrowed_host_walk_allocates_nothing() {
    let xml = walk_fixture();
    let doc = Document::parse(xml.as_bytes()).unwrap();

    // Warm the thread-locals and code paths before measuring.
    let mut warm = 0usize;
    walk_borrowed(&doc, doc.root(), &mut warm);
    let mut owned_warm = 0usize;
    walk_owned(&doc, doc.root(), &mut owned_warm);

    let mut borrowed_checksum = 0usize;
    let (borrowed_allocs, borrowed_bytes) = measure_allocations(|| {
        walk_borrowed(&doc, doc.root(), &mut borrowed_checksum);
    });
    std::hint::black_box(borrowed_checksum);
    assert!(borrowed_checksum > 0);
    assert_eq!(
        borrowed_allocs, 0,
        "borrowed walk allocated {borrowed_allocs} times ({borrowed_bytes} bytes)"
    );
    assert_eq!(borrowed_bytes, 0);

    let mut owned_checksum = 0usize;
    let (owned_allocs, owned_bytes) = measure_allocations(|| {
        walk_owned(&doc, doc.root(), &mut owned_checksum);
    });
    std::hint::black_box(owned_checksum);
    assert!(owned_checksum > 0);
    assert_eq!(
        borrowed_checksum, owned_checksum,
        "borrowed and owned walks must materialize identical values"
    );
    assert!(
        owned_allocs > 0 && owned_bytes > 0,
        "owned walk should allocate (got {owned_allocs} calls, {owned_bytes} bytes)"
    );
}
