//! End-to-end streaming pipeline tests: DOM parity, bounded memory,
//! selector filtering, record materialization and error behavior.

use std::io::{self, Read, Write};

use sha2::{Digest, Sha256};

use moxml::c14n::{
    canonical_digest_xml, canonicalize_node, canonicalize_xml, C14nOptions, CanonicalizeOptions,
};
use moxml::document::{Document, Error};
use moxml::materializer::{MaterializedAttribute, MaterializedKind, MaterializedRecord};
use moxml::pipeline::{
    C14nSink, DigestWriter, FilterSink, Pipeline, PipelineError, RecordSink, Selector,
};

const FIXTURES: &[&str] = &[
    r#"<r b="2" a="1"/>"#,
    r#"<n:r xmlns:n="urn:n" xmlns:m="urn:m"><n:a m:k="v"/></n:r>"#,
    r#"<r xmlns="urn:x"><a xmlns="urn:y"/></r>"#,
    r#"<r xmlns=""><a/></r>"#,
    r#"<r>1 &lt; 2 &amp; 3</r>"#,
    r#"<r><![CDATA[raw data]]><b/></r>"#,
    r#"<r><!--gone--><a/></r>"#,
    r#"<r><?pi data?><a/></r>"#,
    r#"<r>a&lt;b&amp;c</r>"#,
    r#"<r><a/><b></b></r>"#,
    r#"<r>  x  <a/>  y  </r>"#,
    r#"<r a='single "double"'/>"#,
    "<r>café — naïve</r>",
    r#"<r xmlns="urn:a"><c:b xmlns:c="urn:c"><d xmlns="urn:d"/></c:b></r>"#,
    r#"<?xml version="1.0" encoding="UTF-8"?><r a="1"/>"#,
    r#"<?a?><r/><?b?>"#,
    r#"<?a?><r/><?b?><!--c-->"#,
    r#"<!--prolog--><r><!--inner--><!--x--></r><!--epilog-->"#,
    r#"<r a="x&#10;y&#9;z&#13;w"/>"#,
    r#"<r a="line1
line2&#13;&#10;tab	here"/>"#,
    "<r>line1\r\nline2\rline3&#13;&#10;end</r>",
    "<r><![CDATA[line1\r\nline2\rline3]]></r>",
    r#"<r xml:lang="en" xmlns:z="urn:z" z:b="2" a="1" xmlns:a="urn:a" a:c="3"/>"#,
    r#"<r><?pi   padded data  ?></r>"#,
    r#"<r><!----><a/></r>"#,
    r#"<ns:r xmlns:ns="urn:ns"><ns:item id="1">one</ns:item><plain p:at="v" xmlns:p="urn:p">two</plain></ns:r>"#,
    "<r>café</r>",
    "<r>😀 &amp; ok</r>",
    r#"<r xmlns:p="urn:p"><p:a p:b="v">&amp;text<![CDATA[x<y]]><!--c--><?t d?></p:a></r>"#,
    "\u{feff}<r a=\"1\"/>",
    "  <r/>  ",
    "<?xml version='1.0' standalone='yes'?>\n<!--prolog-->\n<r/>\n<?tail?>\n",
];

fn c14n_options(with_comments: bool) -> CanonicalizeOptions {
    if with_comments {
        CanonicalizeOptions::with_comments()
    } else {
        CanonicalizeOptions::default()
    }
}

#[test]
fn streaming_c14n_and_digest_match_dom_across_chunk_boundaries() {
    for xml in FIXTURES {
        let bytes = xml.as_bytes();
        for with_comments in [false, true] {
            let options = c14n_options(with_comments);
            let expected = canonicalize_xml(bytes, &options)
                .unwrap_or_else(|err| panic!("DOM c14n failed for {xml:?}: {err}"));
            let expected_digest = canonical_digest_xml(bytes, &options).unwrap();
            for chunk_size in [1usize, 2, 3, 5, 7, 16, 64, 4096] {
                let pipeline = Pipeline::new()
                    .with_chunk_size(chunk_size)
                    .with_comments(with_comments);
                let mut out = Vec::new();
                let stats = pipeline
                    .canonicalize(bytes, &mut out)
                    .unwrap_or_else(|err| {
                        panic!(
                            "streaming c14n failed for {xml:?} (chunk {chunk_size}, comments {with_comments}): {err}"
                        )
                    });
                assert_eq!(
                    String::from_utf8(out).unwrap(),
                    expected,
                    "canonical mismatch for {xml:?} (chunk {chunk_size}, comments {with_comments})"
                );
                assert_eq!(stats.bytes_in, bytes.len() as u64);
                assert_eq!(stats.bytes_out, expected.len() as u64);
                assert_eq!(stats.records, 0);
                assert!(stats.peak_buffered_bytes <= pipeline.config().max_buffer_bytes);

                let (digest, dstats) = pipeline.digest(bytes).unwrap();
                assert_eq!(
                    digest, expected_digest,
                    "digest mismatch for {xml:?} (chunk {chunk_size}, comments {with_comments})"
                );
                assert_eq!(dstats.bytes_in, bytes.len() as u64);
                assert_eq!(dstats.bytes_out, expected.len() as u64);
            }
        }
    }
}

#[test]
fn streaming_materialize_matches_dom_materializer() {
    for xml in FIXTURES {
        let bytes = xml.as_bytes();
        let doc = Document::parse(bytes).unwrap();
        let expected = doc.materialize().unwrap();
        for chunk_size in [1usize, 2, 5, 64, 4096] {
            let pipeline = Pipeline::new().with_chunk_size(chunk_size);
            let mut records = Vec::new();
            let stats = pipeline
                .materialize(bytes, |record| records.push(record.clone()))
                .unwrap_or_else(|err| {
                    panic!("streaming materialize failed for {xml:?} (chunk {chunk_size}): {err}")
                });
            assert_eq!(
                records, expected,
                "materialize mismatch for {xml:?} (chunk {chunk_size})"
            );
            assert_eq!(stats.records, expected.len() as u64);
            assert_eq!(stats.bytes_in, bytes.len() as u64);
            assert_eq!(stats.bytes_out, 0);
            assert!(stats.peak_buffered_bytes <= pipeline.config().max_buffer_bytes);
        }
    }
}

#[test]
fn selector_parses_and_matches_streaming_paths() {
    let root = Selector::parse("/root/item").unwrap();
    assert!(root.matches(&["root", "item"]));
    assert!(!root.matches(&["root", "item", "child"]));
    assert!(!root.matches(&["root", "other"]));
    assert!(!root.matches(&["other", "item"]));
    assert_eq!(root.as_str(), "/root/item");

    let relative = Selector::parse("root/item").unwrap();
    assert!(relative.matches(&["root", "item"]));
    assert!(!relative.matches(&["root", "x", "item"]));

    let anywhere = Selector::parse("//item").unwrap();
    assert!(anywhere.matches(&["root", "item"]));
    assert!(anywhere.matches(&["root", "group", "item"]));
    assert!(anywhere.matches(&["item"]));
    assert!(!anywhere.matches(&["root", "items"]));

    let descendant = Selector::parse("/root//item").unwrap();
    assert!(descendant.matches(&["root", "item"]));
    assert!(descendant.matches(&["root", "a", "b", "item"]));
    assert!(!descendant.matches(&["other", "item"]));

    let wildcard = Selector::parse("/*/*").unwrap();
    assert!(wildcard.matches(&["a", "b"]));
    assert!(!wildcard.matches(&["a"]));
    assert!(!wildcard.matches(&["a", "b", "c"]));

    let qualified = Selector::parse("//ns:item").unwrap();
    assert!(qualified.matches(&["ns:root", "ns:item"]));
    assert!(!qualified.matches(&["root", "item"]));
    assert!(!qualified.matches(&["other:item"]));

    let local = Selector::parse("//item").unwrap();
    assert!(local.matches(&["ns:root", "ns:item"]));
    assert!(local.matches(&["root", "item"]));

    for bad in [
        "", "/", "//", "a/", "/a/", "a//", "/a//", "//a/", "a[1]", "//@id", "a b", "ns:*", ":a",
        "a:", "a:b:c", "a/['x']", "child::a",
    ] {
        let err = Selector::parse(bad).unwrap_err();
        assert!(
            matches!(err, PipelineError::Selector(_)),
            "expected selector error for {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn select_records_matches_dom_subtrees() {
    let xml = br#"<catalog xmlns:p="urn:p">
  <section>
    <item id="1" p:rank="a"><name>first</name><note>  spaced  </note></item>
    <group>
      <item id="2"><name>second</name><tags><tag>x</tag><tag>y</tag></tags></item>
    </group>
  </section>
  <item id="3"><name>third<![CDATA[raw]]><!--c--><?pi data?></name></item>
</catalog>"#;
    let doc = Document::parse(xml).unwrap();
    let matches = doc.xpath("//item").unwrap();
    let ids = matches.node_ids();
    let mut expected = Vec::new();
    for id in &ids {
        expected.extend(doc.materialize_node(*id).unwrap());
    }
    for chunk_size in [1usize, 3, 17, 4096] {
        let pipeline = Pipeline::new().with_chunk_size(chunk_size);
        let selector = Selector::parse("//item").unwrap();
        let mut records = Vec::new();
        let stats = pipeline
            .select_records(&xml[..], &selector, |record| records.push(record.clone()))
            .unwrap();
        assert_eq!(
            records, expected,
            "select_records mismatch (chunk {chunk_size})"
        );
        assert_eq!(stats.records, expected.len() as u64);
        assert_eq!(stats.bytes_in, xml.len() as u64);
        assert!(stats.peak_buffered_bytes <= pipeline.config().max_buffer_bytes);

        // Outermost match semantics: nested item elements are not
        // emitted as separate selected subtrees.
        let roots: Vec<_> = records
            .iter()
            .filter(|record| record.kind == MaterializedKind::Element && record.depth == 0)
            .collect();
        assert_eq!(roots.len(), 3, "expected three top-level item matches");
        assert_eq!(
            roots
                .iter()
                .map(|record| record.attributes[0].value.as_str())
                .collect::<Vec<_>>(),
            vec!["1", "2", "3"]
        );
    }
}

#[test]
fn filter_sink_composes_with_c14n_and_outermost_semantics() {
    let xml = br#"<root><item b="2" a="1"><inner/></item><other/><item b="4" a="3"/></root>"#;
    let pipeline = Pipeline::new();
    let selector = Selector::parse("//item").unwrap();
    let mut out = Vec::new();
    let (sink, stats) = pipeline
        .filter(&xml[..], &selector, C14nSink::new(&mut out, false))
        .unwrap();
    drop(sink);
    let expected = r#"<item a="1" b="2"><inner></inner></item><item a="3" b="4"></item>"#;
    assert_eq!(String::from_utf8(out).unwrap(), expected);
    assert_eq!(stats.bytes_in, xml.len() as u64);
    assert_eq!(stats.bytes_out, expected.len() as u64);

    // Nested matches stay one outermost match.
    let nested = br#"<r><item id="outer"><item id="inner"/></item></r>"#;
    let selector = Selector::parse("//item").unwrap();
    let mut records = Vec::new();
    let stats = pipeline
        .select_records(&nested[..], &selector, |record| {
            records.push(record.clone())
        })
        .unwrap();
    let roots: Vec<_> = records
        .iter()
        .filter(|record| record.kind == MaterializedKind::Element && record.depth == 0)
        .collect();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].attributes[0].value, "outer");
    assert_eq!(stats.records, 2);

    // Filter with a record sink matches materializing only the match.
    let doc = Document::parse(nested).unwrap();
    let item_ids = doc.xpath("//item").unwrap().node_ids();
    let outer = item_ids[0];
    let expected = doc.materialize_node(outer).unwrap();
    assert_eq!(records, expected);
}

#[test]
fn filtered_c14n_matches_dom_node_canonicalization_with_inherited_namespaces() {
    let xml = br#"<root xmlns="urn:def" xmlns:p="urn:p"><item p:k="v" b="2" a="1">text</item><item>two</item></root>"#;
    let doc = Document::parse(xml).unwrap();
    let item_ids = doc.xpath("/*/*").unwrap().node_ids();
    let mut expected = String::new();
    for id in item_ids {
        expected.push_str(&canonicalize_node(&doc, id, &C14nOptions::default()).unwrap());
    }
    let selector = Selector::parse("/root/item").unwrap();
    let mut out = Vec::new();
    let (sink, stats) = Pipeline::new()
        .filter(&xml[..], &selector, C14nSink::new(&mut out, false))
        .unwrap();
    drop(sink);
    assert_eq!(String::from_utf8(out).unwrap(), expected);
    assert!(expected.contains(r#"xmlns="urn:def""#));
    assert!(expected.contains(r#"xmlns:p="urn:p""#));
    assert_eq!(stats.bytes_out, expected.len() as u64);
}

#[test]
fn digest_writer_is_incremental_sha256() {
    let mut writer = DigestWriter::new();
    writer.write_all(b"hello ").unwrap();
    writer.write_all(b"world").unwrap();
    assert_eq!(writer.bytes_written(), 11);
    // sha256("hello world")
    assert_eq!(
        writer.finalize(),
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
}

#[test]
fn malformed_and_policy_errors_surface_like_dom_parse() {
    // Mismatched end tag mid-stream.
    for chunk_size in [1usize, 7, 64] {
        let xml = b"<root><item>1</item></wrong></root>";
        let err = Pipeline::new()
            .with_chunk_size(chunk_size)
            .digest(&xml[..])
            .unwrap_err();
        match err {
            PipelineError::Xml(Error::Malformed { message, .. }) => {
                assert!(message.contains("does not match"), "message: {message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    // Truncated document.
    let err = Pipeline::new().digest(&b"<root><a>"[..]).unwrap_err();
    assert!(matches!(
        err,
        PipelineError::Xml(Error::Malformed { message, .. }) if message.contains("unclosed")
    ));

    // Undefined entity.
    let err = Pipeline::new()
        .digest(&b"<root>&nope;</root>"[..])
        .unwrap_err();
    assert!(matches!(
        err,
        PipelineError::Xml(Error::UndefinedEntity(name)) if name == "nope"
    ));

    // Invalid UTF-8, including across chunk boundaries.
    let invalid = b"<r>ok\xff</r>";
    for chunk_size in [1usize, 4, 64] {
        let err = Pipeline::new()
            .with_chunk_size(chunk_size)
            .digest(&invalid[..])
            .unwrap_err();
        assert!(
            matches!(err, PipelineError::Xml(Error::Encoding)),
            "expected Encoding error, got {err:?}"
        );
    }

    // DOCTYPE rejected under the default policy.
    let err = Pipeline::new()
        .digest(&b"<!DOCTYPE r><r/>"[..])
        .unwrap_err();
    assert!(matches!(err, PipelineError::Xml(Error::DoctypeForbidden)));

    // Nesting depth policy.
    let deep: String = (0..10).map(|i| format!("<e{i}>")).collect::<String>()
        + &(0..10)
            .rev()
            .map(|i| format!("</e{i}>"))
            .collect::<String>();
    let err = Pipeline::new()
        .with_max_depth(5)
        .digest(deep.as_bytes())
        .unwrap_err();
    assert!(matches!(err, PipelineError::Xml(Error::DepthLimit)));
    // Under the default depth the same document parses.
    assert!(Pipeline::new().digest(deep.as_bytes()).is_ok());

    // Text outside the root / content after the root.
    let err = Pipeline::new().digest(&b"<r/>trailing"[..]).unwrap_err();
    assert!(matches!(err, PipelineError::Xml(Error::Malformed { .. })));
    let err = Pipeline::new().digest(&b"<r/><s/>"[..]).unwrap_err();
    assert!(matches!(err, PipelineError::Xml(Error::Malformed { .. })));

    // Unbound prefix.
    let err = Pipeline::new().digest(&b"<p:r/>"[..]).unwrap_err();
    assert!(matches!(
        err,
        PipelineError::Xml(Error::UnboundPrefix(prefix)) if prefix == "p"
    ));

    // Duplicate attribute.
    let err = Pipeline::new()
        .digest(&b"<r a=\"1\" a=\"2\"/>"[..])
        .unwrap_err();
    assert!(matches!(
        err,
        PipelineError::Xml(Error::DuplicateAttribute(name)) if name == "a"
    ));
}

#[test]
fn buffer_limit_is_enforced_and_long_text_streams_c14n() {
    // A single text node bigger than the cap fails in the coalescing
    // record sink.
    let big_text = format!("<r>{}</r>", "x".repeat(4096));
    let pipeline = Pipeline::new()
        .with_chunk_size(1024)
        .with_max_buffer_bytes(1024);
    let err = pipeline
        .materialize(big_text.as_bytes(), |_| {})
        .unwrap_err();
    match err {
        PipelineError::BufferLimit { limit, requested } => {
            assert_eq!(limit, 1024);
            assert!(requested > limit);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // A giant attribute value exceeds the token cap in C14N too.
    let big_attr = format!("<r a=\"{}\"/>", "y".repeat(4096));
    let err = pipeline
        .digest(big_attr.as_bytes())
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(
        err,
        PipelineError::BufferLimit { limit: 1024, .. }
    ));

    // Text itself does not buffer in the canonicalizer: the same
    // oversized text node streams under a small cap and matches the
    // DOM canonical form.
    let expected = canonicalize_xml(big_text.as_bytes(), &CanonicalizeOptions::default()).unwrap();
    let mut out = Vec::new();
    let stats = pipeline
        .canonicalize(big_text.as_bytes(), &mut out)
        .unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), expected);
    assert_eq!(stats.bytes_in, big_text.len() as u64);
    assert_eq!(stats.bytes_out, expected.len() as u64);
    assert!(stats.peak_buffered_bytes <= 1024);

    // Zero cap is rejected up front.
    let err = Pipeline::new()
        .with_max_buffer_bytes(0)
        .digest(&b"<r/>"[..])
        .unwrap_err();
    assert!(matches!(err, PipelineError::BufferLimit { limit: 0, .. }));
}

#[test]
fn io_errors_propagate() {
    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("source failed"))
        }
    }
    let err = Pipeline::new().digest(FailingReader).unwrap_err();
    assert!(matches!(err, PipelineError::Io(_)));

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("sink failed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = FailingWriter;
    let err = Pipeline::new()
        .canonicalize(&b"<r/>"[..], &mut writer)
        .unwrap_err();
    assert!(matches!(err, PipelineError::Io(_)));
}

// ---------------------------------------------------------------------------
// Procedurally generated large input (no materialized input string)
// ---------------------------------------------------------------------------

const HEADER: &[u8] = b"<catalog>";
const FOOTER: &[u8] = b"</catalog>";
const PAYLOAD: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";

#[derive(Clone, Copy, PartialEq, Eq)]
enum GenPhase {
    Header,
    Items,
    Footer,
    Done,
}

/// Generates a canonical XML document on the fly: a `<catalog>` of
/// `total_items` identical-shape items. Every item has fixed-width
/// zero-padded numbers so the canonical bytes equal the generated bytes
/// and every item has the same byte length.
struct GeneratedXml {
    total_items: usize,
    next_item: usize,
    phase: GenPhase,
    current: Vec<u8>,
    pos: usize,
}

impl GeneratedXml {
    fn new(total_items: usize) -> Self {
        GeneratedXml {
            total_items,
            next_item: 0,
            phase: GenPhase::Header,
            current: HEADER.to_vec(),
            pos: 0,
        }
    }

    fn advance(&mut self) {
        match self.phase {
            GenPhase::Header => {
                if self.total_items > 0 {
                    self.next_item = 1;
                    self.build_item(0);
                    self.phase = GenPhase::Items;
                } else {
                    self.current.clear();
                    self.current.extend_from_slice(FOOTER);
                    self.pos = 0;
                    self.phase = GenPhase::Footer;
                }
            }
            GenPhase::Items => {
                if self.next_item < self.total_items {
                    let index = self.next_item;
                    self.next_item += 1;
                    self.build_item(index);
                } else {
                    self.current.clear();
                    self.current.extend_from_slice(FOOTER);
                    self.pos = 0;
                    self.phase = GenPhase::Footer;
                }
            }
            GenPhase::Footer | GenPhase::Done => {
                self.current.clear();
                self.pos = 0;
                self.phase = GenPhase::Done;
            }
        }
    }

    fn build_item(&mut self, index: usize) {
        self.current.clear();
        let _ = write!(
            self.current,
            "<item id=\"{index:08}\"><name>record {index:08}</name><description>payload-{index:08}-{PAYLOAD}</description></item>"
        );
        self.pos = 0;
    }
}

impl Read for GeneratedXml {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut written = 0usize;
        while written < out.len() {
            if self.pos >= self.current.len() {
                if self.phase == GenPhase::Done {
                    break;
                }
                self.advance();
                if self.phase == GenPhase::Done {
                    break;
                }
            }
            let available = self.current.len() - self.pos;
            let take = available.min(out.len() - written);
            out[written..written + take].copy_from_slice(&self.current[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
        Ok(written)
    }
}

/// Reads the generator independently and returns (length, sha256 hex).
fn generator_reference(total_items: usize) -> (u64, String) {
    let mut reader = GeneratedXml::new(total_items);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut length = 0u64;
    loop {
        let n = reader.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        length += n as u64;
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    (length, hex)
}

#[test]
fn large_streaming_digest_is_bounded_and_matches_reference() {
    // ~5 MB vs ~50 MB generated on the fly (never held in memory).
    const SMALL_ITEMS: usize = 20_000;
    const LARGE_ITEMS: usize = 200_000;
    let (small_len, small_ref) = generator_reference(SMALL_ITEMS);
    let (large_len, large_ref) = generator_reference(LARGE_ITEMS);
    assert!(
        small_len > 4 * 1024 * 1024,
        "small input is {small_len} bytes"
    );
    assert!(
        large_len > 40 * 1024 * 1024,
        "large input is {large_len} bytes"
    );

    let pipeline = Pipeline::new();
    let cap = pipeline.config().max_buffer_bytes;

    let (small_digest, small_stats) = pipeline.digest(GeneratedXml::new(SMALL_ITEMS)).unwrap();
    let (large_digest, large_stats) = pipeline.digest(GeneratedXml::new(LARGE_ITEMS)).unwrap();

    // The generated document is already canonical, so the canonical
    // bytes equal the input bytes: digest, bytes_out and bytes_in all
    // agree with the independent reference.
    assert_eq!(small_digest, small_ref);
    assert_eq!(large_digest, large_ref);
    assert_eq!(small_stats.bytes_in, small_len);
    assert_eq!(small_stats.bytes_out, small_len);
    assert_eq!(large_stats.bytes_in, large_len);
    assert_eq!(large_stats.bytes_out, large_len);
    assert_eq!(small_stats.records, 0);
    assert_eq!(large_stats.records, 0);

    // Bounded memory: same peak for a 10x larger input, far below the
    // input size and the configured cap.
    assert_eq!(
        small_stats.peak_buffered_bytes, large_stats.peak_buffered_bytes,
        "peak buffer must not depend on document size"
    );
    assert!(
        large_stats.peak_buffered_bytes <= cap,
        "peak {} exceeds cap {cap}",
        large_stats.peak_buffered_bytes
    );
    assert!(
        (large_stats.peak_buffered_bytes as u64) < large_len / 100,
        "peak {} is not small relative to {} input bytes",
        large_stats.peak_buffered_bytes,
        large_len
    );
}

#[test]
fn large_streaming_records_and_selection_are_bounded() {
    // Scale chosen so debug-build tests stay fast: ~1 MB vs ~9 MB.
    const SMALL_ITEMS: usize = 4_000;
    const LARGE_ITEMS: usize = 36_000;
    let (small_len, _) = generator_reference(SMALL_ITEMS);
    let (large_len, _) = generator_reference(LARGE_ITEMS);

    let pipeline = Pipeline::new();
    let cap = pipeline.config().max_buffer_bytes;

    // Materialize every record: 5 per item (text+element pairs for name
    // and description, plus the item element) + 1 for the root.
    let mut small_count = 0u64;
    let small_stats = pipeline
        .materialize(GeneratedXml::new(SMALL_ITEMS), |node| {
            if node.kind == MaterializedKind::Element && node.depth == 0 {
                assert_eq!(node.qname.as_deref(), Some("catalog"));
            }
            small_count += 1;
        })
        .unwrap();
    let mut large_count = 0u64;
    let large_stats = pipeline
        .materialize(GeneratedXml::new(LARGE_ITEMS), |_| large_count += 1)
        .unwrap();
    assert_eq!(small_count, 5 * SMALL_ITEMS as u64 + 1);
    assert_eq!(large_count, 5 * LARGE_ITEMS as u64 + 1);
    assert_eq!(small_stats.records, small_count);
    assert_eq!(large_stats.records, large_count);
    assert_eq!(small_stats.bytes_in, small_len);
    assert_eq!(large_stats.bytes_in, large_len);
    assert_eq!(
        small_stats.peak_buffered_bytes, large_stats.peak_buffered_bytes,
        "record peak buffer must not depend on document size"
    );
    assert!(large_stats.peak_buffered_bytes <= cap);
    assert!((large_stats.peak_buffered_bytes as u64) < large_len / 10);

    // Select only //item subtrees: 5 records per item, no root record.
    let selector = Selector::parse("//item").unwrap();
    let mut small_matches = 0u64;
    let small_sel = pipeline
        .select_records(GeneratedXml::new(SMALL_ITEMS), &selector, |node| {
            if node.kind == MaterializedKind::Element && node.depth == 0 {
                small_matches += 1;
                assert_eq!(node.qname.as_deref(), Some("item"));
                assert_eq!(node.namespace_uri, None);
                assert_eq!(
                    node.attributes,
                    vec![MaterializedAttribute {
                        name: "id".into(),
                        value: format!("{:08}", small_matches - 1),
                        namespace_uri: None,
                        prefix: None,
                    }]
                );
            }
        })
        .unwrap();
    assert_eq!(small_matches, SMALL_ITEMS as u64);
    assert_eq!(small_sel.records, 5 * SMALL_ITEMS as u64);

    let mut large_matches = 0u64;
    let large_sel = pipeline
        .select_records(GeneratedXml::new(LARGE_ITEMS), &selector, |node| {
            if node.kind == MaterializedKind::Element && node.depth == 0 {
                large_matches += 1;
                assert!(node.attributes.len() == 1);
            }
        })
        .unwrap();
    assert_eq!(large_matches, LARGE_ITEMS as u64);
    assert_eq!(large_sel.records, 5 * LARGE_ITEMS as u64);
    assert_eq!(large_sel.bytes_in, large_len);
    assert_eq!(
        small_sel.peak_buffered_bytes, large_sel.peak_buffered_bytes,
        "selection peak buffer must not depend on document size"
    );
    assert!(large_sel.peak_buffered_bytes <= cap);
}

#[test]
fn materialized_records_do_not_depend_on_chunking() {
    let xml =
        r#"<r xmlns:p="urn:p"><p:a p:b="v">&amp;text<![CDATA[x<y]]><!--c--><?t d?></p:a></r>"#;
    let expected = Document::parse(xml.as_bytes())
        .unwrap()
        .materialize()
        .unwrap();
    for chunk_size in [1usize, 2, 4, 8, 32] {
        let mut records: Vec<MaterializedRecord> = Vec::new();
        Pipeline::new()
            .with_chunk_size(chunk_size)
            .materialize(xml.as_bytes(), |record| records.push(record.clone()))
            .unwrap();
        assert_eq!(records, expected, "chunk size {chunk_size}");
    }
}

#[test]
fn direct_sink_composition_records_and_c14n_share_stats() {
    let xml = br#"<r xmlns:p="urn:p"><item p:z="1" a="2">hello<![CDATA[!]]></item></r>"#;
    let pipeline = Pipeline::new();
    let mut records = Vec::new();
    let mut canonical = Vec::new();
    let selector = Selector::parse("//item").unwrap();

    // FilterSink wrapped manually around a RecordSink: same behavior as
    // Pipeline::select_records, demonstrating stage composition.
    let record_sink = RecordSink::new(
        |record: &MaterializedRecord| records.push(record.clone()),
        4096,
    );
    let filtered = FilterSink::new(selector, record_sink);
    let (sink, stats) = pipeline.run(&xml[..], filtered).unwrap();
    assert_eq!(stats.records, 3); // text, cdata, item element
    let inner = sink.into_inner();
    assert_eq!(inner.records(), stats.records);
    assert_eq!(records.last().unwrap().kind, MaterializedKind::Element);
    assert_eq!(records.last().unwrap().namespace_uri, None);

    let (c14n_sink, cstats) = pipeline
        .run(&xml[..], C14nSink::new(&mut canonical, false))
        .unwrap();
    let _ = c14n_sink;
    assert_eq!(cstats.bytes_out, canonical.len() as u64);
    assert_eq!(
        String::from_utf8(canonical).unwrap(),
        r#"<r xmlns:p="urn:p"><item a="2" p:z="1">hello!</item></r>"#
    );
}
