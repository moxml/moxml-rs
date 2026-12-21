//! Unbounded, iterative document build and deep handle chains (moxml-rs#52).

use moxml::document::*;

fn deep_spec(depth: usize) -> ElementSpec {
    let mut spec = ElementSpec::new(QName::local("a"));
    for _ in 1..depth {
        spec = ElementSpec::new(QName::local("a")).child(spec);
    }
    spec
}

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .expect("deep build must not overflow a 256 KiB stack")
}

#[test]
fn build_serialize_and_reparse_a_20000_level_chain() {
    let depth = 20_000;
    let xml = on_small_stack(move || {
        let doc = Document::build(deep_spec(depth)).unwrap();
        let xml = doc.to_xml().unwrap();
        assert_eq!(xml.len(), 7 * depth);
        let policy = ParserPolicy {
            max_depth: depth,
            ..ParserPolicy::default()
        };
        let parsed = Document::parse_with(xml.as_bytes(), &policy).unwrap();
        assert_eq!(parsed.element_rows().len(), depth);
        assert_eq!(parsed.node_span(parsed.root()), Some(0..7 * depth));
        xml
    });
    assert_eq!(xml.len(), 7 * depth);
}

#[test]
fn dropping_an_unbuilt_deep_spec_is_iterative() {
    on_small_stack(|| {
        let spec = deep_spec(20_000);
        drop(spec);
    });
}

#[test]
fn a_failed_deep_build_drops_its_unvisited_spec_iteratively() {
    on_small_stack(|| {
        let root = ElementSpec::new(QName::local("a"))
            .declare(Some("p"), "urn:a")
            .declare(Some("p"), "urn:b")
            .child(deep_spec(20_000));
        assert!(matches!(
            Document::build(root),
            Err(Error::DuplicateAttribute(_))
        ));
    });
}

#[test]
fn append_element_has_no_depth_ceiling_or_ancestor_walk() {
    let depth = 20_000;
    on_small_stack(move || {
        let mut doc = Document::with_root(QName::local("a")).unwrap();
        let mut id = doc.root();
        for _ in 1..depth {
            id = doc.append_element(id, QName::local("a")).unwrap();
        }
        assert_eq!(doc.to_xml().unwrap().len(), 7 * depth);
    });
}
