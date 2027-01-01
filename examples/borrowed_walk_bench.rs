//! Host-materialization walk benchmark for moxml-rs#128: owned accessors
//! (`text`, `attribute_pairs`, `attribute_value`) versus borrowed accessors
//! (`text_ref`, `attributes_ref`, `attribute_ref`).
//!
//! Both walks traverse the same parsed document with the same non-allocating
//! child/sibling iteration and compute the same checksum. The benchmark
//! reports wall time and heap allocations per iteration measured by a
//! counting global allocator.
//!
//! Usage: cargo run --release --example borrowed_walk_bench [iterations] [records]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use moxml::document::{Document, NodeId, NodeKind};

struct Counting;

static TRACK: AtomicBool = AtomicBool::new(false);
static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACK.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if TRACK.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if TRACK.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size.saturating_sub(layout.size()), Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn owned_walk(doc: &Document, id: NodeId, checksum: &mut usize) {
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
            owned_walk(doc, child_id, checksum);
        }
        child = doc.next_sibling(child_id).ok().flatten();
    }
}

fn borrowed_walk(doc: &Document, id: NodeId, checksum: &mut usize) {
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
                None => attr.local.len(),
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
            borrowed_walk(doc, child_id, checksum);
        }
        child = doc.next_sibling(child_id).ok().flatten();
    }
}

fn fixture(records: usize) -> String {
    let mut xml = String::from(r#"<catalog xmlns="urn:catalog">"#);
    for i in 0..records {
        xml.push_str(&format!(
            r#"<item id="i{i}" kind="k{}" seq="{i}"><name>Record {i}</name><description>Value {i} &amp; more text</description><empty/></item>"#,
            i % 7
        ));
    }
    xml.push_str("</catalog>");
    xml
}

struct Run {
    ns_per_iter: f64,
    allocs_per_iter: f64,
    bytes_per_iter: f64,
    checksum: usize,
}

fn measure(iterations: usize, mut run: impl FnMut() -> usize) -> Run {
    let mut checksum = 0usize;
    let mut total_ns = 0u128;
    let mut total_allocs = 0usize;
    let mut total_bytes = 0usize;
    for _ in 0..iterations {
        ALLOC_CALLS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        TRACK.store(true, Ordering::Relaxed);
        let start = Instant::now();
        checksum = run();
        let elapsed = start.elapsed();
        TRACK.store(false, Ordering::Relaxed);
        total_ns += elapsed.as_nanos();
        total_allocs += ALLOC_CALLS.load(Ordering::Relaxed);
        total_bytes += ALLOC_BYTES.load(Ordering::Relaxed);
    }
    harness_checksum(checksum);
    Run {
        ns_per_iter: total_ns as f64 / iterations as f64,
        allocs_per_iter: total_allocs as f64 / iterations as f64,
        bytes_per_iter: total_bytes as f64 / iterations as f64,
        checksum,
    }
}

fn harness_checksum(checksum: usize) {
    // Keep the checksum observable without allocating inside the timed region.
    std::hint::black_box(checksum);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations: usize = args
        .get(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(50);
    let records: usize = args
        .get(2)
        .and_then(|value| value.parse().ok())
        .unwrap_or(10_000);
    let xml = fixture(records);
    let doc = Document::parse(xml.as_bytes()).expect("fixture parses");
    let elements = doc.element_rows().len();

    // Warm both paths.
    let mut warm = 0usize;
    owned_walk(&doc, doc.root(), &mut warm);
    borrowed_walk(&doc, doc.root(), &mut warm);

    let owned = measure(iterations, || {
        let mut checksum = 0usize;
        owned_walk(&doc, doc.root(), &mut checksum);
        checksum
    });
    let borrowed = measure(iterations, || {
        let mut checksum = 0usize;
        borrowed_walk(&doc, doc.root(), &mut checksum);
        checksum
    });
    assert_eq!(
        owned.checksum, borrowed.checksum,
        "owned and borrowed walks must materialize the same values"
    );

    let reduction = if borrowed.allocs_per_iter > 0.0 {
        owned.allocs_per_iter / borrowed.allocs_per_iter
    } else {
        f64::INFINITY
    };
    println!("moxml-rs borrowed walk benchmark (#128)");
    println!(
        "input: {} bytes, {} elements, {} records, {} iterations",
        xml.len(),
        elements,
        records,
        iterations
    );
    println!(
        "owned    walk: {:>10.1} ns/iter  {:>10.0} allocs/iter  {:>12.0} bytes/iter",
        owned.ns_per_iter, owned.allocs_per_iter, owned.bytes_per_iter
    );
    println!(
        "borrowed walk: {:>10.1} ns/iter  {:>10.0} allocs/iter  {:>12.0} bytes/iter",
        borrowed.ns_per_iter, borrowed.allocs_per_iter, borrowed.bytes_per_iter
    );
    println!(
        "allocation reduction: {:.1}x fewer allocations, {:.2}x faster ground truth checksum={}",
        reduction,
        owned.ns_per_iter / borrowed.ns_per_iter,
        borrowed.checksum
    );
}
