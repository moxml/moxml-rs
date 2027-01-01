//! Streaming XML writer benchmark (moxml-rs#129): DOM build + serialize
//! against direct `XmlWriter` push emission into a byte buffer, plus the
//! `Document::to_xml_bytes` byte sink.
//!
//! All three paths serialize the same application-object records to the same
//! serialization contract; the program asserts byte-identical output first,
//! then reports wall time, heap allocations and throughput per iteration.
//!
//! Usage: cargo run --release --example xml_writer_bench [iterations] [records]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use moxml::document::{
    Document, ElementSpec, QName, SerializeOptions, XmlWriter, XmlWriterOptions,
};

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

struct Record {
    id: String,
    kind: String,
    seq: String,
    name: String,
    description: String,
}

fn records(count: usize) -> Vec<Record> {
    (0..count)
        .map(|i| Record {
            id: format!("i{i}"),
            kind: format!("k{}", i % 7),
            seq: i.to_string(),
            name: format!("Record {i}"),
            description: format!("Value {i} & <more> \"text\""),
        })
        .collect()
}

fn build_document(records: &[Record]) -> Document {
    let mut root = ElementSpec::new(QName::local("catalog"));
    for record in records {
        root = root.child(
            ElementSpec::new(QName::local("item"))
                .attr(QName::local("id"), &record.id)
                .attr(QName::local("kind"), &record.kind)
                .attr(QName::local("seq"), &record.seq)
                .child(ElementSpec::new(QName::local("name")).text(&record.name))
                .child(ElementSpec::new(QName::local("description")).text(&record.description))
                .child(ElementSpec::new(QName::local("empty"))),
        );
    }
    Document::build(root).expect("fixture spec builds")
}

fn dom_build_and_serialize(records: &[Record], opts: &SerializeOptions) -> Vec<u8> {
    let doc = build_document(records);
    doc.to_xml_with(opts)
        .expect("document serializes")
        .into_bytes()
}

fn streaming_push(records: &[Record], opts: &SerializeOptions) -> (Vec<u8>, &'static str) {
    let writer_options = XmlWriterOptions::new(opts.clone());
    let mut writer = XmlWriter::with_buffer(&writer_options).expect("writer options valid");
    let backend = writer.backend();
    writer
        .start_element(None, "catalog")
        .expect("start catalog");
    for record in records {
        writer.start_element(None, "item").expect("start item");
        writer.attribute("id", &record.id).expect("id attr");
        writer.attribute("kind", &record.kind).expect("kind attr");
        writer.attribute("seq", &record.seq).expect("seq attr");
        writer.start_element(None, "name").expect("start name");
        writer.text(&record.name).expect("name text");
        writer.end_element().expect("end name");
        writer
            .start_element(None, "description")
            .expect("start description");
        writer.text(&record.description).expect("description text");
        writer.end_element().expect("end description");
        writer.empty_element(None, "empty").expect("empty element");
        writer.end_element().expect("end item");
    }
    writer.end_element().expect("end catalog");
    (writer.into_bytes().expect("writer bytes"), backend)
}

struct Run {
    ns_per_iter: f64,
    allocs_per_iter: f64,
    bytes_per_iter: f64,
}

fn measure(iterations: usize, output_bytes: usize, mut run: impl FnMut() -> usize) -> Run {
    let mut total_ns = 0u128;
    let mut total_allocs = 0usize;
    let mut total_bytes = 0usize;
    for _ in 0..iterations {
        ALLOC_CALLS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        TRACK.store(true, Ordering::Relaxed);
        let start = Instant::now();
        let written = run();
        let elapsed = start.elapsed();
        TRACK.store(false, Ordering::Relaxed);
        std::hint::black_box(written);
        assert_eq!(written, output_bytes);
        total_ns += elapsed.as_nanos();
        total_allocs += ALLOC_CALLS.load(Ordering::Relaxed);
        total_bytes += ALLOC_BYTES.load(Ordering::Relaxed);
    }
    Run {
        ns_per_iter: total_ns as f64 / iterations as f64,
        allocs_per_iter: total_allocs as f64 / iterations as f64,
        bytes_per_iter: total_bytes as f64 / iterations as f64,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations: usize = args
        .get(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(20);
    let record_count: usize = args
        .get(2)
        .and_then(|value| value.parse().ok())
        .unwrap_or(10_000);
    let data = records(record_count);
    let opts = SerializeOptions::default();

    let dom = dom_build_and_serialize(&data, &opts);
    let (push, backend) = streaming_push(&data, &opts);
    assert_eq!(dom, push, "DOM and streaming push output must be identical");
    let doc = build_document(&data);
    let sink = doc.to_xml_bytes(&opts).expect("to_xml_bytes");
    assert_eq!(dom, sink, "to_xml_bytes must match to_xml_with");
    let output_bytes = dom.len();

    let dom_run = measure(iterations, output_bytes, || {
        dom_build_and_serialize(&data, &opts).len()
    });
    let push_run = measure(iterations, output_bytes, || {
        streaming_push(&data, &opts).0.len()
    });
    let string_run = measure(iterations, output_bytes, || {
        doc.to_xml_with(&opts)
            .expect("to_xml_with")
            .into_bytes()
            .len()
    });
    let sink_run = measure(iterations, output_bytes, || {
        doc.to_xml_bytes(&opts).expect("to_xml_bytes").len()
    });

    let mb = output_bytes as f64 / 1_000_000.0;
    let mb_per_s = |ns: f64| mb / (ns / 1e9);
    let alloc_reduction = if push_run.allocs_per_iter > 0.0 {
        dom_run.allocs_per_iter / push_run.allocs_per_iter
    } else {
        f64::INFINITY
    };
    println!("moxml-rs streaming XML writer benchmark (#129), backend: {backend}");
    println!(
        "input: {} records, {} output bytes, {} iterations",
        record_count, output_bytes, iterations
    );
    println!(
        "DOM build + to_xml_with : {:>10.1} ns/iter  {:>10.0} allocs/iter  {:>12.0} bytes/iter  {:>8.1} MB/s",
        dom_run.ns_per_iter,
        dom_run.allocs_per_iter,
        dom_run.bytes_per_iter,
        mb_per_s(dom_run.ns_per_iter)
    );
    println!(
        "XmlWriter push          : {:>10.1} ns/iter  {:>10.0} allocs/iter  {:>12.0} bytes/iter  {:>8.1} MB/s",
        push_run.ns_per_iter,
        push_run.allocs_per_iter,
        push_run.bytes_per_iter,
        mb_per_s(push_run.ns_per_iter)
    );
    println!(
        "prebuilt doc to_xml_with: {:>10.1} ns/iter  {:>10.0} allocs/iter  {:>12.0} bytes/iter  {:>8.1} MB/s",
        string_run.ns_per_iter,
        string_run.allocs_per_iter,
        string_run.bytes_per_iter,
        mb_per_s(string_run.ns_per_iter)
    );
    println!(
        "prebuilt doc to_xml_bytes: {:>9.1} ns/iter  {:>10.0} allocs/iter  {:>12.0} bytes/iter  {:>8.1} MB/s",
        sink_run.ns_per_iter,
        sink_run.allocs_per_iter,
        sink_run.bytes_per_iter,
        mb_per_s(sink_run.ns_per_iter)
    );
    println!(
        "push vs DOM: {:.1}x fewer allocations, {:.2}x faster",
        alloc_reduction,
        dom_run.ns_per_iter / push_run.ns_per_iter
    );
}
