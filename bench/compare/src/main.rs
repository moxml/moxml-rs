//! Reproducible XML parse benchmark: moxml-rs against named Rust and libxml2
//! baselines (moxml-rs#87, docs/security-assurance.md).
//!
//! Measures wall-clock latency (median / p50 observed over repetitions) and
//! allocation volume (live bytes and allocation count via a counting global
//! allocator) on deterministic generated XML documents. Output is JSON and a
//! markdown table for the public benchmark record.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use quick_xml::events::Event;
use quick_xml::Reader;

struct CountingAlloc;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            let mut peak = PEAK.load(Ordering::Relaxed);
            while live > peak {
                match PEAK.compare_exchange_weak(peak, live, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => break,
                    Err(current) => peak = current,
                }
            }
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !ptr.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let out = System.realloc(ptr, layout, new_size);
        if !out.is_null() {
            if new_size >= layout.size() {
                let delta = new_size - layout.size();
                let live = LIVE.fetch_add(delta, Ordering::Relaxed) + delta;
                let mut peak = PEAK.load(Ordering::Relaxed);
                while live > peak {
                    match PEAK.compare_exchange_weak(
                        peak,
                        live,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(current) => peak = current,
                    }
                }
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        out
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[link(name = "xml2")]
extern "C" {
    fn xmlReadMemory(
        buffer: *const c_char,
        size: c_int,
        url: *const c_char,
        encoding: *const c_char,
        options: c_int,
    ) -> *mut c_void;
    fn xmlFreeDoc(doc: *mut c_void);
}

fn make_doc(elements: usize) -> String {
    let mut out = String::with_capacity(elements * 70 + 256);
    out.push_str("<?xml version=\"1.0\"?>\n<catalog xmlns=\"urn:bench\" xmlns:m=\"urn:meta\">\n");
    for i in 0..elements {
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "  <record id=\"r{i}\" m:seq=\"{i}\"><name>Item {i}</name><value>{}</value><note>Lorem ipsum dolor sit amet &amp; consectetur</note></record>",
            i * 17 % 1000
        );
    }
    out.push_str("</catalog>\n");
    out
}

#[derive(Clone, Copy)]
struct Measure {
    median_ns: u128,
    p99_ns: u128,
    peak_bytes: usize,
    allocs: usize,
}

fn measure(runs: usize, mut op: impl FnMut()) -> Measure {
    // Warm up outside the measured window.
    op();
    let mut samples = Vec::with_capacity(runs);
    let mut max_peak = 0usize;
    let mut max_allocs = 0usize;
    for _ in 0..runs {
        let live_before = LIVE.load(Ordering::Relaxed);
        PEAK.store(live_before, Ordering::Relaxed);
        let allocs_before = ALLOCS.load(Ordering::Relaxed);
        let start = Instant::now();
        op();
        let elapsed = start.elapsed().as_nanos();
        let peak = PEAK.load(Ordering::Relaxed).saturating_sub(live_before);
        let allocs = ALLOCS.load(Ordering::Relaxed).saturating_sub(allocs_before);
        max_peak = max_peak.max(peak);
        max_allocs = max_allocs.max(allocs);
        samples.push(elapsed);
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    let p99 = samples[(samples.len() * 99 / 100).min(samples.len() - 1)];
    Measure {
        median_ns: median,
        p99_ns: p99,
        peak_bytes: max_peak,
        allocs: max_allocs,
    }
}

fn main() {
    let json = std::env::args().any(|a| a == "--json");
    let sizes: Vec<(usize, usize)> = vec![(50, 30), (500, 15), (5000, 5)];
    let mut rows: Vec<(String, usize, usize, String, Measure)> = Vec::new();
    for (elements, runs) in sizes {
        let xml = make_doc(elements);
        let bytes = xml.len();
        let quick = measure(runs, || {
            let mut reader = Reader::from_str(&xml);
            let mut count = 0usize;
            loop {
                match reader.read_event() {
                    Ok(Event::Eof) => break,
                    Ok(_) => count += 1,
                    Err(e) => panic!("quick-xml parse error: {e}"),
                }
            }
            std::hint::black_box(count);
        });
        rows.push((
            "quick-xml".into(),
            elements,
            bytes,
            "streaming".into(),
            quick,
        ));

        let rox = measure(runs, || {
            let doc = roxmltree::Document::parse(&xml).expect("roxmltree parse");
            std::hint::black_box(doc.descendants().count());
        });
        rows.push(("roxmltree".into(), elements, bytes, "DOM".into(), rox));

        let rusty = measure(runs, || {
            let doc =
                rusty_xml::xml_read_memory(xml.as_bytes(), None, None, 0).expect("rusty_xml parse");
            std::hint::black_box(doc);
        });
        rows.push(("rusty_xml".into(), elements, bytes, "DOM".into(), rusty));

        let oxide = measure(runs, || {
            let doc = xmloxide::parser::parse_str(&xml).expect("xmloxide parse");
            std::hint::black_box(doc);
        });
        rows.push(("xmloxide".into(), elements, bytes, "DOM".into(), oxide));

        let mox = measure(runs, || {
            let doc = moxml::document::Document::parse(xml.as_bytes()).expect("moxml parse");
            std::hint::black_box(doc);
        });
        rows.push(("moxml".into(), elements, bytes, "DOM".into(), mox));

        let verilith = measure(runs, || {
            let doc = verilith_xml::parse(xml.as_bytes()).expect("verilith-xml parse");
            std::hint::black_box(doc);
        });
        rows.push((
            "verilith-xml".into(),
            elements,
            bytes,
            "verified DOM".into(),
            verilith,
        ));

        let libxml = measure(runs, || {
            let doc = unsafe {
                xmlReadMemory(
                    xml.as_ptr() as *const c_char,
                    xml.len() as c_int,
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                )
            };
            assert!(!doc.is_null(), "libxml2 parse failed");
            unsafe { xmlFreeDoc(doc) };
        });
        rows.push(("libxml2".into(), elements, bytes, "DOM".into(), libxml));
    }

    if json {
        println!("[");
        for (i, (parser, elements, bytes, kind, m)) in rows.iter().enumerate() {
            println!(
                "  {{\"parser\":\"{parser}\",\"elements\":{elements},\"input_bytes\":{bytes},\"kind\":\"{kind}\",\"median_ns\":{},\"p99_ns\":{},\"peak_bytes\":{},\"allocs\":{}}}{}",
                m.median_ns,
                m.p99_ns,
                m.peak_bytes,
                m.allocs,
                if i + 1 == rows.len() { "" } else { "," }
            );
        }
        println!("]");
    } else {
        println!("| elements | input bytes | parser | kind | median ms | p99 ms | peak alloc bytes | allocs |");
        println!("| ---: | ---: | --- | --- | ---: | ---: | ---: | ---: |");
        for (parser, elements, bytes, kind, m) in &rows {
            println!(
                "| {elements} | {bytes} | {parser} | {kind} | {:.3} | {:.3} | {} | {} |",
                m.median_ns as f64 / 1e6,
                m.p99_ns as f64 / 1e6,
                m.peak_bytes,
                m.allocs
            );
        }
    }
}
