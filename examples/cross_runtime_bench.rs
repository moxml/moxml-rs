//! Cross-runtime workload runner used by moxml-ruby's
//! `benchmark/cross_runtime_budgets.rb` (moxml-ruby#970).
//!
//! Usage: cross_runtime_bench <parse|serialize|xpath> <file> <iterations>
//! Prints one JSON object with per-iteration nanosecond samples and peak
//! allocation bytes measured by a counting global allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use moxml::document::Document;

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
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
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !ptr.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: cross_runtime_bench <parse|serialize|xpath> <file> <iterations>");
        std::process::exit(2);
    }
    let op = args[1].as_str();
    let bytes = std::fs::read(&args[2]).expect("read workload");
    let iterations: usize = args[3].parse().expect("iterations");

    let mut samples = Vec::with_capacity(iterations);
    let base = Document::parse(&bytes).expect("parse workload");
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);

    match op {
        "parse" => {
            for _ in 0..iterations {
                let start = Instant::now();
                let doc = Document::parse(&bytes).expect("parse");
                let elapsed = start.elapsed().as_nanos() as u64;
                std::hint::black_box(doc);
                samples.push(elapsed);
            }
        }
        "serialize" => {
            for _ in 0..iterations {
                let start = Instant::now();
                let out = base.to_xml().expect("serialize");
                let elapsed = start.elapsed().as_nanos() as u64;
                std::hint::black_box(out);
                samples.push(elapsed);
            }
        }
        "xpath" => {
            for _ in 0..iterations {
                let start = Instant::now();
                let value = base.xpath("count(//record)").expect("xpath");
                let elapsed = start.elapsed().as_nanos() as u64;
                std::hint::black_box(value);
                samples.push(elapsed);
            }
        }
        other => {
            eprintln!("unknown operation: {other}");
            std::process::exit(2);
        }
    }
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(before);
    let list = samples
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"runtime\":\"rust\",\"op\":\"{op}\",\"samples_ns\":[{list}],\"peak_alloc_bytes\":{peak},\"input_bytes\":{}}}",
        bytes.len()
    );
}
