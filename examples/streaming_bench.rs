//! Streaming pipeline benchmark: throughput (MB/s) and peak memory on a
//! procedurally generated XML stream.
//!
//! The document is never materialized: a custom `Read` generates a
//! canonical `<catalog>` of fixed-width items on the fly and every
//! pipeline stage consumes it directly. Reports wall-clock throughput
//! in decimal MB/s (1 MB = 1_000_000 input bytes) and peak RSS (from
//! `getrusage` on Unix; `none` elsewhere) plus the pipeline's own
//! `peak_buffered_bytes`.
//!
//! Usage:
//!   cargo run --release --example streaming_bench -- [options]
//!
//! Options:
//!   --size <bytes>        Target input size (default 100_000_000)
//!   --chunk-size <bytes>  Pipeline reader chunk size (default 65536)
//!   --max-buffer <bytes>  Pipeline max_buffer_bytes cap (default 1048576)
//!   --rss-ceiling <bytes> Peak RSS ceiling asserted in --ci mode (default 134217728)
//!   --heap-ceiling <bytes> Peak heap delta ceiling asserted in --ci mode (default 33554432)
//!   --ci                  Assert memory bounds and exit non-zero on breach
//!   --help                Print this help

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use moxml::materializer::MaterializedKind;
use moxml::pipeline::{Pipeline, PipelineStats, Selector};

// ---------------------------------------------------------------------------
// Optional heap tracking (enabled in --ci mode; no overhead when disabled
// beyond one relaxed atomic load per allocation).
// ---------------------------------------------------------------------------

struct CountingAlloc;

static TRACK_HEAP: AtomicBool = AtomicBool::new(false);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && TRACK_HEAP.load(Ordering::Relaxed) {
            let live = LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() && TRACK_HEAP.load(Ordering::Relaxed) {
            let live = LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TRACK_HEAP.load(Ordering::Relaxed) {
            LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && TRACK_HEAP.load(Ordering::Relaxed) {
            let old_size = layout.size();
            if new_size >= old_size {
                let grew = new_size - old_size;
                let live = LIVE_BYTES.fetch_add(grew, Ordering::Relaxed) + grew;
                PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
            } else {
                LIVE_BYTES.fetch_sub(old_size - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

fn heap_snapshot() -> (usize, usize) {
    let live = LIVE_BYTES.load(Ordering::Relaxed);
    PEAK_BYTES.store(live, Ordering::Relaxed);
    (live, live)
}

fn heap_peak() -> (usize, usize) {
    (
        LIVE_BYTES.load(Ordering::Relaxed),
        PEAK_BYTES.load(Ordering::Relaxed),
    )
}

// ---------------------------------------------------------------------------
// Peak RSS (Unix getrusage; ru_maxrss is bytes on macOS, KiB on Linux).
// ---------------------------------------------------------------------------

#[cfg(all(unix, target_pointer_width = "64"))]
fn rss_peak_bytes() -> Option<u64> {
    use std::os::raw::{c_int, c_long};

    #[repr(C)]
    struct Timeval {
        tv_sec: c_long,
        tv_usec: c_long,
    }

    #[repr(C)]
    struct Rusage {
        ru_utime: Timeval,
        ru_stime: Timeval,
        ru_maxrss: c_long,
        ru_ixrss: c_long,
        ru_idrss: c_long,
        ru_isrss: c_long,
        ru_minflt: c_long,
        ru_majflt: c_long,
        ru_nswap: c_long,
        ru_inblock: c_long,
        ru_oublock: c_long,
        ru_msgsnd: c_long,
        ru_msgrcv: c_long,
        ru_nsignals: c_long,
        ru_nvcsw: c_long,
        ru_nivcsw: c_long,
    }

    extern "C" {
        fn getrusage(who: c_int, usage: *mut Rusage) -> c_int;
    }

    const RUSAGE_SELF: c_int = 0;
    let mut usage = Rusage {
        ru_utime: Timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        ru_stime: Timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        ru_maxrss: 0,
        ru_ixrss: 0,
        ru_idrss: 0,
        ru_isrss: 0,
        ru_minflt: 0,
        ru_majflt: 0,
        ru_nswap: 0,
        ru_inblock: 0,
        ru_oublock: 0,
        ru_msgsnd: 0,
        ru_msgrcv: 0,
        ru_nsignals: 0,
        ru_nvcsw: 0,
        ru_nivcsw: 0,
    };
    let rc = unsafe { getrusage(RUSAGE_SELF, &mut usage) };
    if rc != 0 || usage.ru_maxrss < 0 {
        return None;
    }
    let value = usage.ru_maxrss as u64;
    if cfg!(target_os = "macos") {
        Some(value)
    } else {
        Some(value.saturating_mul(1024))
    }
}

#[cfg(not(all(unix, target_pointer_width = "64")))]
fn rss_peak_bytes() -> Option<u64> {
    None
}

// ---------------------------------------------------------------------------
// Procedural XML generator (canonical output == input bytes).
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
                    self.set_footer();
                }
            }
            GenPhase::Items => {
                if self.next_item < self.total_items {
                    let index = self.next_item;
                    self.next_item += 1;
                    self.build_item(index);
                } else {
                    self.set_footer();
                }
            }
            GenPhase::Footer | GenPhase::Done => {
                self.current.clear();
                self.pos = 0;
                self.phase = GenPhase::Done;
            }
        }
    }

    fn set_footer(&mut self) {
        self.current.clear();
        self.current.extend_from_slice(FOOTER);
        self.pos = 0;
        self.phase = GenPhase::Footer;
    }

    fn build_item(&mut self, index: usize) {
        self.current.clear();
        let _ = write!(
            self.current,
            "<item id=\"{index:010}\"><name>record {index:010}</name><description>payload-{index:010}-{PAYLOAD}</description></item>"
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

fn item_length() -> usize {
    let mut probe = GeneratedXml::new(1);
    probe.build_item(0);
    probe.current.len()
}

fn input_layout(target_size: u64) -> (usize, u64) {
    let item_len = item_length();
    let items = ((target_size / item_len as u64).max(1)) as usize;
    let bytes = HEADER.len() as u64 + (items as u64) * item_len as u64 + FOOTER.len() as u64;
    (items, bytes)
}

// ---------------------------------------------------------------------------
// Benchmark driver
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Options {
    size: u64,
    chunk_size: usize,
    max_buffer_bytes: usize,
    rss_ceiling: u64,
    heap_ceiling: usize,
    ci: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            size: 100_000_000,
            chunk_size: 65_536,
            max_buffer_bytes: 1_048_576,
            rss_ceiling: 134_217_728,
            heap_ceiling: 33_554_432,
            ci: false,
        }
    }
}

fn parse_args() -> std::result::Result<Options, String> {
    let mut opts = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| -> std::result::Result<String, String> {
            args.next()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match arg.as_str() {
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--ci" => opts.ci = true,
            "--size" => {
                opts.size = value("--size")?
                    .parse()
                    .map_err(|_| "--size expects bytes".to_string())?;
            }
            "--chunk-size" => {
                opts.chunk_size = value("--chunk-size")?
                    .parse()
                    .map_err(|_| "--chunk-size expects bytes".to_string())?;
            }
            "--max-buffer" => {
                opts.max_buffer_bytes = value("--max-buffer")?
                    .parse()
                    .map_err(|_| "--max-buffer expects bytes".to_string())?;
            }
            "--rss-ceiling" => {
                opts.rss_ceiling = value("--rss-ceiling")?
                    .parse()
                    .map_err(|_| "--rss-ceiling expects bytes".to_string())?;
            }
            "--heap-ceiling" => {
                opts.heap_ceiling = value("--heap-ceiling")?
                    .parse()
                    .map_err(|_| "--heap-ceiling expects bytes".to_string())?;
            }
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }
    if opts.size == 0 {
        return Err("--size must be positive".into());
    }
    if opts.chunk_size == 0 {
        return Err("--chunk-size must be positive".into());
    }
    if opts.max_buffer_bytes == 0 {
        return Err("--max-buffer must be positive".into());
    }
    Ok(opts)
}

fn print_help() {
    println!(
        "streaming_bench — moxml::pipeline throughput and peak-memory harness\n\n\
         Usage: cargo run --release --example streaming_bench -- [options]\n\n\
         Options:\n\
           --size <bytes>          Target input size in bytes (default 100000000)\n\
           --chunk-size <bytes>    Reader chunk size (default 65536)\n\
           --max-buffer <bytes>    max_buffer_bytes cap (default 1048576)\n\
           --rss-ceiling <bytes>   Peak RSS ceiling for --ci (default 134217728)\n\
           --heap-ceiling <bytes>  Peak heap-delta ceiling for --ci (default 33554432)\n\
           --ci                    Enable heap tracking, assert memory bounds\n\
           --help                  Show this help"
    );
}

struct StageResult {
    name: &'static str,
    stats: PipelineStats,
    seconds: f64,
    input_bytes: u64,
    heap_delta: usize,
    rss_peak: Option<u64>,
}

impl StageResult {
    fn mb_per_s(&self) -> f64 {
        if self.seconds > 0.0 {
            (self.input_bytes as f64 / 1_000_000.0) / self.seconds
        } else {
            f64::INFINITY
        }
    }
}

fn run_stage<F>(
    name: &'static str,
    input_bytes: u64,
    track_heap: bool,
    f: F,
) -> std::result::Result<StageResult, String>
where
    F: FnOnce() -> Result<PipelineStats, moxml::pipeline::PipelineError>,
{
    let heap_base = if track_heap { heap_snapshot().0 } else { 0 };
    let start = Instant::now();
    let stats = f().map_err(|err| format!("{name} failed: {err}"))?;
    let seconds = start.elapsed().as_secs_f64();
    let heap_delta = if track_heap {
        let (_, peak) = heap_peak();
        peak.saturating_sub(heap_base)
    } else {
        0
    };
    Ok(StageResult {
        name,
        stats,
        seconds,
        input_bytes,
        heap_delta,
        rss_peak: rss_peak_bytes(),
    })
}

fn pipeline_for(opts: &Options) -> Pipeline {
    Pipeline::new()
        .with_chunk_size(opts.chunk_size)
        .with_max_buffer_bytes(opts.max_buffer_bytes)
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(opts) => opts,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(2);
        }
    };
    if opts.ci {
        TRACK_HEAP.store(true, Ordering::Relaxed);
    }
    let (items, input_bytes) = input_layout(opts.size);
    println!(
        "streaming-bench size_requested={} input_bytes={} items={} chunk_size={} max_buffer_bytes={} ci={}",
        opts.size,
        input_bytes,
        items,
        opts.chunk_size,
        opts.max_buffer_bytes,
        opts.ci
    );

    let track_heap = opts.ci;
    let mut results = Vec::new();

    // digest: C14N streaming into incremental SHA-256.
    let digest_result = run_stage("digest", input_bytes, track_heap, || {
        let (digest, stats) = pipeline_for(&opts).digest(GeneratedXml::new(items))?;
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(moxml::pipeline::PipelineError::Selector(
                "digest is not a 64-char hex string".into(),
            ));
        }
        Ok(stats)
    });
    let digest_result = match digest_result {
        Ok(result) => result,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(1);
        }
    };
    if digest_result.stats.bytes_in != input_bytes || digest_result.stats.bytes_out != input_bytes {
        eprintln!(
            "error: digest byte counts mismatch: in={} out={} expected={}",
            digest_result.stats.bytes_in, digest_result.stats.bytes_out, input_bytes
        );
        return ExitCode::from(1);
    }
    results.push(digest_result);

    // canonicalize: C14N streaming to a writable sink.
    let mut sink = io::sink();
    let canonicalize_result = run_stage("canonicalize", input_bytes, track_heap, || {
        pipeline_for(&opts).canonicalize(GeneratedXml::new(items), &mut sink)
    });
    let canonicalize_result = match canonicalize_result {
        Ok(result) => result,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(1);
        }
    };
    if canonicalize_result.stats.bytes_in != input_bytes
        || canonicalize_result.stats.bytes_out != input_bytes
    {
        eprintln!(
            "error: canonicalize byte counts mismatch: in={} out={} expected={}",
            canonicalize_result.stats.bytes_in, canonicalize_result.stats.bytes_out, input_bytes
        );
        return ExitCode::from(1);
    }
    results.push(canonicalize_result);

    // materialize: post-order records for the whole document.
    let mut materialized = 0u64;
    let materialize_result = run_stage("materialize", input_bytes, track_heap, || {
        let mut count = 0u64;
        let stats = pipeline_for(&opts).materialize(GeneratedXml::new(items), |record| {
            if record.kind == MaterializedKind::Element && record.depth == 0 {
                debug_assert_eq!(record.qname.as_deref(), Some("catalog"));
            }
            count += 1;
        })?;
        materialized = count;
        Ok(stats)
    });
    let materialize_result = match materialize_result {
        Ok(result) => result,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(1);
        }
    };
    let expected_records = (items as u64) * 5 + 1;
    if materialized != expected_records || materialize_result.stats.records != expected_records {
        eprintln!(
            "error: materialize record count mismatch: got={} stats={} expected={}",
            materialized, materialize_result.stats.records, expected_records
        );
        return ExitCode::from(1);
    }
    results.push(materialize_result);

    // select_records: post-order records for `//item` matches only.
    let selector = match Selector::parse("//item") {
        Ok(selector) => selector,
        Err(err) => {
            eprintln!("error: selector: {err}");
            return ExitCode::from(1);
        }
    };
    let mut selected_roots = 0u64;
    let select_result = run_stage("select_records", input_bytes, track_heap, || {
        let mut roots = 0u64;
        let stats =
            pipeline_for(&opts).select_records(GeneratedXml::new(items), &selector, |record| {
                if record.kind == MaterializedKind::Element && record.depth == 0 {
                    roots += 1;
                }
            })?;
        selected_roots = roots;
        Ok(stats)
    });
    let select_result = match select_result {
        Ok(result) => result,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(1);
        }
    };
    let expected_selected = (items as u64) * 5;
    if selected_roots != items as u64 || select_result.stats.records != expected_selected {
        eprintln!(
            "error: select_records count mismatch: roots={} stats={} expected={}",
            selected_roots, select_result.stats.records, expected_selected
        );
        return ExitCode::from(1);
    }
    results.push(select_result);

    let mut breach = false;
    for result in &results {
        let rss = result
            .rss_peak
            .map_or_else(|| "none".to_string(), |bytes| bytes.to_string());
        println!(
            "stage={} input_bytes={} bytes_in={} bytes_out={} records={} seconds={:.4} mb_per_s={:.1} peak_buffered_bytes={} heap_peak_delta_bytes={} rss_peak_bytes={}",
            result.name,
            result.input_bytes,
            result.stats.bytes_in,
            result.stats.bytes_out,
            result.stats.records,
            result.seconds,
            result.mb_per_s(),
            result.stats.peak_buffered_bytes,
            result.heap_delta,
            rss
        );
        if result.stats.peak_buffered_bytes > opts.max_buffer_bytes {
            eprintln!(
                "BREACH stage={} peak_buffered_bytes={} > max_buffer_bytes={}",
                result.name, result.stats.peak_buffered_bytes, opts.max_buffer_bytes
            );
            breach = true;
        }
        if opts.ci && result.heap_delta > opts.heap_ceiling {
            eprintln!(
                "BREACH stage={} heap_peak_delta_bytes={} > heap_ceiling={}",
                result.name, result.heap_delta, opts.heap_ceiling
            );
            breach = true;
        }
        if opts.ci {
            if let Some(rss) = result.rss_peak {
                if rss > opts.rss_ceiling {
                    eprintln!(
                        "BREACH stage={} rss_peak_bytes={} > rss_ceiling={}",
                        result.name, rss, opts.rss_ceiling
                    );
                    breach = true;
                }
            }
        }
    }
    if breach {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
