//! Crash Analyzer Module
//!
//! Analyzes crash files from the session fuzzer, categorizes them by type,
//! and sorts by severity/interestingness.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::session_harness::GpsPacketInput;

/// Severity levels for crashes (higher = more interesting/exploitable)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Categories of crashes
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CrashCategory {
    // ASan - Memory corruption (most exploitable)
    HeapBufferOverflow,
    StackBufferOverflow,
    GlobalBufferOverflow,
    HeapUseAfterFree,
    StackUseAfterReturn,
    DoubleFree,
    MemoryLeak,
    AllocDeallocMismatch,

    // UBSan - Undefined behavior
    SignedIntegerOverflow,
    ShiftExponent,
    FloatCastOverflow,
    DivisionByZero,
    NullPointerUse,
    ArrayOutOfBounds,
    Alignment,
    ObjectSize,
    Unreachable,
    InvalidBoolLoad,

    // Other
    Timeout,
    Segfault,
    Abort,
    Unknown(String),
}

impl CrashCategory {
    /// Get the severity level for this crash category
    pub fn severity(&self) -> Severity {
        match self {
            // Critical - Direct memory corruption, likely exploitable
            CrashCategory::HeapBufferOverflow => Severity::Critical,
            CrashCategory::HeapUseAfterFree => Severity::Critical,
            CrashCategory::DoubleFree => Severity::Critical,
            CrashCategory::StackBufferOverflow => Severity::Critical,

            // High - Memory issues, potentially exploitable
            CrashCategory::GlobalBufferOverflow => Severity::High,
            CrashCategory::StackUseAfterReturn => Severity::High,
            CrashCategory::ArrayOutOfBounds => Severity::High,
            CrashCategory::NullPointerUse => Severity::High,
            CrashCategory::Segfault => Severity::High,

            // Medium - UB that could lead to issues
            CrashCategory::FloatCastOverflow => Severity::Medium,
            CrashCategory::SignedIntegerOverflow => Severity::Medium,
            CrashCategory::DivisionByZero => Severity::Medium,
            CrashCategory::ObjectSize => Severity::Medium,
            CrashCategory::AllocDeallocMismatch => Severity::Medium,

            // Low - Less likely to be exploitable
            CrashCategory::ShiftExponent => Severity::Low,
            CrashCategory::Alignment => Severity::Low,
            CrashCategory::Unreachable => Severity::Low,
            CrashCategory::InvalidBoolLoad => Severity::Low,
            CrashCategory::Timeout => Severity::Low,
            CrashCategory::Abort => Severity::Low,
            CrashCategory::MemoryLeak => Severity::Low,
            CrashCategory::Unknown(_) => Severity::Low,
        }
    }

    /// Get a short name for the category
    pub fn short_name(&self) -> &str {
        match self {
            CrashCategory::HeapBufferOverflow => "heap-overflow",
            CrashCategory::StackBufferOverflow => "stack-overflow",
            CrashCategory::GlobalBufferOverflow => "global-overflow",
            CrashCategory::HeapUseAfterFree => "use-after-free",
            CrashCategory::StackUseAfterReturn => "stack-use-after-return",
            CrashCategory::DoubleFree => "double-free",
            CrashCategory::MemoryLeak => "memory-leak",
            CrashCategory::AllocDeallocMismatch => "alloc-dealloc-mismatch",
            CrashCategory::SignedIntegerOverflow => "int-overflow",
            CrashCategory::ShiftExponent => "shift-exponent",
            CrashCategory::FloatCastOverflow => "float-cast-overflow",
            CrashCategory::DivisionByZero => "div-by-zero",
            CrashCategory::NullPointerUse => "null-deref",
            CrashCategory::ArrayOutOfBounds => "array-oob",
            CrashCategory::Alignment => "alignment",
            CrashCategory::ObjectSize => "object-size",
            CrashCategory::Unreachable => "unreachable",
            CrashCategory::InvalidBoolLoad => "invalid-bool",
            CrashCategory::Timeout => "timeout",
            CrashCategory::Segfault => "segfault",
            CrashCategory::Abort => "abort",
            CrashCategory::Unknown(_) => "unknown",
        }
    }
}

impl std::fmt::Display for CrashCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CrashCategory::HeapBufferOverflow => write!(f, "Heap Buffer Overflow"),
            CrashCategory::StackBufferOverflow => write!(f, "Stack Buffer Overflow"),
            CrashCategory::GlobalBufferOverflow => write!(f, "Global Buffer Overflow"),
            CrashCategory::HeapUseAfterFree => write!(f, "Heap Use After Free"),
            CrashCategory::StackUseAfterReturn => write!(f, "Stack Use After Return"),
            CrashCategory::DoubleFree => write!(f, "Double Free"),
            CrashCategory::MemoryLeak => write!(f, "Memory Leak"),
            CrashCategory::AllocDeallocMismatch => write!(f, "Alloc/Dealloc Mismatch"),
            CrashCategory::SignedIntegerOverflow => write!(f, "Signed Integer Overflow"),
            CrashCategory::ShiftExponent => write!(f, "Invalid Shift Exponent"),
            CrashCategory::FloatCastOverflow => write!(f, "Float Cast Overflow"),
            CrashCategory::DivisionByZero => write!(f, "Division by Zero"),
            CrashCategory::NullPointerUse => write!(f, "Null Pointer Dereference"),
            CrashCategory::ArrayOutOfBounds => write!(f, "Array Index Out of Bounds"),
            CrashCategory::Alignment => write!(f, "Alignment Violation"),
            CrashCategory::ObjectSize => write!(f, "Object Size Violation"),
            CrashCategory::Unreachable => write!(f, "Unreachable Code"),
            CrashCategory::InvalidBoolLoad => write!(f, "Invalid Bool Load"),
            CrashCategory::Timeout => write!(f, "Timeout"),
            CrashCategory::Segfault => write!(f, "Segmentation Fault"),
            CrashCategory::Abort => write!(f, "Abort"),
            CrashCategory::Unknown(s) => write!(f, "Unknown ({})", s),
        }
    }
}

/// Information about a single crash
#[derive(Debug, Clone)]
pub struct CrashInfo {
    pub file_path: PathBuf,
    pub category: CrashCategory,
    pub severity: Severity,
    pub location: Option<String>,  // Source file:line
    pub message: String,           // Full error message
    pub protocol_hint: i32,
    pub data_size: usize,
}

/// Parse sanitizer output to determine crash category
pub fn parse_sanitizer_output(output: &str) -> (CrashCategory, Option<String>, String) {
    let output_lower = output.to_lowercase();

    // ASan patterns
    if output_lower.contains("heap-buffer-overflow") {
        let loc = extract_location(output);
        return (CrashCategory::HeapBufferOverflow, loc, extract_message(output));
    }
    if output_lower.contains("stack-buffer-overflow") {
        let loc = extract_location(output);
        return (CrashCategory::StackBufferOverflow, loc, extract_message(output));
    }
    if output_lower.contains("global-buffer-overflow") {
        let loc = extract_location(output);
        return (CrashCategory::GlobalBufferOverflow, loc, extract_message(output));
    }
    if output_lower.contains("heap-use-after-free") {
        let loc = extract_location(output);
        return (CrashCategory::HeapUseAfterFree, loc, extract_message(output));
    }
    if output_lower.contains("stack-use-after-return") {
        let loc = extract_location(output);
        return (CrashCategory::StackUseAfterReturn, loc, extract_message(output));
    }
    if output_lower.contains("double-free") {
        let loc = extract_location(output);
        return (CrashCategory::DoubleFree, loc, extract_message(output));
    }
    if output_lower.contains("alloc-dealloc-mismatch") {
        let loc = extract_location(output);
        return (CrashCategory::AllocDeallocMismatch, loc, extract_message(output));
    }

    // UBSan patterns
    if output_lower.contains("shift exponent") || output_lower.contains("left shift") || output_lower.contains("right shift") {
        let loc = extract_location(output);
        return (CrashCategory::ShiftExponent, loc, extract_message(output));
    }
    if output_lower.contains("signed integer overflow") || output_lower.contains("cannot be represented in type") {
        let loc = extract_location(output);
        // Check if it's specifically a float cast overflow
        if output_lower.contains("outside the range of representable values") {
            return (CrashCategory::FloatCastOverflow, loc, extract_message(output));
        }
        return (CrashCategory::SignedIntegerOverflow, loc, extract_message(output));
    }
    if output_lower.contains("division by zero") {
        let loc = extract_location(output);
        return (CrashCategory::DivisionByZero, loc, extract_message(output));
    }
    if output_lower.contains("null pointer") {
        let loc = extract_location(output);
        return (CrashCategory::NullPointerUse, loc, extract_message(output));
    }
    if output_lower.contains("index") && output_lower.contains("out of bounds") {
        let loc = extract_location(output);
        return (CrashCategory::ArrayOutOfBounds, loc, extract_message(output));
    }
    if output_lower.contains("misaligned") || output_lower.contains("alignment") {
        let loc = extract_location(output);
        return (CrashCategory::Alignment, loc, extract_message(output));
    }
    if output_lower.contains("object size") {
        let loc = extract_location(output);
        return (CrashCategory::ObjectSize, loc, extract_message(output));
    }
    if output_lower.contains("unreachable") {
        let loc = extract_location(output);
        return (CrashCategory::Unreachable, loc, extract_message(output));
    }
    if output_lower.contains("invalid bool") {
        let loc = extract_location(output);
        return (CrashCategory::InvalidBoolLoad, loc, extract_message(output));
    }

    // Other crash types
    if output_lower.contains("segmentation fault") || output_lower.contains("sigsegv") {
        let loc = extract_location(output);
        return (CrashCategory::Segfault, loc, extract_message(output));
    }
    if output_lower.contains("timeout") {
        return (CrashCategory::Timeout, None, "Execution timeout".to_string());
    }
    if output_lower.contains("sigabrt") || output_lower.contains("abort") {
        let loc = extract_location(output);
        return (CrashCategory::Abort, loc, extract_message(output));
    }

    // Unknown
    let first_line = output.lines().next().unwrap_or("Unknown error").to_string();
    (CrashCategory::Unknown(first_line.chars().take(50).collect()), None, output.to_string())
}

/// Extract source location (file:line) from sanitizer output
fn extract_location(output: &str) -> Option<String> {
    // Look for patterns like "file.c:123:45" or "file.c:123"
    for line in output.lines() {
        // Skip lines that are just stack traces without source info
        if line.contains(".c:") || line.contains(".rs:") || line.contains(".cpp:") {
            // Extract the file:line part
            if let Some(start) = line.find(|c: char| c.is_alphabetic() || c == '/' || c == '.') {
                let rest = &line[start..];
                // Find the file:line:col pattern
                if let Some(_colon_pos) = rest.find(':') {
                    let potential_loc = &rest[..];
                    // Check if this looks like a source location
                    if potential_loc.contains(".c:") || potential_loc.contains(".rs:") {
                        // Extract up to the second colon (file:line)
                        let parts: Vec<&str> = potential_loc.splitn(3, ':').collect();
                        if parts.len() >= 2 {
                            return Some(format!("{}:{}", parts[0], parts[1]));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extract the main error message from sanitizer output
fn extract_message(output: &str) -> String {
    // Get the first few relevant lines
    let mut message_lines = Vec::new();
    for line in output.lines().take(5) {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("==") {
            message_lines.push(trimmed);
        }
    }
    if message_lines.is_empty() {
        output.lines().next().unwrap_or("Unknown").to_string()
    } else {
        message_lines.join(" | ")
    }
}

/// Analyze a single crash file by running it and capturing output
pub fn analyze_crash_file(crash_path: &Path, binary_path: &Path) -> Result<CrashInfo, String> {
    // Read the crash file
    let bytes = fs::read(crash_path)
        .map_err(|e| format!("Failed to read crash file: {}", e))?;

    // Try to deserialize as GpsPacketInput
    let (data, protocol_hint) = match bincode::deserialize::<GpsPacketInput>(&bytes) {
        Ok(input) => (input.data, input.protocol_hint),
        Err(_) => (bytes.clone(), -1),
    };

    // Run the crash and capture stderr
    let output = Command::new(binary_path)
        .args(["session-crash", crash_path.to_str().unwrap()])
        .env("UBSAN_OPTIONS", "abort_on_error=1,print_stacktrace=1")
        .env("ASAN_OPTIONS", "abort_on_error=1,print_stacktrace=1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("Failed to run crash: {}", e))?;

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined_output = format!("{}\n{}", stdout, stderr);

    let (category, location, message) = parse_sanitizer_output(&combined_output);

    Ok(CrashInfo {
        file_path: crash_path.to_path_buf(),
        category: category.clone(),
        severity: category.severity(),
        location,
        message,
        protocol_hint,
        data_size: data.len(),
    })
}

/// Results of crash analysis
#[derive(Debug)]
pub struct AnalysisResults {
    pub crashes: Vec<CrashInfo>,
    pub by_category: HashMap<String, Vec<CrashInfo>>,
    pub by_severity: HashMap<Severity, Vec<CrashInfo>>,
    pub by_location: HashMap<String, Vec<CrashInfo>>,
    pub total_analyzed: usize,
    pub total_failed: usize,
}

/// Analyze all crashes in a directory (parallel processing)
pub fn analyze_crashes_dir(
    crashes_dir: &Path,
    binary_path: &Path,
    verbose: bool,
) -> Result<AnalysisResults, String> {
    // Find all crash files (skip hidden files and metadata)
    let entries: Vec<PathBuf> = fs::read_dir(crashes_dir)
        .map_err(|e| format!("Failed to read crashes directory: {}", e))?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name_str = name.to_string_lossy();
            !name_str.starts_with('.') && !name_str.ends_with(".metadata")
        })
        .map(|e| e.path())
        .collect();

    let total = entries.len();
    let num_threads = std::cmp::min(num_cpus(), 8); // Cap at 8 threads

    println!("Analyzing {} crash files using {} threads...\n", total, num_threads);

    // Shared state for progress tracking
    let progress = Arc::new(Mutex::new(0usize));
    let crashes = Arc::new(Mutex::new(Vec::new()));
    let failed = Arc::new(Mutex::new(0usize));

    // Split work into chunks for each thread
    let chunk_size = (entries.len() + num_threads - 1) / num_threads;
    let chunks: Vec<Vec<PathBuf>> = entries
        .chunks(chunk_size)
        .map(|c| c.to_vec())
        .collect();

    let binary_path = binary_path.to_path_buf();
    let mut handles = Vec::new();

    for chunk in chunks {
        let crashes = Arc::clone(&crashes);
        let failed = Arc::clone(&failed);
        let progress = Arc::clone(&progress);
        let binary_path = binary_path.clone();
        let total = total;

        let handle = thread::spawn(move || {
            let mut local_crashes = Vec::new();
            let mut local_failed = 0;

            for path in chunk {
                match analyze_crash_file(&path, &binary_path) {
                    Ok(info) => {
                        local_crashes.push(info);
                    }
                    Err(_) => {
                        local_failed += 1;
                    }
                }

                // Update progress (with rate limiting to avoid lock contention)
                if !verbose {
                    let mut prog = progress.lock().unwrap();
                    *prog += 1;
                    if *prog % 20 == 0 || *prog == total {
                        print!("\r[{}/{}] crashes analyzed", *prog, total);
                        use std::io::Write;
                        std::io::stdout().flush().ok();
                    }
                }
            }

            // Merge results
            crashes.lock().unwrap().extend(local_crashes);
            *failed.lock().unwrap() += local_failed;
        });

        handles.push(handle);
    }

    // Wait for all threads to complete
    for handle in handles {
        handle.join().map_err(|_| "Thread panicked during analysis")?;
    }

    if !verbose {
        println!(); // newline after progress
    }

    let crashes = Arc::try_unwrap(crashes)
        .map_err(|_| "Failed to unwrap crashes Arc")?
        .into_inner()
        .map_err(|_| "Failed to get crashes from Mutex")?;

    let failed = *failed.lock().map_err(|_| "Failed to get failed count")?;

    // Build categorized maps
    let mut by_category: HashMap<String, Vec<CrashInfo>> = HashMap::new();
    let mut by_severity: HashMap<Severity, Vec<CrashInfo>> = HashMap::new();
    let mut by_location: HashMap<String, Vec<CrashInfo>> = HashMap::new();

    for crash in &crashes {
        by_category
            .entry(crash.category.short_name().to_string())
            .or_default()
            .push(crash.clone());

        by_severity
            .entry(crash.severity)
            .or_default()
            .push(crash.clone());

        if let Some(ref loc) = crash.location {
            by_location
                .entry(loc.clone())
                .or_default()
                .push(crash.clone());
        }
    }

    Ok(AnalysisResults {
        crashes,
        by_category,
        by_severity,
        by_location,
        total_analyzed: total,
        total_failed: failed,
    })
}

/// Get the number of available CPUs
fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4)
}

/// Print a summary report of the analysis results
pub fn print_report(results: &AnalysisResults) {
    println!("\n{}", "=".repeat(70));
    println!("                    CRASH ANALYSIS REPORT");
    println!("{}\n", "=".repeat(70));

    println!("Total crashes analyzed: {}", results.total_analyzed);
    println!("Successfully parsed:    {}", results.crashes.len());
    println!("Failed to analyze:      {}", results.total_failed);

    // Summary by severity
    println!("\n{}", "-".repeat(70));
    println!("CRASHES BY SEVERITY:");
    println!("{}", "-".repeat(70));

    for severity in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
        if let Some(crashes) = results.by_severity.get(&severity) {
            let color = match severity {
                Severity::Critical => "\x1b[31m", // Red
                Severity::High => "\x1b[33m",     // Yellow
                Severity::Medium => "\x1b[36m",   // Cyan
                Severity::Low => "\x1b[37m",      // White
            };
            println!("  {}{:10}\x1b[0m: {} crashes", color, severity.to_string(), crashes.len());
        }
    }

    // Summary by category
    println!("\n{}", "-".repeat(70));
    println!("CRASHES BY CATEGORY:");
    println!("{}", "-".repeat(70));

    let mut categories: Vec<_> = results.by_category.iter().collect();
    categories.sort_by(|a, b| {
        // Sort by severity of first crash in category, then by count
        let sev_a = a.1.first().map(|c| c.severity).unwrap_or(Severity::Low);
        let sev_b = b.1.first().map(|c| c.severity).unwrap_or(Severity::Low);
        sev_b.cmp(&sev_a).then(b.1.len().cmp(&a.1.len()))
    });

    for (category, crashes) in categories {
        let severity = crashes.first().map(|c| c.severity).unwrap_or(Severity::Low);
        let color = match severity {
            Severity::Critical => "\x1b[31m",
            Severity::High => "\x1b[33m",
            Severity::Medium => "\x1b[36m",
            Severity::Low => "\x1b[37m",
        };
        println!("  {}{:25}\x1b[0m: {:4} crashes [{}]", color, category, crashes.len(), severity);
    }

    // Top crash locations
    println!("\n{}", "-".repeat(70));
    println!("TOP CRASH LOCATIONS:");
    println!("{}", "-".repeat(70));

    let mut locations: Vec<_> = results.by_location.iter().collect();
    locations.sort_by(|a, b| b.1.len().cmp(&a.1.len()));

    for (location, crashes) in locations.iter().take(15) {
        // Get the highest severity at this location
        let max_severity = crashes.iter().map(|c| c.severity).max().unwrap_or(Severity::Low);
        let color = match max_severity {
            Severity::Critical => "\x1b[31m",
            Severity::High => "\x1b[33m",
            Severity::Medium => "\x1b[36m",
            Severity::Low => "\x1b[37m",
        };
        println!("  {}{:45}\x1b[0m: {:4} crashes", color, location, crashes.len());
    }

    // Most interesting crashes (Critical and High severity)
    println!("\n{}", "-".repeat(70));
    println!("MOST INTERESTING CRASHES (Critical & High Severity):");
    println!("{}", "-".repeat(70));

    let mut interesting: Vec<_> = results.crashes.iter()
        .filter(|c| c.severity >= Severity::High)
        .collect();
    interesting.sort_by(|a, b| b.severity.cmp(&a.severity));

    for crash in interesting.iter().take(20) {
        let color = match crash.severity {
            Severity::Critical => "\x1b[31m",
            Severity::High => "\x1b[33m",
            _ => "\x1b[0m",
        };
        println!("  {}[{}]\x1b[0m {} ", color, crash.severity, crash.category);
        println!("       File: {}", crash.file_path.file_name().unwrap_or_default().to_string_lossy());
        if let Some(ref loc) = crash.location {
            println!("       Location: {}", loc);
        }
        println!();
    }

    if interesting.is_empty() {
        println!("  No Critical or High severity crashes found.");
    }

    println!("{}", "=".repeat(70));
}

/// Export results to a JSON file
pub fn export_to_json(results: &AnalysisResults, output_path: &Path) -> Result<(), String> {
    use std::io::Write;

    let mut file = fs::File::create(output_path)
        .map_err(|e| format!("Failed to create output file: {}", e))?;

    writeln!(file, "{{").ok();
    writeln!(file, "  \"summary\": {{").ok();
    writeln!(file, "    \"total_analyzed\": {},", results.total_analyzed).ok();
    writeln!(file, "    \"total_parsed\": {},", results.crashes.len()).ok();
    writeln!(file, "    \"total_failed\": {}", results.total_failed).ok();
    writeln!(file, "  }},").ok();

    writeln!(file, "  \"by_severity\": {{").ok();
    let severities: Vec<_> = results.by_severity.iter().collect();
    for (i, (sev, crashes)) in severities.iter().enumerate() {
        let comma = if i < severities.len() - 1 { "," } else { "" };
        writeln!(file, "    \"{}\": {}{}", sev, crashes.len(), comma).ok();
    }
    writeln!(file, "  }},").ok();

    writeln!(file, "  \"by_category\": {{").ok();
    let categories: Vec<_> = results.by_category.iter().collect();
    for (i, (cat, crashes)) in categories.iter().enumerate() {
        let comma = if i < categories.len() - 1 { "," } else { "" };
        writeln!(file, "    \"{}\": {}{}", cat, crashes.len(), comma).ok();
    }
    writeln!(file, "  }},").ok();

    writeln!(file, "  \"crashes\": [").ok();
    for (i, crash) in results.crashes.iter().enumerate() {
        let comma = if i < results.crashes.len() - 1 { "," } else { "" };
        writeln!(file, "    {{").ok();
        writeln!(file, "      \"file\": \"{}\",", crash.file_path.display()).ok();
        writeln!(file, "      \"category\": \"{}\",", crash.category.short_name()).ok();
        writeln!(file, "      \"severity\": \"{}\",", crash.severity).ok();
        writeln!(file, "      \"location\": {},",
                 crash.location.as_ref().map(|l| format!("\"{}\"", l)).unwrap_or("null".to_string())).ok();
        writeln!(file, "      \"protocol_hint\": {},", crash.protocol_hint).ok();
        writeln!(file, "      \"data_size\": {}", crash.data_size).ok();
        writeln!(file, "    }}{}", comma).ok();
    }
    writeln!(file, "  ]").ok();
    writeln!(file, "}}").ok();

    Ok(())
}
