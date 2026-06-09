use gpsd_fuzzer::LLVMFuzzerTestOneInput;
use std::{fs, num::NonZero};
use std::path::Path;
use std::env;
use gpsd_fuzzer::gpsbindings::{MAX_PACKET_LENGTH, GpsLexerT, print_gps_lexer_t};
use gpsd_fuzzer::{GpsLexerGenerator, packet_parse};
use libafl::generators::Generator;
use libafl_bolts::rands::{random_seed, StdRand};
use libafl::state::StdState;
use libafl::corpus::InMemoryCorpus;
use libafl::inputs::NopInput;
use std::process::{Command, Stdio};

fn parse_text_format(file_path: &str) -> Result<GpsLexerT, Box<dyn std::error::Error>> {
    let content = fs::read_to_string(file_path)?;
    
    // Initialize with default values
    let mut lexer = GpsLexerT {
        packet_type: 0,
        type_mask: 0,
        inbuffer: [0; 18433],
        inbuflen: 0,
        stashbuffer: [0; MAX_PACKET_LENGTH], 
        stashbuflen: 0,
        state: 0,
        length: 0,
        inbufptr: std::ptr::null_mut(),
        outbuffer: [0; MAX_PACKET_LENGTH * 2 + 1],
        outbuflen: 0,
        char_counter: 0,
        retry_counter: 0,
        counter: 0,
        errout: gpsd_fuzzer::gpsbindings::GpsdErroutT {
            debug: 5,
            report: None,
            label: b"fuzzer\0".as_ptr() as *const i8,
        },
        start_time: gpsd_fuzzer::gpsbindings::TimeSpec { tv_sec: 0, tv_nsec: 0 },
        pkt_time: gpsd_fuzzer::gpsbindings::TimeSpec { tv_sec: 0, tv_nsec: 0 },
        start_char: 0,
        isgps: gpsd_fuzzer::gpsbindings::IsgpsState {
            locked: false,
            curr_offset: 0,
            curr_word: 0,
            bufindex: 0,
            buf: [0; gpsd_fuzzer::gpsbindings::RTCM2_WORDS_MAX],
            buflen: 0,
        },
        json_depth: 0,
        json_after: 0,
        chunked: false,
        chunk_remaining: 0,
    };
    
    // Parse each line
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("---") {
            continue;
        }
        
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            let value = value.trim();
            
            match key {
                "Packet type" => {
                    lexer.packet_type = value.parse().unwrap_or(0);
                }
                "type_mask" => {
                    lexer.type_mask = value.parse().unwrap_or(0)
                }
                "State" => {
                    lexer.state = value.parse().unwrap_or(0);
                }
                "Expected length" => {
                    lexer.length = value.parse().unwrap_or(0);
                }
                "Input buffer length" => {
                    lexer.inbuflen = value.parse().unwrap_or(0);
                }
                "Output buffer length" => {
                    lexer.outbuflen = value.parse().unwrap_or(0);
                }
                "Stash buffer length" => {
                    lexer.stashbuflen = value.parse().unwrap_or(0);
                }
                "Characters processed" => {
                    lexer.char_counter = value.parse().unwrap_or(0);
                }
                "Retry counter" => {
                    lexer.retry_counter = value.parse().unwrap_or(0);
                }
                "Packet counter" => {
                    lexer.counter = value.parse().unwrap_or(0);
                }
                "Start character" => {
                    lexer.start_char = value.parse().unwrap_or(0);
                }
                "ISGPS locked" => {
                    lexer.isgps.locked = value == "true";
                }
                "Current offset" => {
                    lexer.isgps.curr_offset = value.parse().unwrap_or(0);
                }
                "Current word" => {
                    if value.starts_with("0x") {
                        lexer.isgps.curr_word = u32::from_str_radix(&value[2..], 16).unwrap_or(0);
                    } else {
                        lexer.isgps.curr_word = value.parse().unwrap_or(0);
                    }
                }
                "Buffer index" => {
                    lexer.isgps.bufindex = value.parse().unwrap_or(0);
                }
                "Buffer length" => {
                    lexer.isgps.buflen = value.parse().unwrap_or(0);
                }
                "JSON depth" => {
                    lexer.json_depth = value.parse().unwrap_or(0);
                }
                "JSON after" => {
                    lexer.json_after = value.parse().unwrap_or(0);
                }
                "Chunked transfer" => {
                    lexer.chunked = value == "true";
                }
                "Chunk remaining" => {
                    lexer.chunk_remaining = value.parse().unwrap_or(0);
                }
                "Debug level" => {
                    lexer.errout.debug = value.parse().unwrap_or(5);
                }
                "Start time" => {
                    // Parse format like "1234.567890123s"
                    if let Some(time_str) = value.strip_suffix('s') {
                        if let Ok(time_f64) = time_str.parse::<f64>() {
                            lexer.start_time.tv_sec = time_f64 as i64;
                            lexer.start_time.tv_nsec = (time_f64.fract() * 1_000_000_000.0) as i64;
                        }
                    }
                }
                "Packet time" => {
                    // Parse format like "1234.567890123s"
                    if let Some(time_str) = value.strip_suffix('s') {
                        if let Ok(time_f64) = time_str.parse::<f64>() {
                            lexer.pkt_time.tv_sec = time_f64 as i64;
                            lexer.pkt_time.tv_nsec = (time_f64.fract() * 1_000_000_000.0) as i64;
                        }
                    }
                }
                _ => {
                    // Ignore unknown fields
                }
            }
        }
    }
    
    // Fix the critical pointer
    lexer.inbufptr = lexer.inbuffer.as_mut_ptr();
    
    // Validate bounds
    lexer.inbuflen = lexer.inbuflen.min(MAX_PACKET_LENGTH);
    lexer.stashbuflen = lexer.stashbuflen.min(MAX_PACKET_LENGTH);
    lexer.outbuflen = lexer.outbuflen.min(MAX_PACKET_LENGTH * 2);
    
    println!("Parsed text format successfully:");
    println!("  Packet type: {}", lexer.packet_type);
    println!("  State: {}", lexer.state);
    println!("  Input buffer length: {}", lexer.inbuflen);
    println!("  Chunked: {}, remaining: {}", lexer.chunked, lexer.chunk_remaining);
    
    Ok(lexer)
}

fn run_text_crash(file_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("Parsing text format crash file: {}", file_path);
    
    let lexer = parse_text_format(file_path)?;
    
    // Disable LeakSanitizer for crash reproduction
    unsafe {
        std::env::set_var("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1:halt_on_error=1");
        std::env::set_var("LSAN_OPTIONS", "detect_leaks=0");
    }
    
    println!("Running parsed data through LLVMFuzzerTestOneInput...");
    
    // Set up signal handlers to catch real crashes
    unsafe {
        libc::signal(libc::SIGSEGV, libc::SIG_DFL);
        libc::signal(libc::SIGFPE, libc::SIG_DFL);
        libc::signal(libc::SIGILL, libc::SIG_DFL);
        libc::signal(libc::SIGBUS, libc::SIG_DFL);
        libc::signal(libc::SIGABRT, libc::SIG_DFL);
    }
    
    let result = std::panic::catch_unwind(|| {
        LLVMFuzzerTestOneInput(&lexer);
    });
    
    match result {
        Ok(()) => {
            println!("Text crash reproduction completed successfully");
            println!("WARNING: This file does not cause a crash!");
            Ok(())
        }
        Err(panic_info) => {
            println!("PANIC DETECTED: {:?}", panic_info);
            std::process::exit(1);
        }
    }
}

fn crash_runner(crash_file_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("Running crash file: {}", crash_file_path);
    // Disable LeakSanitizer for crash reproduction to avoid false crashes
    unsafe {
        std::env::set_var("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1:halt_on_error=1");
        std::env::set_var("LSAN_OPTIONS", "detect_leaks=0");
    }
    
    if !Path::new(crash_file_path).exists() {
        return Err(format!("Crash file not found: {}", crash_file_path).into());
    }
    
    let crash_data = fs::read(crash_file_path)?;
    println!("Loaded {} bytes from crash file", crash_data.len());
    
    // Try bincode deserialization first (LibAFL's default)
    let mut lexer: GpsLexerT = match bincode::deserialize::<GpsLexerT>(&crash_data) {
        Ok(mut lexer) => {
            println!("Successfully deserialized with bincode");

            // CRITICAL: Fix up all pointers after deserialization
            lexer.inbufptr = lexer.inbuffer.as_mut_ptr();
            
            // Also fix any other null pointers that might cause issues
            if lexer.errout.label.is_null() {
                lexer.errout.label = std::ptr::null();
            }
            
            lexer
        }
        Err(e) => {
            println!("Bincode failed: {}, falling back to raw bytes", e);
            
            let expected_size: usize = std::mem::size_of::<GpsLexerT>();
            println!("Expected GpsLexerT size: {} bytes", expected_size);
            
            // If size is very close, try raw struct interpretation
            if crash_data.len().abs_diff(expected_size) < 100 {
                println!("Size close enough, attempting raw struct read...");
                unsafe {
                    if crash_data.len() >= expected_size {
                        let mut lexer = std::ptr::read(crash_data.as_ptr() as *const GpsLexerT);
                        
                        // CRITICAL: Fix up pointers after raw read too
                        lexer.inbufptr = lexer.inbuffer.as_mut_ptr();
                        if lexer.errout.label.is_null() {
                            lexer.errout.label = std::ptr::null();
                        }
                        
                        lexer
                    } else {
                        return Err(format!("File too small for raw struct: {} < {}", 
                                         crash_data.len(), expected_size).into());
                    }
                }
            } else {
                return Err(format!("Cannot deserialize crash file: {}", e).into());
            }
        }
    };

    println!("Crash data: packet_type={}, state={}, inbuflen={}", 
             lexer.packet_type, lexer.state, lexer.inbuflen);
    
    // VERIFY the pointer is not null before proceeding
    if lexer.inbufptr.is_null() {
        println!("WARNING: inbufptr is still null, fixing...");
        lexer.inbufptr = lexer.inbuffer.as_mut_ptr();
    }
    
    println!("inbufptr fixed to: {:p}", lexer.inbufptr);
    
    // Print the crash input data for debugging
    if lexer.inbuflen > 0 {
        let data_len = lexer.inbuflen.min(lexer.inbuffer.len());
        println!("Crash input data ({} bytes):", data_len);
        let gps_data = &lexer.inbuffer[..data_len];
        
        // Print hex dump
        for (i, chunk) in gps_data.chunks(16).enumerate() {
            print!("{:04x}: ", i * 16);
            for byte in chunk {
                print!("{:02x} ", byte);
            }
            println!();
        }
        
        // Print ASCII if possible
        if let Ok(ascii_str) = std::str::from_utf8(gps_data) {
            println!("ASCII: \"{}\"", ascii_str.escape_debug());
        }
    }
    
    // Run through the fuzzer harness with crash detection
    println!("Running crash through LLVMFuzzerTestOneInput...");
    
    
    // Use panic::catch_unwind to detect Rust panics
    let result = std::panic::catch_unwind(|| {
        LLVMFuzzerTestOneInput(&lexer);
    });
    
    match result {
        Ok(()) => {
            println!("Crash reproduction completed successfully");
            println!("WARNING: This file does not cause a crash!");
            Ok(())
        }
        Err(panic_info) => {
            println!("PANIC DETECTED: {:?}", panic_info);
            // Exit with error code so the clean function knows this crashed
            std::process::exit(1);
        }
    }
}

fn clean_crashes(crashes_dir: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("Cleaning crashes directory: {}", crashes_dir);
    println!("Testing each crash file to verify it actually crashes...");
    
    let expected_size = std::mem::size_of::<GpsLexerT>();
    println!("Expected GpsLexerT size: {} bytes", expected_size);
    
    if !Path::new(crashes_dir).exists() {
        return Err(format!("Crashes directory not found: {}", crashes_dir).into());
    }
    
    let mut total_files = 0;
    let mut valid_files = 0;
    let mut invalid_files = 0;
    let mut removed_files = 0;
    let mut non_crashing_files = 0;
    
    let entries = fs::read_dir(crashes_dir)?;
    
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        
        if !path.is_file() || path.file_name().unwrap().to_str().unwrap().starts_with('.') {
            continue;
        }
        
        total_files += 1;
        
        match fs::metadata(&path) {
            Ok(metadata) => {
                let file_size = metadata.len() as usize;
                let mut should_remove = false;
                let mut reason = String::new();
                
                // First check: Can we deserialize it?
                let can_deserialize = if file_size == expected_size {
                    true
                } else if file_size.abs_diff(expected_size) < 300 {  // Increased tolerance for bincode
                    // Try to deserialize to verify it's valid
                    match fs::read(&path) {
                        Ok(data) => {
                            match bincode::deserialize::<GpsLexerT>(&data) {
                                Ok(_) => true,
                                Err(_) => false,
                            }
                        }
                        Err(_) => false,
                    }
                } else {
                    false
                };
                
                if !can_deserialize {
                    should_remove = true;
                    reason = format!("can't deserialize ({} bytes)", file_size);
                } else {
                    // Second check: Does it actually crash?
                    print!("Testing crash file: {} ... ", path.display());
                    std::io::Write::flush(&mut std::io::stdout()).unwrap();
                    
                    if test_crash_file(&path) {
                        println!("✓ REAL CRASH");
                        valid_files += 1;
                    } else {
                        println!("✗ No crash (completes successfully)");
                        should_remove = true;
                        reason = "doesn't actually crash".to_string();
                        non_crashing_files += 1;
                    }
                }
                
                if should_remove {
                    println!("✗ Invalid ({}): {}", reason, path.display());
                    invalid_files += 1;
                    match fs::remove_file(&path) {
                        Ok(()) => {
                            removed_files += 1;
                            println!("  → Removed");
                        }
                        Err(e) => {
                            println!("  → Failed to remove: {}", e);
                        }
                    }
                }
            }
            Err(e) => {
                println!("✗ Error reading metadata for {}: {}", path.display(), e);
            }
        }
    }
    
    println!("\n=== Crash Cleanup Summary ===");
    println!("Total files processed: {}", total_files);
    println!("Real crashes (kept): {}", valid_files);
    println!("Non-crashing files: {}", non_crashing_files);
    println!("Invalid files (total): {}", invalid_files);
    println!("Files removed: {}", removed_files);
    
    if valid_files > 0 {
        println!("\n{} REAL crash files remain for reproduction.", valid_files);
        println!("These files actually cause crashes when reproduced.");
    } else {
        println!("\nNo real crash files found.");
        println!("All crash files completed successfully without crashing.");
    }
    
    Ok(())
}

fn print_usage() {
    println!("GPSD Fuzzer - LibAFL-based GPS Daemon Fuzzer");
    println!("");
    println!("Usage:");
    println!("  cargo run                             - Run packet_parse fuzzer (fast, state machine only)");
    println!("  cargo run -- session                  - Run session fuzzer (slower, full driver dispatch)");
    println!("  cargo run -- analyze [dir]            - Analyze crashes and generate report (default: ./crashes_session)");
    println!("  cargo run -- sample                   - Generate and test sample GPS lexer input");
    println!("  cargo run -- clean [crashes_dir]      - Clean invalid crashes (default: ./crashes)");
    println!("  cargo run -- text <file>              - Parse text format and run crash test");
    println!("  cargo run -- session-crash <file>     - Test session fuzzer crash file");
    println!("  cargo run -- help                     - Show this help");
    println!("");
    println!("Fuzzer Modes:");
    println!("  (default)  - Fuzzes packet_parse() directly (fast, ~20k exec/s)");
    println!("               Finds: state machine bugs, parser vulnerabilities");
    println!("");
    println!("  session    - Fuzzes gpsd_poll() via pipe (full pipeline, ~63k exec/s in local testing)");
    println!("               Finds: driver bugs, decode functions, full pipeline issues");
    println!("               This mode can find vulnerabilities like TSIP heap overflow,");
    println!("               Allystar NAV-SVINFO bugs, etc that the default mode cannot.");
    println!("");
    println!("Crash Analysis:");
    println!("  analyze    - Analyzes all crashes, categorizes by type (heap overflow,");
    println!("               integer overflow, etc.) and sorts by severity/exploitability.");
    println!("               Outputs: terminal report + crashes_report.json");
    println!("");
    println!("Direct binary usage:");
    println!("  ./target/release/gpsd_fuzzer             - Run packet_parse fuzzer");
    println!("  ./target/release/gpsd_fuzzer session     - Run session fuzzer");
    println!("  ./target/release/gpsd_fuzzer analyze     - Analyze crashes");
    println!("  ./target/release/gpsd_fuzzer sample      - Generate sample input");
    println!("  ./target/release/gpsd_fuzzer --crash <file>     - Test packet_parse crash");
    println!("  ./target/release/gpsd_fuzzer session-crash <file> - Test session crash");
    println!("  ./target/release/gpsd_fuzzer --text <file>      - Test text format file");
    println!("  ./target/release/gpsd_fuzzer clean [dir]        - Clean invalid crashes");
    println!("  ./target/release/gpsd_fuzzer help               - Show this help");
}

/// Run crash analysis on a directory
fn run_crash_analysis(crashes_dir: &str, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
    use gpsd_fuzzer::crash_analyzer::{analyze_crashes_dir, print_report, export_to_json};
    use std::path::Path;

    let crashes_path = Path::new(crashes_dir);
    if !crashes_path.exists() {
        return Err(format!("Crashes directory does not exist: {}", crashes_dir).into());
    }

    // Get the current binary path for running crashes
    let binary_path = std::env::current_exe()?;

    println!("GPSD Crash Analyzer");
    println!("Crashes directory: {}", crashes_dir);
    println!("Binary: {}\n", binary_path.display());

    let results = analyze_crashes_dir(crashes_path, &binary_path, verbose)
        .map_err(|e| format!("Analysis failed: {}", e))?;

    // Print the report
    print_report(&results);

    // Export to JSON
    let json_path = Path::new("crashes_report.json");
    export_to_json(&results, json_path)
        .map_err(|e| format!("Failed to export JSON: {}", e))?;
    println!("\nJSON report exported to: {}", json_path.display());

    Ok(())
}

/// Run a session crash file through the session harness
fn run_session_crash(file_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    use gpsd_fuzzer::session_harness::{init_harness, run_harness, GpsPacketInput};

    println!("Running session crash file: {}", file_path);

    // Read the file
    let bytes = std::fs::read(file_path)?;
    println!("Loaded {} bytes from crash file", bytes.len());

    // Try to deserialize as GpsPacketInput first
    let data = match bincode::deserialize::<GpsPacketInput>(&bytes) {
        Ok(input) => {
            println!("Deserialized GpsPacketInput: protocol_hint={}, data_len={}",
                     input.protocol_hint, input.data.len());
            input.data
        }
        Err(e) => {
            println!("Bincode failed: {}, using raw bytes", e);
            bytes
        }
    };

    // Initialize the session harness
    init_harness().map_err(|e| format!("Failed to init harness: {}", e))?;

    // Run the crash
    println!("Running {} bytes through session harness...", data.len());
    let result = run_harness(&data);
    println!("Harness returned: {:#x}", result);

    Ok(()
)}

fn run_sample_generation() {
    println!("Generating sample GPS lexer input for packet_parse testing...");
    
    // Create a basic state for the generator
    let mut state = StdState::new(
        StdRand::with_seed(random_seed()),
        InMemoryCorpus::<NopInput>::new(),
        InMemoryCorpus::new(),
        &mut (),
        &mut (),
    ).unwrap();
    
    // Create generator
    let mut generator = GpsLexerGenerator::new(NonZero::new(46408).unwrap());
    
    // Generate sample input
    match generator.generate(&mut state) {
        Ok(lexer) => {
            println!("\n=== Generated GPS Lexer Structure ===");
            print_gps_lexer_t(&lexer);
            
            // Print the GPS data in inbuffer
            println!("\n=== GPS Data in inbuffer ===");
            println!("inbuflen: {} bytes", lexer.inbuflen);
            
            if lexer.inbuflen > 0 {
                let data_len = lexer.inbuflen.min(lexer.inbuffer.len());
                let gps_data = &lexer.inbuffer[..data_len];
                
                // Print as hex dump
                println!("Hex dump:");
                for (i, chunk) in gps_data.chunks(16).enumerate() {
                    print!("{:04x}: ", i * 16);
                    for byte in chunk {
                        print!("{:02x} ", byte);
                    }
                    // Pad the line if less than 16 bytes
                    for _ in chunk.len()..16 {
                        print!("   ");
                    }
                    print!(" |");
                    for byte in chunk {
                        let c = if byte.is_ascii_graphic() || *byte == b' ' {
                            *byte as char
                        } else {
                            '.'
                        };
                        print!("{}", c);
                    }
                    println!("|");
                }
                
                // Try to print as ASCII (for NMEA sentences)
                println!("\nASCII interpretation:");
                match std::str::from_utf8(gps_data) {
                    Ok(ascii_str) => {
                        println!("\"{}\"", ascii_str.escape_debug());
                    }
                    Err(_) => {
                        println!("(Contains non-UTF8 data - likely binary GPS packet)");
                        // Print printable ASCII characters only
                        let ascii_repr: String = gps_data.iter()
                            .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                            .collect();
                        println!("Printable chars: \"{}\"", ascii_repr);
                    }
                }
            } else {
                println!("(inbuffer is empty)");
            }
            
            println!("\n=== Running packet_parse() ===");
            
            // Clone the lexer since packet_parse modifies it
            let test_lexer = lexer.clone();
            
            unsafe {
                packet_parse(&mut lexer.clone());
            }
            
            println!("\n=== GPS Lexer Structure After packet_parse() ===");
            print_gps_lexer_t(&test_lexer);
            
            // Print output buffer if it has data
            if test_lexer.outbuflen > 0 {
                println!("\n=== Output Buffer Data ===");
                println!("outbuflen: {} bytes", test_lexer.outbuflen);
                let out_data_len = test_lexer.outbuflen.min(test_lexer.outbuffer.len());
                let out_data = &test_lexer.outbuffer[..out_data_len];
                
                match std::str::from_utf8(out_data) {
                    Ok(ascii_str) => {
                        println!("Output: \"{}\"", ascii_str.escape_debug());
                    }
                    Err(_) => {
                        println!("Output (hex): {:02x?}", out_data);
                    }
                }
            }

            println!("\n=== Comparison ===");
            println!("State changed: {} -> {}", lexer.state, test_lexer.state);
            println!("Length changed: {} -> {}", lexer.length, test_lexer.length);
            println!("Output buffer length: {} -> {}", lexer.outbuflen, test_lexer.outbuflen);
            println!("Counter changed: {} -> {}", lexer.counter, test_lexer.counter);
            
            println!("\nSample generation and testing completed successfully!");
        }


        Err(e) => {
            eprintln!("Failed to generate sample input: {}", e);
        }
    }
}

fn test_crash_file(crash_file_path: &Path) -> bool {
    // Run the crash test in a separate process to isolate crashes
    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--crash")
        .arg(crash_file_path)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1:halt_on_error=1")
        .env("LSAN_OPTIONS", "detect_leaks=0")
        .stdout(Stdio::null())  // Hide output
        .stderr(Stdio::null())  // Hide errors
        .output();
    
    match output {
        Ok(output) => {
            // If exit code is 0, it completed successfully (not a crash)
            // If exit code is non-zero, it crashed
            !output.status.success()
        }
        Err(_) => {
            // If we can't run the test, assume it's invalid
            false
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();

    match args.len() {
        1 => {
            // No arguments - run packet_parse fuzzer (default)
            println!("Running packet_parse fuzzer (fast mode)...");
            println!("Use 'session' argument for full driver dispatch fuzzing.");
            gpsd_fuzzer::fuzzer_main();
        }
        2 => {
            match args[1].as_str() {
                "session" => {
                    println!("Running session fuzzer (full driver dispatch mode)...");
                    println!("This mode fuzzes gpsd_poll() and can find driver-level bugs.");
                    gpsd_fuzzer::session_harness::fuzz_session();
                }
                "sample" => {
                    println!("Generating and testing sample GPS lexer input...");
                    run_sample_generation();
                }
                "clean" => {
                    // Clean crashes with default directory
                    match clean_crashes("./crashes") {
                        Ok(()) => {
                            println!("Crash cleanup completed successfully");
                        }
                        Err(e) => {
                            eprintln!("Error during crash cleanup: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "analyze" => {
                    // Analyze crashes with default directory
                    match run_crash_analysis("./crashes_session", false) {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error analyzing crashes: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "analyze-verbose" => {
                    // Analyze crashes with verbose output
                    match run_crash_analysis("./crashes_session", true) {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error analyzing crashes: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "help" | "--help" | "-h" => {
                    print_usage();
                }
                "--text" => {
                    eprintln!("Error: --text requires a file path");
                    eprintln!("Usage: ./target/debug/gpsd_fuzzer --text <file>");
                    std::process::exit(1);
                }
                "--crash" => {
                    eprintln!("Error: --crash requires a file path");
                    eprintln!("Usage: ./target/debug/gpsd_fuzzer --crash <file>");
                    std::process::exit(1);
                }
                "session-crash" => {
                    eprintln!("Error: session-crash requires a file path");
                    eprintln!("Usage: ./target/debug/gpsd_fuzzer session-crash <file>");
                    std::process::exit(1);
                }
                _ => {
                    println!("Unknown command: {}", args[1]);
                    print_usage();
                }
            }
        }
        3 => {
            match args[1].as_str() {
                "session-crash" => {
                    let crash_file = &args[2];
                    match run_session_crash(crash_file) {
                        Ok(()) => {
                            println!("Session crash reproduction completed");
                        }
                        Err(e) => {
                            eprintln!("Error reproducing session crash: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "crash" | "--crash" => {
                    let crash_file = &args[2];
                    match crash_runner(crash_file) {
                        Ok(()) => {
                            println!("Crash reproduction successful");
                        }
                        Err(e) => {
                            eprintln!("Error reproducing crash: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "text" | "--text" => {
                    let text_file = &args[2];
                    match run_text_crash(text_file) {
                        Ok(()) => {
                            println!("Text crash reproduction successful");
                        }
                        Err(e) => {
                            eprintln!("Error reproducing text crash: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "analyze" => {
                    // Analyze crashes with specified directory
                    let crashes_dir = &args[2];
                    match run_crash_analysis(crashes_dir, false) {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error analyzing crashes: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "analyze-verbose" => {
                    // Analyze crashes with specified directory, verbose mode
                    let crashes_dir = &args[2];
                    match run_crash_analysis(crashes_dir, true) {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error analyzing crashes: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "clean" | "--clean" => {
                    // Clean crashes with specified directory
                    let crashes_dir = &args[2];
                    match clean_crashes(crashes_dir) {
                        Ok(()) => {
                            println!("Crash cleanup completed successfully");
                        }
                        Err(e) => {
                            eprintln!("Error during crash cleanup: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                _ => {
                    println!("Unknown command: {}", args[1]);
                    print_usage();
                }
            }
        }
        _ => {
            println!("Too many arguments provided");
            print_usage();
        }
    }
}
