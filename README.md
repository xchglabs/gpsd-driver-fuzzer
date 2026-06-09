# GPSD Fuzzer

LibAFL-based fuzzer for GPSD (GPS Daemon) targeting packet parsing and driver-level memory-safety bugs. Issues found with this fuzzer were reported upstream and are tracked through gpsd's coordinated disclosure: [gpsd#397](https://gitlab.com/gpsd/gpsd/-/work_items/397).

## Quick Start

```bash
export GPSD_DIR=/path/to/gpsd/gpsd-3.27.6~dev
cargo build --release

# Run session fuzzer (recommended - finds driver bugs).
# NOTE: the first invocation only starts the LLMP broker and waits.
# Launch a SECOND instance of the same command to start the fuzzing
# client — that is the process that actually executes inputs.
./target/release/gpsd_fuzzer session   # terminal 1 (broker)
./target/release/gpsd_fuzzer session   # terminal 2 (client — begins fuzzing)

# Analyze crashes
./target/release/gpsd_fuzzer analyze
```

## Build

```bash
export GPSD_DIR=/path/to/gpsd/gpsd-3.27.6~dev
cargo build --release
```

The build system automatically:
- Compiles GPSD with ASan and coverage instrumentation
- Links the C harness with the Rust fuzzer
- Copies static libraries to target directory

Build flags applied to GPSD:
- `-fsanitize-coverage=trace-pc-guard` - Coverage instrumentation
- `-fsanitize=address` - AddressSanitizer for heap/stack overflow detection

**Note:** UBSan was removed due to a non-exploitable left shift overflow in `bits.c` that triggers on nearly every input (see [Known Issues](#known-issues)).

---

## Architecture

The fuzzer operates at two different levels of the GPSD stack:

```
┌─────────────────────────────────────────────────────────────┐
│                    Packet Parse Fuzzer                      │
│                                                             │
│  GpsLexerT struct ──► packet_parse() ──► state machine      │
│                                                             │
│  Speed: ~20k exec/s                                         │
│  Scope: Lexer state machine, packet framing                 │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                     Session Fuzzer                          │
│                                                             │
│  Raw bytes ──► pipe ──► gpsd_poll() ──► packet_get1()       │
│                                     ──► packet_parse()      │
│                                     ──► driver dispatch     │
│                                     ──► parse_packet()      │
│                                                             │
│  Speed: ~63k exec/s                                         │
│  Scope: Full pipeline including driver decode functions     │
└─────────────────────────────────────────────────────────────┘
```

### Packet Parse Mode (Default)

Fuzzes `packet_parse()` directly using a structured `GpsLexerT` input:

```bash
./target/release/gpsd_fuzzer
```

**Finds:** Lexer state machine bugs, packet framing issues, buffer handling in the parser.

### Session Mode (Recommended)

Fuzzes `gpsd_poll()` via a pipe file descriptor, testing the full GPSD processing pipeline:

```bash
./target/release/gpsd_fuzzer session
```

**Finds:** Driver-level memory-safety bugs, including:
- Out-of-bounds writes in fixed-size driver buffers
- Out-of-bounds writes in correction-message handling
- Integer overflows in bit operations
- Float-to-int conversion errors

gpsd parses into statically/globally allocated buffers — the parse path
does not allocate on the heap. The harness heap-allocates the device
struct only so AddressSanitizer can place redzones around those buffers
and catch the overflows (ASan therefore reports them as
`heap-buffer-overflow`, though in production gpsd the same buffers live in
static storage). Bugs surfaced by this mode were reported upstream — see
[gpsd#397](https://gitlab.com/gpsd/gpsd/-/work_items/397).

---

## Mutation Strategies

The fuzzer implements 22 custom mutation strategies optimized for GPS/GNSS protocols:

### Byte-Level Mutations
| Mutation | Description |
|----------|-------------|
| `Addition` | Add random value to bytes (wrapping) |
| `Subtraction` | Subtract random value from bytes |
| `Division` | Divide bytes by random divisor |
| `Multiplication` | Multiply bytes by small factor |
| `Xor` | XOR bytes with random key |
| `BitFlip` | Flip 1-8 random bits |
| `SwapBytes` | Swap random byte pairs |
| `BlockSwap` | Swap 2-8 byte blocks |

### Protocol-Aware Mutations
| Mutation | Description |
|----------|-------------|
| `MagicBytes` | Inject GPS protocol magic bytes ($GP, \xB5\x62, \xD3, etc.) |
| `HeaderSwap` | Replace header with different protocol header |
| `FixChecksum` | Fix or corrupt NMEA checksums |
| `LengthField` | Corrupt length fields (0x00, 0xFF, large values) |
| `SatelliteID` | Corrupt satellite PRN/ID fields |
| `MutateTimestamp` | Create invalid timestamps (hour>24, etc.) |
| `FieldBoundaries` | Corrupt field separators (commas, asterisks) |
| `MutateRandField` | Structure-aware NMEA field corruption |

### Binary Protocol Mutations
| Mutation | Description |
|----------|-------------|
| `EndianSwap` | Swap endianness of 16/32-bit values |
| `MagicBytesRandom` | Generate random GPS-like sync patterns |
| `RandomInjection` | Inject 1-32 bytes of random data |
| `ControlChars` | Inject control characters (NUL, ETX, etc.) |
| `MutateUnicode` | Create invalid UTF-8 sequences |
| `InsertBytes` | Insert random bytes at random positions |

### Mutation Scheduling

The mutator cycles through strategies every 25,000 executions to ensure coverage diversity:

```rust
if self.mutation_counter % 25000 == 0 {
    self.current_mutation = MUTATION_TYPES[random_index];
}
```

---

## Corpus Generation

The fuzzer includes a comprehensive corpus with samples for all 24 GPSD-supported protocols:

| Protocol | Packet Type | Description |
|----------|-------------|-------------|
| NMEA | 1 | Standard NMEA 0183 sentences |
| AIVDM | 2 | AIS vessel tracking |
| GarminText | 3 | Garmin proprietary text |
| SiRF | 4 | SiRF binary protocol |
| Zodiac | 5 | Rockwell Zodiac binary |
| TSIP | 6 | Trimble Standard Interface |
| Evermore | 7 | Evermore binary |
| iTalk | 8 | Fastrax iTalk |
| Garmin | 9 | Garmin binary |
| NavCom | 10 | NavCom binary |
| UBX | 11 | u-blox binary |
| SuperStar2 | 12 | NovAtel SuperStar II |
| Oncore | 13 | Motorola Oncore |
| GeoStar | 14 | GeoStar binary |
| NMEA2000 | 15 | NMEA 2000 (CAN-based) |
| GREIS | 16 | Javad GREIS |
| Skytraq | 17 | SkyTraq binary |
| Allystar | 18 | Allystar binary |
| CASIC | 19 | Chinese GNSS CASIC |
| iNexus | 20 | Inertial Sense |
| RTCM2 | 21 | RTCM 2.x corrections |
| RTCM3 | 22 | RTCM 3.x corrections |
| JSON | 23 | GPSD JSON protocol |
| SPARTN | 24 | SPARTN corrections (PPP-RTK) |

Corpus samples are embedded in `src/gps_data_corpora.rs` and selected randomly during input generation.

---

## Crash Analysis

### Analyze All Crashes

```bash
./target/release/gpsd_fuzzer analyze                    # Analyze crashes_session/
./target/release/gpsd_fuzzer analyze ./crashes_session  # Specify directory
./target/release/gpsd_fuzzer analyze-verbose            # Verbose output
```

The analyzer categorizes crashes by severity and exports to `crashes_report.json`:

| Severity | Types |
|----------|-------|
| **CRITICAL** | Heap buffer overflow, use-after-free, double-free, stack overflow |
| **HIGH** | Global buffer overflow, array OOB, null dereference, segfault |
| **MEDIUM** | Float cast overflow, integer overflow, division by zero |
| **LOW** | Shift exponent, alignment, timeout |

### Reproduce Individual Crashes

```bash
# Packet parse crashes
./target/release/gpsd_fuzzer --crash crashes/crash_file

# Session crashes
./target/release/gpsd_fuzzer session-crash crashes_session/crash_file
```

---

## Sanitizer Configuration

The fuzzer uses ASan-only mode for optimal performance. UBSan was removed because a non-exploitable shift overflow in `bits.c` triggers on nearly every input.

### Default Mode (Recommended)

```bash
./target/release/gpsd_fuzzer session
```

### With Leak Detection Disabled

```bash
ASAN_OPTIONS=detect_leaks=0 ./target/release/gpsd_fuzzer session
```

---

## Output Directories

| Directory | Purpose |
|-----------|---------|
| `crashes/` | Crashes from packet_parse fuzzer |
| `crashes_session/` | Crashes from session fuzzer |
| `crashes_report.json` | Analyzed crash summary |

The session fuzzer:
- Uses in-memory corpus for speed (no disk I/O during fuzzing)
- Writes only crashes to disk (`crashes_session/`)
- Generates fresh protocol-aware inputs on startup (it does not seed from
  known crashes — the goal is to find new bugs)

---

## Commands Reference

```
Usage:
  ./gpsd_fuzzer                        Packet parse fuzzer (default)
  ./gpsd_fuzzer session                Session fuzzer (full pipeline)
  ./gpsd_fuzzer --crash <file>         Test packet_parse crash
  ./gpsd_fuzzer session-crash <file>   Test session crash
  ./gpsd_fuzzer --text <file>          Test text format crash
  ./gpsd_fuzzer sample                 Generate sample input
  ./gpsd_fuzzer analyze [dir]          Analyze crashes
  ./gpsd_fuzzer analyze-verbose        Verbose analysis
  ./gpsd_fuzzer clean [dir]            Clean invalid crashes
  ./gpsd_fuzzer help                   Show help
```

---

## Vulnerabilities Found

This fuzzer surfaced several memory-safety bugs across gpsd's binary and
text driver decoders (out-of-bounds writes in fixed-size buffers, plus
integer/float conversion errors). They were reported upstream and are
handled through gpsd's coordinated disclosure process.

Details are not reproduced here. See the upstream tracking item for
status and any fixes: **[gpsd#397](https://gitlab.com/gpsd/gpsd/-/work_items/397)**.

---

## Performance Notes

The session fuzzer achieves **~63k exec/s** through several optimizations:

| Optimization | Impact |
|--------------|--------|
| In-memory corpus | Eliminates disk I/O overhead |
| ASan-only (no UBSan) | Removes shift sanitizer spam |
| Heap-allocated session | Enables ASan to detect intra-struct overflows |
| Coverage-only feedback | Prevents corpus explosion from time-based feedback |

### Scaling Behavior

| Clients | Exec/s per client | Total exec/s |
|---------|-------------------|--------------|
| 1 | ~63k | ~63k |
| 2 | ~63k | ~126k |
| 8 | ~61k | ~490k |

Scaling is nearly linear. With 8 clients at ~30% CPU usage, there's still headroom for more clients on multi-core systems.

### Previous Performance Issues (Resolved)

- **Corpus explosion:** TimeFeedback caused every execution to be added to corpus (fixed: removed TimeFeedback)
- **Slow OnDiskCorpus:** Writing every corpus entry to disk (fixed: switched to InMemoryCorpus)
- **ASan not detecting overflows:** Static global struct had no redzones (fixed: heap-allocated with malloc)
- **UBSan spam:** Left shift overflow in bits.c triggered on every input (fixed: removed UBSan)

---

## Known Issues

### Left Shift Overflow in bits.c (Not Exploitable)

**File:** `libgps/bits.c:124` via `include/bits.h:51`

```c
#define getbes32(buf, off)  ((int32_t)(((uint16_t)getbeu16(buf, (off)) << 16) | getbeu16(buf, (off)+2)))
```

The `uint16_t` is promoted to signed `int` before the left shift. When `getbeu16()` returns values ≥32768, shifting by 16 bits overflows the signed 32-bit int.

**Impact:** Undefined behavior (UBSan error), but not exploitable for memory corruption or code execution. This is a C standards compliance issue.

**Fuzzer Workaround:** UBSan is disabled to prevent this bug from overwhelming the fuzzer with duplicate findings. The fuzzer uses ASan-only mode.
