/*
 * Session-based GPSD Fuzzing Harness
 *
 * This module provides a fuzzing harness that uses gpsd_poll() to process
 * packets through the full GPSD pipeline:
 *   packet_get1() -> packet_parse() -> driver dispatch (parse_packet)
 *
 * This approach enables fuzzing of driver-level vulnerabilities that
 * the packet_parse()-only approach cannot reach.
 */

use std::borrow::Cow;
use std::hash::{Hash, Hasher};
use std::os::raw::{c_char, c_int, c_uchar};
use std::time::{Duration, Instant};

use libafl::corpus::CorpusId;
use libafl::corpus::ondisk::OnDiskCorpus;
use libafl::corpus::InMemoryCorpus;
use libafl::events::{llmp::restarting::setup_restarting_mgr_std, EventConfig};
use libafl::executors::inprocess::InProcessExecutor;
use libafl::executors::ExitKind;
use libafl::feedbacks::{CrashFeedback, MaxMapFeedback};
use libafl::fuzzer::StdFuzzer;
use libafl::generators::Generator;
use libafl::inputs::{HasMutatorBytes, Input};
use libafl::monitors::SimpleMonitor;
use libafl::mutators::{MutationResult, Mutator};
use libafl::schedulers::QueueScheduler;
use libafl::stages::mutational::StdMutationalStage;
use libafl::state::{HasRand, StdState};
use libafl::{Error, Fuzzer};
use libafl_bolts::rands::{Rand, StdRand};
use libafl_bolts::tuples::tuple_list;
use libafl_bolts::{HasLen, Named};
use libafl::observers::{HitcountsMapObserver, StdMapObserver, CanTrack};
use libafl_targets::{EDGES_MAP, MAX_EDGES_FOUND};
use serde::{Deserialize, Serialize};

use crate::gps_data_corpora::*;

// Use the new protocol-aware mutations module
use crate::mutations::smart_mutate;

// FFI bindings for the C harness
#[allow(dead_code)]
unsafe extern "C" {
    fn fuzz_harness_init() -> c_int;
    fn fuzz_harness_reset();
    fn fuzz_harness_run(data: *const c_uchar, len: usize) -> u64;
    fn fuzz_harness_cleanup();
    fn fuzz_harness_get_packet_type() -> c_int;
    fn fuzz_harness_get_driver_name() -> *const c_char;
}

/// Initialize the C harness (call once at startup)
pub fn init_harness() -> Result<(), &'static str> {
    unsafe {
        if fuzz_harness_init() < 0 {
            Err("Failed to initialize fuzz harness")
        } else {
            Ok(())
        }
    }
}

/// Run one fuzz iteration with raw bytes
pub fn run_harness(data: &[u8]) -> u64 {
    if data.is_empty() {
        return 0;
    }
    unsafe { fuzz_harness_run(data.as_ptr(), data.len()) }
}

/// Get the packet type from the last iteration
pub fn get_packet_type() -> i32 {
    unsafe { fuzz_harness_get_packet_type() }
}

/// Cleanup the harness
pub fn cleanup_harness() {
    unsafe { fuzz_harness_cleanup() }
}

// ============================================================================
// Raw GPS Packet Input Type
// ============================================================================

/// Maximum size for fuzz input (matches GPSD's MAX_PACKET_LENGTH * 2 + 1)
pub const MAX_INPUT_SIZE: usize = 18433;

/// Raw GPS packet input for fuzzing.
/// This is a simple wrapper around a byte vector that implements the
/// necessary traits for LibAFL.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpsPacketInput {
    /// Raw packet bytes
    pub data: Vec<u8>,
    /// Protocol hint (packet type) - used for mutation guidance
    pub protocol_hint: i32,
}

impl GpsPacketInput {
    pub fn new(data: Vec<u8>, protocol_hint: i32) -> Self {
        Self { data, protocol_hint }
    }

    pub fn from_bytes(data: &[u8]) -> Self {
        Self {
            data: data.to_vec(),
            protocol_hint: -1, // Unknown
        }
    }
}

impl HasMutatorBytes for GpsPacketInput {
    fn mutator_bytes(&self) -> &[u8] {
        &self.data
    }

    fn mutator_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl HasLen for GpsPacketInput {
    fn len(&self) -> usize {
        self.data.len()
    }
}

impl Hash for GpsPacketInput {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.data.hash(state);
        self.protocol_hint.hash(state);
    }
}

impl Input for GpsPacketInput {
    fn generate_name(&self, id: Option<CorpusId>) -> String {
        let hash: u32 = self.data.iter().take(16).fold(0u32, |acc, &b| {
            acc.wrapping_mul(31).wrapping_add(b as u32)
        });
        match id {
            Some(cid) => format!("gps_{}_{}_{:08x}", cid, self.protocol_hint, hash),
            None => format!("gps_{}_{:08x}", self.protocol_hint, hash),
        }
    }

    fn to_file<P>(&self, path: P) -> Result<(), Error>
    where
        P: AsRef<std::path::Path>,
    {
        let serialized =
            bincode::serialize(self).map_err(|e| Error::unknown(format!("Serialize: {}", e)))?;
        std::fs::write(path, serialized)
            .map_err(|e| Error::unknown(format!("File write: {}", e)))
    }

    fn from_file<P>(path: P) -> Result<Self, Error>
    where
        P: AsRef<std::path::Path>,
    {
        let bytes =
            std::fs::read(path).map_err(|e| Error::unknown(format!("File read: {}", e)))?;
        bincode::deserialize(&bytes).map_err(|e| Error::unknown(format!("Deserialize: {}", e)))
    }
}

// ============================================================================
// GPS Packet Generator
// ============================================================================

/// Generator that produces GPS packets from corpus samples.
pub struct GpsPacketGenerator {
    max_size: usize,
}

impl GpsPacketGenerator {
    pub fn new(max_size: usize) -> Self {
        Self { max_size }
    }
}

impl<S> Generator<GpsPacketInput, S> for GpsPacketGenerator
where
    S: HasRand,
{
    fn generate(&mut self, state: &mut S) -> Result<GpsPacketInput, Error> {
        let corpus_choice = state.rand_mut().next() % 27;
        let fill_buffer = (state.rand_mut().next() & 1) == 1;

        let mut buffer = Vec::with_capacity(self.max_size);
        let protocol_hint = self.fill_buffer(state, &mut buffer, corpus_choice, fill_buffer);

        Ok(GpsPacketInput::new(buffer, protocol_hint))
    }
}

impl GpsPacketGenerator {
    fn fill_buffer<S: HasRand>(
        &self,
        state: &mut S,
        buffer: &mut Vec<u8>,
        corpus_choice: u64,
        fill: bool,
    ) -> i32 {
        // 15% chance to generate a multi-packet attack chain
        if fill && state.rand_mut().next() % 100 < 15 {
            return self.generate_attack_chain(state, buffer);
        }

        let (first_packet, hint) = self.get_corpus_sample(state, corpus_choice);
        buffer.extend_from_slice(first_packet);

        if fill {
            while buffer.len() < self.max_size {
                let choice = state.rand_mut().next() % 27;
                let (packet, _) = self.get_corpus_sample(state, choice);
                let remaining = self.max_size - buffer.len();
                let copy_len = packet.len().min(remaining);
                buffer.extend_from_slice(&packet[..copy_len]);
                if copy_len < packet.len() {
                    break;
                }
            }
        }

        hint
    }

    fn get_corpus_sample<S: HasRand>(&self, state: &mut S, choice: u64) -> (&'static [u8], i32) {
        match choice {
            0 => (NMEA_SENTENCES[state.rand_mut().next() as usize % NMEA_SENTENCES.len()], 1),
            1 => (AIVDM_SENTENCES[state.rand_mut().next() as usize % AIVDM_SENTENCES.len()], 2),
            2 => (GARMINTEXT_SENTENCES[state.rand_mut().next() as usize % GARMINTEXT_SENTENCES.len()], 3),
            3 => (SIRF_SENTENCES[state.rand_mut().next() as usize % SIRF_SENTENCES.len()], 4),
            4 => (ZODIAC_SENTENCES[state.rand_mut().next() as usize % ZODIAC_SENTENCES.len()], 5),
            5 => (TSIP_SENTENCES[state.rand_mut().next() as usize % TSIP_SENTENCES.len()], 6),
            6 => (EVERMORE_SENTENCES[state.rand_mut().next() as usize % EVERMORE_SENTENCES.len()], 7),
            7 => (ITALK_SENTENCES[state.rand_mut().next() as usize % ITALK_SENTENCES.len()], 8),
            8 => (GARMIN_SENTENCES[state.rand_mut().next() as usize % GARMIN_SENTENCES.len()], 9),
            9 => (NAVCOM_SENTENCES[state.rand_mut().next() as usize % NAVCOM_SENTENCES.len()], 10),
            10 => (UBX_SENTENCES[state.rand_mut().next() as usize % UBX_SENTENCES.len()], 11),
            11 => (SUPERSTAR2_SENTENCES[state.rand_mut().next() as usize % SUPERSTAR2_SENTENCES.len()], 12),
            12 => (ONCORE_SENTENCES[state.rand_mut().next() as usize % ONCORE_SENTENCES.len()], 13),
            13 => (GEOSTAR_SENTENCES[state.rand_mut().next() as usize % GEOSTAR_SENTENCES.len()], 14),
            14 => (NMEA2000_SENTENCES[state.rand_mut().next() as usize % NMEA2000_SENTENCES.len()], 15),
            15 => (GREIS_SENTENCES[state.rand_mut().next() as usize % GREIS_SENTENCES.len()], 16),
            16 => (SKY_SENTENCES[state.rand_mut().next() as usize % SKY_SENTENCES.len()], 17),
            17 => (ALLYSTAR_SENTENCES[state.rand_mut().next() as usize % ALLYSTAR_SENTENCES.len()], 18),
            18 => (CASIC_SENTENCES[state.rand_mut().next() as usize % CASIC_SENTENCES.len()], 19),
            19 => (IS_SENTENCES[state.rand_mut().next() as usize % IS_SENTENCES.len()], 20),
            20 => (RTCM2_SENTENCES[state.rand_mut().next() as usize % RTCM2_SENTENCES.len()], 21),
            21 => (RTCM3_SENTENCES[state.rand_mut().next() as usize % RTCM3_SENTENCES.len()], 22),
            22 => (JSON_SENTENCES[state.rand_mut().next() as usize % JSON_SENTENCES.len()], 23),
            23 => (SPARTN_SENTENCES[state.rand_mut().next() as usize % SPARTN_SENTENCES.len()], 24),
            24 => (EDGE_CASE_INPUTS[state.rand_mut().next() as usize % EDGE_CASE_INPUTS.len()], 0),
            25 => (VULN_PATTERN_SEEDS[state.rand_mut().next() as usize % VULN_PATTERN_SEEDS.len()], 0),
            _ => (VULN_PATTERN_SEEDS[state.rand_mut().next() as usize % VULN_PATTERN_SEEDS.len()], 0),  // Extra weight for vuln patterns
        }
    }

    /// Generate multi-packet attack chains that trigger stateful vulnerabilities.
    /// Some bugs require specific packet SEQUENCES (e.g., GREIS SI+RC, PGRMT+trigger).
    fn generate_attack_chain<S: HasRand>(&self, state: &mut S, buffer: &mut Vec<u8>) -> i32 {
        let chain = state.rand_mut().next() % 4;
        match chain {
            0 => {
                // Format string chain: PGRMT sets subtype, trigger fires it
                buffer.extend_from_slice(b"$PGRMT,%p|%p|%p|%p|%p*25\r\n");
                buffer.extend_from_slice(b"$PGRMC,A*26\r\n");
                1 // NMEA
            }
            1 => {
                // Multi-shot format string: PGRMT + Garmin trigger + Ashtech trigger + Garmin
                buffer.extend_from_slice(b"$PGRMT,%1$p|%2$p|%3$p*31\r\n");
                buffer.extend_from_slice(b"$PGRMC,A*26\r\n");
                buffer.extend_from_slice(b"$PASHR,RID,PROBE*4D\r\n");
                buffer.extend_from_slice(b"$PGRMC,A*26\r\n");
                1 // NMEA
            }
            2 => {
                // GREIS SI+RC chain: SI sets satellites_visible, RC writes to meas[]
                // Inline the packets directly instead of fragile index offsets
                // SI with 185 satellite data bytes (satellites_visible = 184, boundary)
                buffer.extend_from_slice(b"\x53\x49"); // "SI" header
                for i in 0..185u8 {
                    buffer.push(i);
                }
                buffer.push(0xF4); // checksum byte
                // RC follows to write into meas[] using the count from SI
                buffer.extend_from_slice(b"\x52\x43\x30\x00\x0C\x80\x84\x1E\x00\x01\x12\x34\x56\x78\x9A\xBC\xDE\xF0\x55");
                16 // GREIS
            }
            _ => {
                // PSTI,033 OOB chain: STI driver field[24] OOB + recovery
                buffer.extend_from_slice(b"$PSTI,033,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25*2A\r\n");
                buffer.extend_from_slice(b"$GPGGA,000000.00,0000.0000,N,00000.0000,W,1,04,1.0,0.0,M,0.0,M,,*47\r\n");
                1 // NMEA
            }
        }
    }
}

// ============================================================================
// GPS Packet Mutator
// ============================================================================

/// Custom mutator for GPS packets using protocol-aware mutations.
pub struct GpsPacketMutator {
    name: Cow<'static, str>,
    mutation_counter: u32,
}

impl GpsPacketMutator {
    pub fn new() -> Self {
        Self {
            name: Cow::Borrowed("GpsPacketMutator"),
            mutation_counter: 0,
        }
    }
}

impl Named for GpsPacketMutator {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<S> Mutator<GpsPacketInput, S> for GpsPacketMutator
where
    S: HasRand,
{
    fn mutate(&mut self, state: &mut S, input: &mut GpsPacketInput) -> Result<MutationResult, Error> {
        // Use smart_mutate which handles protocol detection, mutation, and fixing
        // Strategy: 60% core+fix, 25% protocol-aware, 10% length corruption, 5% field boundaries
        if !input.data.is_empty() {
            smart_mutate(state, &mut input.data);
        }

        self.mutation_counter += 1;
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

// ============================================================================
// Harness Entry Points
// ============================================================================

/// LibAFL harness function for session-based fuzzing
#[unsafe(no_mangle)]
pub extern "C" fn LLVMFuzzerTestOneInput_Session(data: *const u8, len: usize) -> i32 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    run_harness(slice);
    0
}

/// Main fuzzing loop for session-based fuzzing
pub fn fuzz_session() {
    // Initialize the C harness
    init_harness().expect("Failed to initialize harness");

    let start = Instant::now();
    let mut execs = 0u64;
    let mut harness = |input: &GpsPacketInput| -> ExitKind {
        run_harness(&input.data);
        execs += 1;
        if execs % 100_000 == 0 {
            let elapsed = start.elapsed().as_secs_f64().max(0.001);
            eprintln!("[stats] execs: {execs}, exec/s: {:.0}", execs as f64 / elapsed);
        }
        ExitKind::Ok
    };

    let monitor = SimpleMonitor::new(|s| println!("{s}"));

    let (state, mut restarting_mgr) =
        match setup_restarting_mgr_std(monitor, 0x540, EventConfig::AlwaysUnique) {
            Ok(res) => res,
            Err(err) => match err {
                Error::ShuttingDown => return,
                _ => panic!("[-] Failed to setup the restarter: {err}"),
            },
        };

    // Edge coverage observer with hitcounts
    let edges_observer = unsafe {
        HitcountsMapObserver::new(StdMapObserver::from_mut_ptr(
            "edges",
            std::ptr::addr_of_mut!(EDGES_MAP).cast::<u8>(),
            MAX_EDGES_FOUND,
        ))
        .track_indices()
    };
    let map_feedback = MaxMapFeedback::new(&edges_observer);

    let mut feedback = map_feedback;
    let mut objective = CrashFeedback::new();

    // Use InMemoryCorpus for speed - only save crashes to disk
    let crashes_dir = std::path::Path::new("./crashes_session");
    if !crashes_dir.exists() {
        std::fs::create_dir_all(crashes_dir).ok();
    }

    let mut state = state.unwrap_or_else(|| {
        StdState::new(
            StdRand::new(),
            InMemoryCorpus::<GpsPacketInput>::new(),  // Fast in-memory corpus
            OnDiskCorpus::<GpsPacketInput>::new("./crashes_session").unwrap(),  // Only crashes to disk
            &mut feedback,
            &mut objective,
        )
        .unwrap()
    });

    let mutator = GpsPacketMutator::new();

    // Use simple QueueScheduler - fast and effective for coverage-guided fuzzing
    let scheduler = QueueScheduler::new();

    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    // Reduced timeout - GPS parsing should be fast
    let mut executor = InProcessExecutor::with_timeout(
        &mut harness,
        tuple_list!(edges_observer),
        &mut fuzzer,
        &mut state,
        &mut restarting_mgr,
        Duration::from_millis(500),
    )
    .unwrap();

    let mut generator = GpsPacketGenerator::new(MAX_INPUT_SIZE);

    if state.must_load_initial_inputs() {
        // Generate diverse protocol samples as seeds
        // Don't load from exploits/ - we want to find NEW crashes, not re-trigger known ones
        // Use more seeds to ensure good protocol diversity
        state
            .generate_initial_inputs_forced(
                &mut fuzzer,
                &mut executor,
                &mut generator,
                &mut restarting_mgr,
                32,  // Generate 32 diverse protocol seeds
            )
            .unwrap();
    }

    let stages = StdMutationalStage::new(mutator);

    match fuzzer.fuzz_loop(
        &mut tuple_list!(stages),
        &mut executor,
        &mut state,
        &mut restarting_mgr,
    ) {
        Ok(()) => (),
        Err(Error::ShuttingDown) => println!("[*] Fuzzer shutting down gracefully"),
        Err(e) => panic!("Fuzzer error: {e:?}"),
    }
}

/// Entry point for session-based fuzzer
#[unsafe(no_mangle)]
pub extern "C" fn fuzzer_main_session() {
    // SimpleStdoutLogger::set_logger().unwrap();
    // log::set_max_level(log::LevelFilter::Info);
    fuzz_session();
}
