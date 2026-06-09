use std::{ptr, u8};
use std::time::{Duration, Instant};
use std::borrow::Cow;
use std::num::NonZeroUsize;
use libafl::executors::ExitKind;
use libafl::feedbacks::{MaxMapFeedback, TimeFeedback, CrashFeedback, TimeoutFeedback};
use libafl::generators::Generator;
use libafl::inputs::HasMutatorBytes;
use libafl::monitors::SimpleMonitor;
use libafl::events::{llmp::restarting::setup_restarting_mgr_std, EventConfig};
use libafl::{Error, feedback_or, feedback_or_fast};
use libafl::observers::{map::hitcount_map::HitcountsMapObserver, StdMapObserver, TimeObserver};
use libafl::state::{StdState, HasRand};
use libafl::corpus::{CorpusId, ondisk::OnDiskCorpus, InMemoryCorpus};
use libafl::mutators::{Mutator, MutationResult};
use libafl::schedulers::{WeightedScheduler, accounting::CoverageAccountingScheduler};
use libafl::schedulers::minimizer::IndexesLenTimeMinimizerScheduler;
use libafl::schedulers::testcase_score::CorpusWeightTestcaseScore;
use libafl::fuzzer::StdFuzzer;
use libafl::Fuzzer;
use libafl::executors::inprocess::InProcessExecutor;
use libafl::stages::mutational::StdMutationalStage;
use libafl::observers::CanTrack;
use libafl_targets::{MAX_EDGES_FOUND, EDGES_MAP, ACCOUNTING_MEMOP_MAP};
use libafl_bolts::rands::StdRand;
use libafl_bolts::tuples::tuple_list;
use libafl_bolts::rands::Rand;
use libafl_bolts::Named;

pub mod gpsbindings;
pub mod data_generation;
pub mod gps_data_corpora;
pub mod mutations;
pub mod session_harness;
pub mod crash_analyzer;

// Mutation set used by the packet_parse (lexer) fuzzer. The session fuzzer
// uses the protocol-aware mutators in the `mutations/` module instead.
mod lexer_mutations;
use lexer_mutations::*;

use gpsbindings::{RTCM2_WORDS_MAX, GpsLexerT, MAX_PACKET_LENGTH};

use crate::gpsbindings::{GpsdErroutT, IsgpsState, TimeSpec};
use crate::gps_data_corpora::{
    NMEA_SENTENCES, AIVDM_SENTENCES, GARMINTEXT_SENTENCES, SIRF_SENTENCES,
    ZODIAC_SENTENCES, TSIP_SENTENCES, EVERMORE_SENTENCES, ITALK_SENTENCES,
    GARMIN_SENTENCES, NAVCOM_SENTENCES, UBX_SENTENCES, SUPERSTAR2_SENTENCES,
    ONCORE_SENTENCES, GEOSTAR_SENTENCES, NMEA2000_SENTENCES, GREIS_SENTENCES,
    SKY_SENTENCES, ALLYSTAR_SENTENCES, CASIC_SENTENCES, IS_SENTENCES,
    RTCM2_SENTENCES, RTCM3_SENTENCES, JSON_SENTENCES, SPARTN_SENTENCES,
    EDGE_CASE_INPUTS
};

// Custom mutations temporarily disabled for performance testing
unsafe extern "C" {
    pub unsafe fn packet_parse(lexer: *mut GpsLexerT);
}

// Generator that produces structured GpsLexerT inputs for the harness.
// Stores configuration used when assembling each test case in generate().
pub struct GpsLexerGenerator {
    _max_gps_data_size: NonZeroUsize,
}

impl GpsLexerGenerator {
    // Create a generator with a maximum GPS data size. (never used)
    pub fn new(_max_gps_data_size: NonZeroUsize) -> Self {
        Self { _max_gps_data_size }
    }
}

fn generate_one_packet<S: HasRand>(state: &mut S, corpus_choice: u64) -> (&'static [u8], i32) {
    /*
    Select one protocol corpus entry and return its bytes plus a gpsd packet_type hint.

    state         - LibAFL RNG state (mut borrowed; we advance its RNG)
    corpus_choice - Which protocol family to sample (0..=24, with 24 being edge cases)

    Returns:
    (&'static [u8], i32)
        Slice of packet/frame bytes backed by static corpus data
        Integer gpsd packet_type hint (aligns with gpsd's internal enums)
    */
    match corpus_choice {
        0 => {
            let data = NMEA_SENTENCES[state.rand_mut().next() as usize % NMEA_SENTENCES.len()];
            (data, 1)
        }
        1 => {
            let data = AIVDM_SENTENCES[state.rand_mut().next() as usize % AIVDM_SENTENCES.len()];
            (data, 2)
        }
        2 => {
            let data = GARMINTEXT_SENTENCES[state.rand_mut().next() as usize % GARMINTEXT_SENTENCES.len()];
            (data, 3)
        }
        3 => {
            let data = SIRF_SENTENCES[state.rand_mut().next() as usize % SIRF_SENTENCES.len()];
            (data, 4)
        }
        4 => {
            let data = ZODIAC_SENTENCES[state.rand_mut().next() as usize % ZODIAC_SENTENCES.len()];
            (data, 5)
        }
        5 => {
            let data = TSIP_SENTENCES[state.rand_mut().next() as usize % TSIP_SENTENCES.len()];
            (data, 6)
        }
        6 => {
            let data = EVERMORE_SENTENCES[state.rand_mut().next() as usize % EVERMORE_SENTENCES.len()];
            (data, 7)
        }
        7 => {
            let data = ITALK_SENTENCES[state.rand_mut().next() as usize % ITALK_SENTENCES.len()];
            (data, 8)
        }
        8 => {
            let data = GARMIN_SENTENCES[state.rand_mut().next() as usize % GARMIN_SENTENCES.len()];
            (data, 9)
        }
        9 => {
            let data = NAVCOM_SENTENCES[state.rand_mut().next() as usize % NAVCOM_SENTENCES.len()];
            (data, 10)
        }
        10 => {
            let data = UBX_SENTENCES[state.rand_mut().next() as usize % UBX_SENTENCES.len()];
            (data, 11)
        }
        11 => {
            let data = SUPERSTAR2_SENTENCES[state.rand_mut().next() as usize % SUPERSTAR2_SENTENCES.len()];
            (data, 12)
        }
        12 => {
            let data = ONCORE_SENTENCES[state.rand_mut().next() as usize % ONCORE_SENTENCES.len()];
            (data, 13)
        }
        13 => {
            let data = GEOSTAR_SENTENCES[state.rand_mut().next() as usize % GEOSTAR_SENTENCES.len()];
            (data, 14)
        }
        14 => {
            let data = NMEA2000_SENTENCES[state.rand_mut().next() as usize % NMEA2000_SENTENCES.len()];
            (data, 15)
        }
        15 => {
            let data = GREIS_SENTENCES[state.rand_mut().next() as usize % GREIS_SENTENCES.len()];
            (data, 16)
        }
        16 => {
            let data = SKY_SENTENCES[state.rand_mut().next() as usize % SKY_SENTENCES.len()];
            (data, 17)
        }
        17 => {
            let data = ALLYSTAR_SENTENCES[state.rand_mut().next() as usize % ALLYSTAR_SENTENCES.len()];
            (data, 18)
        }
        18 => {
            let data = CASIC_SENTENCES[state.rand_mut().next() as usize % CASIC_SENTENCES.len()];
            (data, 19)
        }
        19 => {
            let data = IS_SENTENCES[state.rand_mut().next() as usize % IS_SENTENCES.len()];
            (data, 20)
        }
        20 => {
            let data = RTCM2_SENTENCES[state.rand_mut().next() as usize % RTCM2_SENTENCES.len()];
            (data, 21)
        }
        21 => {
            let data = RTCM3_SENTENCES[state.rand_mut().next() as usize % RTCM3_SENTENCES.len()];
            (data, 22)
        }
        22 => {
            let data = JSON_SENTENCES[state.rand_mut().next() as usize % JSON_SENTENCES.len()];
            (data, 23)
        }
        23 => {
            let data = SPARTN_SENTENCES[state.rand_mut().next() as usize % SPARTN_SENTENCES.len()];
            (data, 24)
        }
        24 => {
            let data = EDGE_CASE_INPUTS[state.rand_mut().next() as usize % EDGE_CASE_INPUTS.len()];
            (data, 0)  // hint 0 = unknown packet type
        }
        _ => {
            let data = EDGE_CASE_INPUTS[state.rand_mut().next() as usize % EDGE_CASE_INPUTS.len()];
            (data, 0)  // Extra weight for edge cases in default
        }
    }
}

fn populate_inbuffer<S: HasRand>(state: &mut S, packet_bytes: &mut [u8; 18433], corpus_choice: u64, fill_inbuffer: bool) -> (usize, i32) {
    /*
    Fill a fixed-size destination buffer with one or (on coinflip) multiple packets.

    state          - RNG for selecting packets
    packet_bytes   - Mutable destination buffer (will be overwritten from start)
    corpus_choice  - Protocol family selector for initial packet
    fill_inbuffer  - If true, we concatenate packets until buffer full; else just one

    (total_len, packet_type_hint_first)
        total_len: number of bytes actually written into packet_bytes
        packet_type_hint_first: type hint from the FIRST packet inserted

    */
    let (first_pkt, first_hint) = generate_one_packet(state, corpus_choice);
    let mut written: usize = 0;

    let first_len = first_pkt.len().min(packet_bytes.len());
    packet_bytes[..first_len].copy_from_slice(&first_pkt[..first_len]);
    written += first_len;

    if fill_inbuffer {
        while written < packet_bytes.len() {
            let choice: u64 = state.rand_mut().next() % 23;
            let (pkt, _hint_ignore) = generate_one_packet(state, choice);
            let remaining: usize = packet_bytes.len() - written;
            if remaining == 0 {
                break;
            }
            let copy_len = pkt.len().min(remaining);
            packet_bytes[written..written + copy_len].copy_from_slice(&pkt[..copy_len]);
            written += copy_len;
            if copy_len < pkt.len() {
                break;
            }
        }
    }

    (written, first_hint)
}

impl<S> Generator<GpsLexerT, S> for GpsLexerGenerator 
where S: HasRand,
{
    /*
        Generate one structured lexer input.
        1) Pick a protocol family using RNG.
        2) Choose a concrete sample from that family and attach a packet_type hint.
        3) Copy bytes into the lexer input buffer, capped by config and buffer size.
        4) Initialize the remaining lexer fields to sane defaults.
    */
    fn generate(&mut self, state: &mut S) -> Result<GpsLexerT, libafl::Error> {
        let corpus_choice: u64 = state.rand_mut().next() % 23; // All available GPS protocols
        let fill_inbuffer: bool = (state.rand_mut().next() & 1) == 1;

        let mut inbuffer: [u8; 18433] = [0; MAX_PACKET_LENGTH * 2 + 1];
        let (inbuffer_length, packet_type_hint) =
            populate_inbuffer(state, &mut inbuffer, corpus_choice, fill_inbuffer);

        let chunked = false;
        let chunk_remaining = 0;
        let parser_state = 0;

        let mut lexer = GpsLexerT {
            packet_type: packet_type_hint,
            type_mask: 0, // enable all recognizers
            state: parser_state,
            length: 0,

            inbuffer: inbuffer,
            inbuflen: inbuffer_length,
            inbufptr: inbuffer.as_mut_ptr(),

            outbuffer: [0; MAX_PACKET_LENGTH * 2 + 1],
            outbuflen: 0,

            char_counter: 0,
            retry_counter: 0,
            counter: 0,
            errout: GpsdErroutT {
                debug: 0,
                report: None,
                label: b"Fuzzer\0".as_ptr() as *const i8,
            },
            start_time: TimeSpec { 
                tv_sec: 0,
                tv_nsec: 0,
            },
            pkt_time: TimeSpec { 
                tv_sec: 0,
                tv_nsec: 0,
            },
            start_char: 0,
            isgps: IsgpsState {
                locked: false,
                curr_offset: 0,
                curr_word: 0,
                bufindex: 0,
                buf: [0; RTCM2_WORDS_MAX],
                buflen: 0,
            },
            stashbuffer: [0; MAX_PACKET_LENGTH],
            stashbuflen: 0,
            json_depth: match packet_type_hint {
                23 => (state.rand_mut().next() % 20) as u32, // Only relevant for JSON packets
                _ => 0, // Not JSON, so depth should be 0
            },
            json_after: match packet_type_hint {
                23 => (state.rand_mut().next() % 10) as u32, // Only relevant for JSON packets  
                _ => 0, // Not JSON
            },
            chunked: chunked,
            chunk_remaining: chunk_remaining,
        };
        
        lexer.inbufptr = lexer.inbuffer.as_mut_ptr();
        Ok(lexer)
     }
}

// Expose the entire GpsLexerT as a raw byte slice to LibAFL's generic mutators.
impl HasMutatorBytes for GpsLexerT {
    fn mutator_bytes(&self) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                self as *const Self as *const u8,
                std::mem::size_of::<Self>()
            )
        }
    }

    fn mutator_bytes_mut(&mut self) -> &mut [u8] {
        unsafe {
            std::slice::from_raw_parts_mut(
                self as *mut Self as *mut u8,
                std::mem::size_of::<Self>()
            )
        }
    }
}

// Custom mutator wrapper. We implement Named to show up nicely in stats/logs.
pub struct GpsLexerPacketDataMutator {
    name: Cow<'static, str>,
    mutation_counter: u32,
    current_mutation: MutationType,
}

impl GpsLexerPacketDataMutator {
    // Constructor for the mutator; name is used by the framework for reporting.
    pub fn new() -> Self {
        Self {
            name: Cow::Borrowed("GpsLexerPacketDataMutator"),
            mutation_counter: 0,
            current_mutation: MutationType::Addition,
        }
    }
}

impl Named for GpsLexerPacketDataMutator {
    /// Return the mutator's display name for LibAFL’s reporting interfaces.
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

fn random_mutation<S>(state: &mut S, bytes: &mut [u8], packet_type: i32, mutation: MutationType)
where
    S: HasRand,

{
    /*
        Applies a single mutation strategy to the provided byte slice.

        This function serves as a dispatch mechanism that routes to the appropriate
        mutation implementation based on the `MutationType` variant. All mutations
        operate in-place on the provided byte buffer.

        # Arguments

        * `state` - Mutable reference to the fuzzer state (provides RNG access)
        * `bytes` - Mutable byte slice to be mutated
        * `packet_type` - GPS packet type hint (used by checksum mutation)
        * `mutation` - The specific mutation strategy to apply
    */
    match mutation {
        MutationType::Addition => { mutate_addition(state, bytes); }
        MutationType::Subtraction => { mutate_subtraction(state, bytes); }
        MutationType::Division => { mutate_division(state, bytes); }
        MutationType::Multiplication => { mutate_multiplication(state, bytes); }
        MutationType::Xor => { mutate_xor(state, bytes); }
        MutationType::SwapBytes => { mutate_swap_bytes(state, bytes); }
        MutationType::BitFlip => { mutate_bit_flip(state, bytes); }
        MutationType::InsertBytes => { mutate_insert_bytes(state, bytes); }
        MutationType::BlockSwap => { mutate_block_swap(state, bytes); }
        MutationType::MagicBytes => { mutate_magic_bytes(state, bytes); }
        MutationType::FixChecksum => { mutate_fix_checksum(state, bytes, packet_type); }
        MutationType::MutateHeaderSwap => { mutate_header_swap(state, bytes); }
        MutationType::MagicBytesRandom => { mutate_magic_bytes_random(state, bytes); }
        MutationType::MutateRandField => { mutate_structured_fields(state, bytes); }
        MutationType::EndianSwap => { mutate_endian_swap(state, bytes); }
        MutationType::RandomInjection => { mutate_random_injection(state, bytes); }
        MutationType::MutateUnicode => { mutate_unicode(state, bytes); }
        MutationType::ControlChars => { mutate_control_chars(state, bytes); }
        MutationType::SatelliteID => { mutate_satellite_ids(state, bytes); }
        MutationType::MutateTimeStamp => { mutate_timestamp(state, bytes); }
        MutationType::FieldBoundaries => { mutate_field_boundaries(state, bytes); }
        MutationType::LengthField => { mutate_length_field(state, bytes); }
    }
}


impl<S> Mutator<GpsLexerT, S> for GpsLexerPacketDataMutator
where S: HasRand,
{
    /*
        Mutates a `GpsLexerT` input by applying a selected mutation strategy to its packet data.

        This implementation cycles through available mutation strategies, switching to a new
        randomly-selected strategy every 50,000 mutations. Only the packet data in the input
        buffer is mutated; other lexer state fields remain unchanged.

        # Arguments

        * `state` - Fuzzer state providing RNG access
        * `input` - The GPS lexer input to mutate (modified in-place)

        # Returns

        Returns `Ok(MutationResult::Mutated)` if mutation was applied, or a LibAFL error.

        # Behavior

        - Selects a new mutation strategy every 25000 invocations
        - Only mutates bytes within the valid packet range (`inbuflen`)
        - Increments internal mutation counter on each call
    */
    fn mutate(&mut self, state: &mut S, input: &mut GpsLexerT) -> Result<MutationResult, libafl::Error> {
        // pick random mutation stragtegy every 25000 mutations
        if self.mutation_counter % 25000 == 0 {
            let mutation_key = state.rand_mut().below(NonZeroUsize::new(MUTATION_TYPES.len()).unwrap()) as usize;
            self.current_mutation = MUTATION_TYPES[mutation_key];
        }

        let packet_len: usize = input.inbuflen.min(input.inbuffer.len()).min(MAX_PACKET_LENGTH);
        if packet_len > 0 {
            let bytes: &mut [u8] = &mut input.inbuffer[..packet_len];
            random_mutation(state, bytes, input.packet_type, self.current_mutation)
        }

        self.mutation_counter += 1;
        Ok(MutationResult::Mutated)
    }

    /* 
        Hook called after test case execution; currently a no-op.
        
        # Arguments

        * `_state` - Fuzzer state (unused)
        * `_new_corpus_id` - Optional ID if input was added to corpus (unused)

        # Returns

        Always returns `Ok(())`
    */
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn LLVMFuzzerTestOneInput(input: &GpsLexerT) {
    unsafe {
        let mut lexer = input.clone();
        lexer.inbufptr = lexer.inbuffer.as_mut_ptr();
        packet_parse(&mut lexer as *mut GpsLexerT);
    }
}

#[unsafe(no_mangle)]
fn fuzz() {
    let start = Instant::now();
    let mut execs = 0u64;
    let mut harness = |input: &GpsLexerT| -> ExitKind{
        LLVMFuzzerTestOneInput(input);
        execs += 1;
        if execs % 100_000 == 0 {
            let elapsed = start.elapsed().as_secs_f64().max(0.001);
            eprintln!("[stats] execs: {execs}, exec/s: {:.0}", execs as f64 / elapsed);
        }
        ExitKind::Ok
    };

    let monitor = SimpleMonitor::new(|s|println!("{s}"));

    let (state , mut restarting_mgr) =
        match setup_restarting_mgr_std(monitor, 0x539, EventConfig::AlwaysUnique) {
            Ok(res) => res,
            Err(err) => match err {
                Error::ShuttingDown => {
                    return
                }
                _ => {
                    panic!("[-] Failed to setup the restarter: {err}")
                }
            },
        };

    let edges_observer = unsafe {
        HitcountsMapObserver::new(
            StdMapObserver::from_mut_ptr(
            "edges",
            ptr::addr_of_mut!(EDGES_MAP).cast::<u8>(),
            MAX_EDGES_FOUND)).track_indices()
    };

    let time_observer = TimeObserver::new("Time");
    let map_feedback = MaxMapFeedback::new(&edges_observer);
    let time_feedback = TimeFeedback::new(&time_observer);

    let mut feedback = feedback_or!(
        map_feedback,
        time_feedback
    );

    let mut objective = feedback_or_fast!(CrashFeedback::new(), TimeoutFeedback::new());

    // Use GpsLexerT as the input type for corpus and state
    let mut state = state.unwrap_or_else(|| {
        StdState::new(
            StdRand::new(), //random seed
            // StdRand::with_seed(0x539u64), // hard coded seed
            InMemoryCorpus::<GpsLexerT>::new(),
            OnDiskCorpus::<GpsLexerT>::new("./crashes").unwrap(),
            &mut feedback,
            &mut objective,
        )
        .unwrap()
    });

    let custom_gpsd_mutator = GpsLexerPacketDataMutator::new();

    let base_scheduler = WeightedScheduler::<_, CorpusWeightTestcaseScore, _>::new(&mut state, &edges_observer);
    let accounting_scheduler = CoverageAccountingScheduler::new(
        &edges_observer,
        &mut state,
        base_scheduler,
        unsafe {
            &*core::ptr::addr_of_mut!(ACCOUNTING_MEMOP_MAP)
        }
    );
    let scheduler = IndexesLenTimeMinimizerScheduler::new(&edges_observer, accounting_scheduler);

    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    let mut executor = InProcessExecutor::with_timeout(
        &mut harness,
        tuple_list!(edges_observer, time_observer),
        &mut fuzzer,
        &mut state,
        &mut restarting_mgr,
        Duration::new(5, 0),
    ).unwrap();

    // Use your custom generator for GpsLexerT
    let mut generator = GpsLexerGenerator::new(NonZeroUsize::new(46408).unwrap());

    if state.must_load_initial_inputs() {
        state.generate_initial_inputs_forced(
            &mut fuzzer, 
            &mut executor, 
            &mut generator, 
            &mut restarting_mgr, 
            8).unwrap();
    }

    let stages = StdMutationalStage::new(custom_gpsd_mutator);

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

#[unsafe(no_mangle)]
pub extern "C" fn fuzzer_main() {
    // SimpleStdoutLogger::set_logger().unwrap();
    // log::set_max_level(log::LevelFilter::Info);
    fuzz();
}
