use std::ffi::c_longlong;
use std::os::raw::{c_char, c_int, c_uchar, c_uint, c_ulong};
use std::hash::{Hash, Hasher};
use serde::{Deserialize, Serialize};
use libafl::inputs::Input;
use libafl::corpus::CorpusId;
use libafl_bolts::HasLen;
use serde_big_array::BigArray;
use libafl::Error;

fn default_null_label() -> *const c_char { std::ptr::null() }
fn default_null_inbufptr() -> *mut c_uchar { std::ptr::null_mut() }

pub const MAX_PACKET_LENGTH: usize = 9216;
pub const RTCM2_WORDS_MAX: usize = 33;
type Isgps30BitsT = u32;

#[repr(C)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimeSpec {
    pub tv_sec: c_longlong,
    pub tv_nsec: c_longlong,
}

#[repr(C)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpsdErroutT {
    pub debug: c_int,
    #[serde(skip)]
    pub report: Option<unsafe extern "C" fn(*const c_char)>,
    #[serde(skip, default = "default_null_label")]
    pub label: *const c_char,
}


#[repr(C)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IsgpsState {
    pub locked: bool,
    pub curr_offset: c_int,
    pub curr_word: Isgps30BitsT,
    pub bufindex: c_uint,
    #[serde(with = "BigArray")]
    pub buf: [Isgps30BitsT; RTCM2_WORDS_MAX],
    pub buflen: usize,
}

impl Hash for IsgpsState {
    fn hash<H: Hasher>(&self, s: &mut H) {
        self.locked.hash(s);
        self.curr_offset.hash(s);
        self.curr_word.hash(s);
        self.bufindex.hash(s);
        self.buf[..self.buflen].hash(s);
        self.buflen.hash(s);
    }
}

#[repr(C)]
#[derive(Clone, Debug, Serialize, Deserialize)]
/** Mirror of GPSD's struct gps_lexer_t.
 * - repr(C) to match the C layout exactly.
 * - Must be built with the same GPSD config macros (e.g., STASH_ENABLE), or the
 *   layout will diverge.
 * - This is a stream parser: inbuffer may hold partial/leading junk, one full
 *   packet, and bytes of the next; the FSM walks inbufptr across it.
 */
pub struct GpsLexerT {
    /** Most recently classified packet type (e.g., NMEA_PACKET, UBX_PACKET).
     * Set by packet_accept() when a packet is recognized; reset to BAD_PACKET
     * by packet_reset(). Not an input hint.
     */
    pub packet_type: c_int,

    /** Bitmask to suppress specific recognizers (1 << packet_type disables it).
     * lexer_init() sets this to mask SPARTN by default; 0 means enable all.
     */
    pub type_mask: c_ulong,

    /** Current finite-state-machine state while scanning the input stream
     * (e.g., GROUND_STATE, NMEA_DOLLAR, UBX_PAYLOAD).
     */
    pub state: c_uint,

    /** Scratch "expected length" for the current candidate frame, when that
     * protocol declares one (UBX/RTCM3/etc.). It is populated while scanning
     * a single frame and decremented to zero. It is NOT the number of bytes
     * in inbuffer and NOT a queue of packet lengths.
     */
    pub length: usize,

    /** Input byte stream buffer. May contain leading junk, one full packet, and
     * bytes from subsequent packets. The parser advances inbufptr through this.
     */
    #[serde(with = "BigArray")]
    pub inbuffer: [c_uchar; MAX_PACKET_LENGTH * 2 + 1],

    /** Number of valid bytes currently in inbuffer (from inbuffer[0]).
     * Always set to the actual bytes copied/received, not the capacity.
     */
    pub inbuflen: usize,

    /** Moving read cursor into inbuffer during parsing.
     * Must always point within [inbuffer.as_ptr(), inbuffer.as_ptr()+inbuflen].
     * Repoint this to inbuffer.as_mut_ptr() before each call into C.
     */
    #[serde(skip, default = "default_null_inbufptr")]
    pub inbufptr: *mut c_uchar,

    /** Output buffer for the last recognized packet.
     * Large enough to hold multi-record groups (e.g., 4 GPGSV records).
     * packet_accept() copies the packet here and NUL-terminates it.
     */
    #[serde(with = "BigArray")]
    pub outbuffer: [c_uchar; MAX_PACKET_LENGTH * 2 + 1],

    /** Length of the packet currently in outbuffer (does not include the
     * trailing NUL that packet_accept() stores for convenience).
     */
    pub outbuflen: usize,

    /** Total number of characters consumed from the stream so far.
     * Used for logging/tracing, not a size field.
     */
    pub char_counter: c_ulong,

    /** Count of sniff retries/backoffs (used by the packet layer). */
    pub retry_counter: c_ulong,

    /** Packets since last driver switch (driver detection heuristics). */
    pub counter: c_uint,

    /** Error reporting and debug verbosity context copied in by lexer_init(). */
    pub errout: GpsdErroutT,

    /** Timestamp when the first input was seen (set by lexer_init()).
     * Used for autobaud/heuristics.
     */
    pub start_time: TimeSpec,

    /** Timestamp of the last packet parsed (maintained by the packet layer). */
    pub pkt_time: TimeSpec,

    /** char_counter value at the time the current packet started. */
    pub start_char: c_ulong,

    /** ISGPS/RTCM2 bitstream decoding context.
     * Only referenced externally when RTCM_MESSAGE has just been returned.
     */
    pub isgps: IsgpsState,

    /** JSON lexer nesting depth when parsing JSON transport (control/data).
     * Drives recognition of a complete JSON object/array.
     */
    pub json_depth: c_uint,

    /** Internal JSON state: where to resume after a string/value ends. */
    pub json_after: c_uint,

    /** Stash buffer to park bytes during resync (only present in C when
     * compiled with STASH_ENABLE). Keep this in sync with your GPSD build
     * configuration to avoid layout mismatches.
     */
    #[serde(with = "BigArray")]
    pub stashbuffer: [c_uchar; MAX_PACKET_LENGTH],

    /** Current number of bytes in stashbuffer (see note above about STASH_ENABLE). */
    pub stashbuflen: usize,

    /** True if upstream is HTTP/1.1 chunked (NTRIP v2); de-chunking is handled
     * in packet_get1_chunked(), not by packet_parse().
     */
    pub chunked: bool,

    /** Bytes remaining in the current HTTP chunk (used with chunked=true). */
    pub chunk_remaining: c_int,
}

impl Hash for GpsLexerT {
    fn hash<H: Hasher>(&self, s: &mut H) {
        // the stuff that wasn't included is not controllable from an attacker perspective so it doesn't really matter.
        self.packet_type.hash(s);
        self.state.hash(s);
        self.inbuflen.hash(s);
        self.outbuflen.hash(s);
        self.stashbuflen.hash(s);

        self.inbuffer[..self.inbuflen].hash(s);
        self.outbuffer[..self.outbuflen].hash(s);
        self.stashbuffer[..self.stashbuflen].hash(s);

        self.isgps.hash(s);
        self.json_depth.hash(s);
        self.json_after.hash(s);
        self.chunked.hash(s);
        self.chunk_remaining.hash(s);
    }
}
// impl Input for GpsLexerT {
//     fn generate_name(&self, id: Option<CorpusId>) -> String {
//         match id {
//             Some(corpus_id) => format!("gps_{}", corpus_id),
//             None => format!("gps_{}_{}", self.packet_type, self.state),
//         }
//     }

//     fn to_file<P>(&self, path: P) -> Result<(), Error>
//     where
//         P: AsRef<std::path::Path>,
//     {
//         let bytes = unsafe {
//             std::slice::from_raw_parts(
//                 self as *const Self as *const u8,
//                 std::mem::size_of::<Self>()
//             )
//         };
//         std::fs::write(path, bytes).map_err(|e| Error::unknown(e.to_string()))
//     }

//     fn from_file<P>(path: P) -> Result<Self, Error>
//     where
//         P: AsRef<std::path::Path>,
//     {
//         let bytes = std::fs::read(path).map_err(|e| Error::unknown(e.to_string()))?;
        
//         if bytes.len() != std::mem::size_of::<Self>() {
//             return Err(Error::unknown("Invalid file size".to_string()));
//         }
        
//         Ok(unsafe { std::ptr::read(bytes.as_ptr() as *const Self) })
//     }
// }
impl Input for GpsLexerT {
    fn generate_name(&self, id: Option<CorpusId>) -> String {
        match id {
            Some(corpus_id) => {
                // Fix: bounds-check against actual buffer size
                let safe_len = self.inbuflen.min(8).min(self.inbuffer.len());
                let content_hash = if safe_len > 0 {
                    self.inbuffer[..safe_len].iter().fold(0u32, |acc, &b| acc.wrapping_mul(31).wrapping_add(b as u32))
                } else {
                    0u32
                };
                
                format!("gps_{}_{:08x}_{}", 
                    corpus_id, 
                    content_hash,
                    self.packet_type
                )
            },
            None => {
                // Fix: bounds-check against actual buffer size  
                let safe_len = self.inbuflen.min(16).min(self.inbuffer.len());
                let content_hash = if safe_len > 0 {
                    self.inbuffer[..safe_len]
                        .iter()
                        .enumerate()
                        .fold(0u64, |acc, (i, &b)| {
                            acc.wrapping_mul(31).wrapping_add((b as u64) << (i % 8))
                        })
                } else {
                    0u64
                };
                
                format!("gps_{}_{}_{}_{:016x}", 
                    self.packet_type, 
                    self.state, 
                    self.inbuflen,
                    content_hash
                )
            }
        }
    }

    fn to_file<P>(&self, path: P) -> Result<(), Error>
    where
        P: AsRef<std::path::Path>,
    {
        // This is correct - it serializes the entire GpsLexerT structure
        let serialized = bincode::serialize(self)
            .map_err(|e| Error::unknown(format!("Serialization failed: {}", e)))?;
            
        std::fs::write(path, serialized)
            .map_err(|e| Error::unknown(format!("File write failed: {}", e)))
    }

    fn from_file<P>(path: P) -> Result<Self, Error>
    where
        P: AsRef<std::path::Path>,
    {
        let bytes = std::fs::read(path)
            .map_err(|e| Error::unknown(format!("File read failed: {}", e)))?;
        
        // Deserialize the entire GpsLexerT structure using serde
        let mut deserialized: Self = bincode::deserialize(&bytes)
            .map_err(|e| Error::unknown(format!("Deserialization failed: {}", e)))?;
            
        // CRITICAL: Fix up ALL skipped pointers after deserialization
        deserialized.inbufptr = deserialized.inbuffer.as_mut_ptr();
        
        // Fix other potentially problematic pointers
        if deserialized.errout.label.is_null() {
            deserialized.errout.label = std::ptr::null();
        }
        
        Ok(deserialized)
    }
}


impl HasLen for GpsLexerT {
    fn len(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

pub const ALL_PARSER_STATES: [c_uint; 184] = [
    0,   // GROUND_STATE
    1,   // COMMENT_BODY
    2,   // COMMENT_RECOGNIZED
    3,   // AIS_BANG
    4,   // AIS_LEAD_1
    5,   // AIS_LEAD_2
    6,   // AIS_LEAD_ALT1
    7,   // AIS_LEAD_ALT2
    8,   // AIS_LEAD_ALT3
    9,   // AIS_LEAD_ALT4
    10,  // AIS_LEADER_END
    11,  // AIS_CR
    12,  // AIS_RECOGNIZED
    13,  // ALLY_LEADER_1
    14,  // ALLY_LEADER_2
    15,  // ALLY_CLASS_ID
    16,  // ALLY_MESSAGE_ID
    17,  // ALLY_LENGTH_1
    18,  // ALLY_LENGTH_2
    19,  // ALLY_PAYLOAD
    20,  // ALLY_CHECKSUM_A
    21,  // ALLY_RECOGNIZED
    22,  // CASIC_LEADER_1
    23,  // CASIC_LEADER_2
    24,  // CASIC_LENGTH_1
    25,  // CASIC_LENGTH_2
    26,  // CASIC_CLASS_ID
    27,  // CASIC_MESSAGE_ID
    28,  // CASIC_PAYLOAD
    29,  // CASIC_CHECKSUM_A
    30,  // CASIC_CHECKSUM_B
    31,  // CASIC_CHECKSUM_C
    32,  // CASIC_RECOGNIZED
    33,  // DLE_LEADER
    34,  // NMEA_DOLLAR
    35,  // NMEA_PUB_LEAD
    36,  // NMEA_VENDOR_LEAD
    37,  // NMEA_LEADER_END
    38,  // NMEA_PASHR_A
    39,  // NMEA_PASHR_S
    40,  // NMEA_PASHR_H
    41,  // NMEA_BINARY_BODY
    42,  // NMEA_BINARY_CR
    43,  // NMEA_BINARY_NL
    44,  // NMEA_CR
    45,  // NMEA_RECOGNIZED
    46,  // NMEA_LEAD_A
    47,  // SIRF_ACK_LEAD_2
    48,  // SEATALK_LEAD_1
    49,  // WEATHER_LEAD_1
    50,  // HEADCOMP_LEAD_1
    51,  // TURN_LEAD_1
    52,  // ECDIS_LEAD_1
    53,  // SOUNDER_LEAD_1
    54,  // TRANSDUCER_LEAD_1
    55,  // BEIDOU_LEAD_1
    56,  // QZSS_LEAD_1
    // Conditional states - these may not exist depending on compile flags:
    57,  // ASTRAL_1 (#ifdef TRIPMATE_ENABLE)
    58,  // ASTRAL_2
    59,  // ASTRAL_3
    60,  // ASTRAL_4
    61,  // ASTRAL_5
    62,  // EARTHA_1 (#ifdef EARTHMATE_ENABLE)
    63,  // EARTHA_2
    64,  // EARTHA_3
    65,  // EARTHA_4
    66,  // EARTHA_5
    67,  // SIRF_LEADER_1 (#if defined(SIRF_ENABLE) || defined(SKYTRAQ_ENABLE))
    68,  // SIRF_LEADER_2 (#ifdef SIRF_ENABLE)
    69,  // SIRF_LENGTH_1
    70,  // SIRF_PAYLOAD
    71,  // SIRF_DELIVERED
    72,  // SIRF_TRAILER_1
    73,  // SIRF_RECOGNIZED
    74,  // SKY_LEADER_2 (#ifdef SKYTRAQ_ENABLE)
    75,  // SKY_LENGTH_1
    76,  // SKY_LENGTH_2
    77,  // SKY_PAYLOAD
    78,  // SKY_DELIVERED
    79,  // SKY_CSUM
    80,  // SKY_TRAILER_1
    81,  // SKY_RECOGNIZED
    82,  // AT1_LEADER (#if defined(TNT_ENABLE) || defined(GARMINTXT_ENABLE) || defined(ONCORE_ENABLE))
    83,  // GTXT_RECOGNIZED
    84,  // EVERMORE_LEADER_1 (#ifdef EVERMORE_ENABLE)
    85,  // EVERMORE_LEADER_2
    86,  // EVERMORE_PAYLOAD
    87,  // EVERMORE_PAYLOAD_DLE
    88,  // EVERMORE_RECOGNIZED
    89,  // GEOSTAR_LEADER_1 (#ifdef GEOSTAR_ENABLE)
    90,  // GEOSTAR_LEADER_2
    91,  // GEOSTAR_LEADER_3
    92,  // GEOSTAR_LEADER_4
    93,  // GEOSTAR_MESSAGE_ID_1
    94,  // GEOSTAR_MESSAGE_ID_2
    95,  // GEOSTAR_LENGTH_1
    96,  // GEOSTAR_LENGTH_2
    97,  // GEOSTAR_PAYLOAD
    98,  // GEOSTAR_CHECKSUM_A
    99,  // GEOSTAR_CHECKSUM_B
    100, // GEOSTAR_CHECKSUM_C
    101, // GEOSTAR_RECOGNIZED
    102, // GREIS_EXPECTED (#ifdef GREIS_ENABLE)
    103, // GREIS_REPLY_1
    104, // GREIS_REPLY_2
    105, // GREIS_ID_1
    106, // GREIS_ID_2
    107, // GREIS_LENGTH_1
    108, // GREIS_LENGTH_2
    109, // GREIS_PAYLOAD
    110, // GREIS_RECOGNIZED
    111, // ITALK_LEADER_1 (#ifdef ITRAX_ENABLE)
    112, // ITALK_LEADER_2
    113, // ITALK_LENGTH
    114, // ITALK_PAYLOAD
    115, // ITALK_DELIVERED
    116, // ITALK_TRAILER
    117, // ITALK_RECOGNIZED
    118, // NAVCOM_EXPECTED (#ifdef NAVCOM_ENABLE)
    119, // NAVCOM_LEADER_1
    120, // NAVCOM_LEADER_2
    121, // NAVCOM_LEADER_3
    122, // NAVCOM_ID
    123, // NAVCOM_LENGTH_1
    124, // NAVCOM_LENGTH_2
    125, // NAVCOM_PAYLOAD
    126, // NAVCOM_CSUM
    127, // NAVCOM_RECOGNIZED
    128, // ONCORE_AT2 (#ifdef ONCORE_ENABLE)
    129, // ONCORE_ID1
    130, // ONCORE_PAYLOAD
    131, // ONCORE_CHECKSUM
    132, // ONCORE_CR
    133, // ONCORE_RECOGNIZED
    134, // SUPERSTAR2_LEADER (#ifdef SUPERSTAR2_ENABLE)
    135, // SUPERSTAR2_ID1
    136, // SUPERSTAR2_ID2
    137, // SUPERSTAR2_PAYLOAD
    138, // SUPERSTAR2_CKSUM1
    139, // SUPERSTAR2_CKSUM2
    140, // SUPERSTAR2_RECOGNIZED
    141, // UBX_LEADER_1 (always compiled)
    142, // UBX_LEADER_2
    143, // UBX_CLASS_ID
    144, // UBX_MESSAGE_ID
    145, // UBX_LENGTH_1
    146, // UBX_LENGTH_2
    147, // UBX_PAYLOAD
    148, // UBX_CHECKSUM_A
    149, // UBX_RECOGNIZED
    150, // ZODIAC_EXPECTED (#ifdef ZODIAC_ENABLE)
    151, // ZODIAC_LEADER_1
    152, // ZODIAC_LEADER_2
    153, // ZODIAC_ID_1
    154, // ZODIAC_ID_2
    155, // ZODIAC_LENGTH_1
    156, // ZODIAC_LENGTH_2
    157, // ZODIAC_FLAGS_1
    158, // ZODIAC_FLAGS_2
    159, // ZODIAC_HSUM_1
    160, // ZODIAC_PAYLOAD
    161, // ZODIAC_RECOGNIZED
    // Non-checksum formats (always compiled)
    162, // RTCM2_SYNC_STATE
    163, // RTCM2_SKIP_STATE
    164, // RTCM2_RECOGNIZED
    165, // RTCM3_LEADER_1
    166, // RTCM3_LEADER_2
    167, // RTCM3_PAYLOAD
    168, // RTCM3_RECOGNIZED
    169, // JSON_LEADER
    170, // JSON_STRINGLITERAL
    171, // JSON_STRING_SOLIDUS
    172, // JSON_END_ATTRIBUTE
    173, // JSON_EXPECT_VALUE
    174, // JSON_END_VALUE
    175, // JSON_NUMBER
    176, // JSON_SPECIAL
    177, // JSON_RECOGNIZED
    178, // STASH_RECOGNIZED (#ifdef STASH_ENABLE)
    179, // TSIP_LEADER (#if defined(TSIP_ENABLE) || defined(GARMIN_ENABLE))
    180, // TSIP_PAYLOAD
    181, // TSIP_DLE
    182, // TSIP_RECOGNIZED
    183, // GARMIN_RECOGNIZED
];

pub fn print_gps_lexer_t(lexer: &GpsLexerT) {
    println!("=== GPS Lexer Structure Data ===");
    println!("Packet type: {}", lexer.packet_type);
    println!("State: {}", lexer.state);
    println!("Expected length: {}", lexer.length);
    
    println!("\n--- Buffer Management ---");
    println!("Input buffer length: {}", lexer.inbuflen);
    println!("Output buffer length: {}", lexer.outbuflen);
    println!("Stash buffer length: {}", lexer.stashbuflen);
    
    println!("\n--- Statistical Counters ---");
    println!("Characters processed: {}", lexer.char_counter);
    println!("Retry counter: {}", lexer.retry_counter);
    println!("Packet counter: {}", lexer.counter);
    
    println!("\n--- Timing Information ---");
    println!("Start time: {}.{:09}s", lexer.start_time.tv_sec, lexer.start_time.tv_nsec);
    println!("Packet time: {}.{:09}s", lexer.pkt_time.tv_sec, lexer.pkt_time.tv_nsec);
    println!("Start character: {}", lexer.start_char);
    
    println!("\n--- ISGPS State ---");
    println!("ISGPS locked: {}", lexer.isgps.locked);
    println!("Current offset: {}", lexer.isgps.curr_offset);
    println!("Current word: 0x{:08x}", lexer.isgps.curr_word);
    println!("Buffer index: {}", lexer.isgps.bufindex);
    println!("Buffer length: {}", lexer.isgps.buflen);
    
    println!("\n--- JSON Parsing State ---");
    println!("JSON depth: {}", lexer.json_depth);
    println!("JSON after: {}", lexer.json_after);
    
    println!("\n--- HTTP/NTRIP State ---");
    println!("Chunked transfer: {}", lexer.chunked);
    println!("Chunk remaining: {}", lexer.chunk_remaining);
    
    println!("\n--- Error Handling ---");
    println!("Debug level: {}", lexer.errout.debug);
    println!("Has error callback: {}", lexer.errout.report.is_some());
    println!("Label pointer: {:p}", lexer.errout.label);
    
    println!("\n--- Buffer Addresses ---");
    println!("Input buffer address: {:p}", lexer.inbuffer.as_ptr());
    println!("Output buffer address: {:p}", lexer.outbuffer.as_ptr());
    println!("Stash buffer address: {:p}", lexer.stashbuffer.as_ptr());
    println!("Input buffer pointer: {:p}", lexer.inbufptr);
}