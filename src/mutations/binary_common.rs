//! Common binary protocol mutations for miscellaneous GPS protocols
//!
//! This module handles protocols that share similar binary patterns:
//! - Zodiac, Garmin, NavCom, Oncore, GeoStar, iTalk, Superstar2, SPARTN

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;

// ============================================================================
// Generic Binary Mutation
// ============================================================================

/// Generic binary protocol mutation
#[inline(always)]
pub fn mutate_generic_binary<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    let mutation = state.rand_mut().next() % 8;

    match mutation {
        0 => mutate_header(state, data),
        1 => mutate_length_bytes(state, data),
        2 => mutate_payload_bytes(state, data),
        3 => mutate_integers(state, data),
        4 => mutate_floats(state, data),
        5 => inject_boundary_values(state, data),
        6 => corrupt_framing(state, data),
        _ => havoc_bytes(state, data),
    }
}

/// Mutate header bytes
#[inline(always)]
fn mutate_header<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    let mutation = state.rand_mut().next() % 3;
    match mutation {
        0 => {
            // Flip bits in sync bytes
            data[0] ^= 1 << (state.rand_mut().next() % 8);
        }
        1 => {
            // Swap sync bytes
            data.swap(0, 1);
        }
        _ => {
            // Random header byte
            data[(state.rand_mut().next() as usize) % 4] = state.rand_mut().next() as u8;
        }
    }
}

/// Mutate potential length fields
#[inline(always)]
fn mutate_length_bytes<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    // Common length positions: offset 2-3 or 4-5
    let pos = if state.rand_mut().next() % 2 == 0 { 2 } else { 4 };
    if pos + 2 > len {
        return;
    }

    let mutation = state.rand_mut().next() % 5;
    match mutation {
        0 => {
            data[pos] = 0;
            data[pos + 1] = 0;
        }
        1 => {
            data[pos] = 0xFF;
            data[pos + 1] = 0xFF;
        }
        2 => {
            data[pos] = (len as u8).wrapping_add(50);
            data[pos + 1] = 0;
        }
        _ => {
            data[pos] = state.rand_mut().next() as u8;
            data[pos + 1] = state.rand_mut().next() as u8;
        }
    }
}

/// Mutate payload bytes
#[inline(always)]
fn mutate_payload_bytes<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 6 {
        return;
    }

    let count = ((state.rand_mut().next() % 6) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 6));
        data[pos] = state.rand_mut().next() as u8;
    }
}

/// Mutate multi-byte integers
#[inline(always)]
fn mutate_integers<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }

    let pos = 4 + (((state.rand_mut().next() as usize) % (len - 8)) & !3);
    if pos + 4 > len {
        return;
    }

    let interesting: &[[u8; 4]] = &[
        [0xFF, 0xFF, 0xFF, 0xFF], // -1 / max u32
        [0x00, 0x00, 0x00, 0x80], // min i32 (LE)
        [0xFF, 0xFF, 0xFF, 0x7F], // max i32 (LE)
        [0x00, 0x00, 0x00, 0x00], // zero
        [0x01, 0x00, 0x00, 0x00], // one
        [0x80, 0x00, 0x00, 0x00], // min i32 (BE)
        [0x7F, 0xFF, 0xFF, 0xFF], // max i32 (BE)
    ];

    let val = interesting[(state.rand_mut().next() as usize) % interesting.len()];
    data[pos..pos + 4].copy_from_slice(&val);
}

/// Mutate floating point values
#[inline(always)]
fn mutate_floats<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }

    let pos = 4 + (((state.rand_mut().next() as usize) % (len - 8)) & !3);
    if pos + 4 > len {
        return;
    }

    let mutation = state.rand_mut().next() % 6;
    let val: f32 = match mutation {
        0 => f32::NAN,
        1 => f32::INFINITY,
        2 => f32::NEG_INFINITY,
        3 => 0.0,
        4 => -0.0,
        _ => f32::from_bits(state.rand_mut().next() as u32),
    };

    data[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
}

/// Inject boundary test values
#[inline(always)]
fn inject_boundary_values<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];

    for _ in 0..count {
        let pos = (state.rand_mut().next() as usize) % len;
        data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
    }
}

/// Corrupt framing (end bytes, etc.)
#[inline(always)]
fn corrupt_framing<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    let corruption = state.rand_mut().next() % 4;
    match corruption {
        0 => data[len - 1] = state.rand_mut().next() as u8,
        1 => data[len - 2] = state.rand_mut().next() as u8,
        2 => {
            data[len - 1] = 0x00;
            data[len - 2] = 0x00;
        }
        _ => {
            // Inject fake sync in middle
            if len > 8 {
                let pos = 4 + ((state.rand_mut().next() as usize) % (len - 8));
                data[pos] = data[0];
                data[pos + 1] = data[1];
            }
        }
    }
}

/// Multiple random mutations
#[inline(always)]
fn havoc_bytes<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len == 0 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 1) as usize;
    for _ in 0..iterations {
        let pos = (state.rand_mut().next() as usize) % len;
        let op = state.rand_mut().next() % 4;
        match op {
            0 => data[pos] = state.rand_mut().next() as u8,
            1 => data[pos] ^= 1 << (state.rand_mut().next() % 8),
            2 => data[pos] = data[pos].wrapping_add(1),
            _ => data[pos] = data[pos].wrapping_sub(1),
        }
    }
}

// ============================================================================
// Protocol-Specific Fixers
// ============================================================================

/// Fix Zodiac packet
#[inline(always)]
pub fn fix_zodiac(data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Sync: 0xFF 0x81
    data[0] = 0xFF;
    data[1] = 0x81;

    // Simple XOR checksum over data
    let mut checksum: u16 = 0;
    for i in 0..len - 2 {
        checksum = checksum.wrapping_add(data[i] as u16);
    }
    data[len - 2] = ((checksum >> 8) & 0xFF) as u8;
    data[len - 1] = (checksum & 0xFF) as u8;
}

/// Fix Superstar2 packet
#[inline(always)]
pub fn fix_superstar2(data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Sync: 0xF1 0xD9
    data[0] = 0xF1;
    data[1] = 0xD9;

    // Checksum
    let mut checksum: u8 = 0;
    for i in 2..len - 1 {
        checksum ^= data[i];
    }
    data[len - 1] = checksum;
}

/// Fix NavCom packet
#[inline(always)]
pub fn fix_navcom(data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Sync: 0x02 0x7D
    data[0] = 0x02;
    data[1] = 0x7D;
}

/// Fix Oncore packet
#[inline(always)]
pub fn fix_oncore(data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Sync: @@ (0x40 0x40)
    data[0] = 0x40;
    data[1] = 0x40;

    // End: \r\n
    data[len - 2] = 0x0D;
    data[len - 1] = 0x0A;

    // Checksum (XOR of bytes 2 to len-3)
    let mut checksum: u8 = 0;
    for i in 2..len - 3 {
        checksum ^= data[i];
    }
    data[len - 3] = checksum;
}

/// Fix GeoStar packet
#[inline(always)]
pub fn fix_geostar(data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Sync: 0x87 0xB5
    data[0] = 0x87;
    data[1] = 0xB5;
}

/// Fix iTalk packet
#[inline(always)]
pub fn fix_italk(data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Sync: <! (0x3C 0x21)
    data[0] = 0x3C;
    data[1] = 0x21;

    // End: !> (0x21 0x3E)
    data[len - 2] = 0x21;
    data[len - 1] = 0x3E;
}

/// Fix Garmin binary packet
#[inline(always)]
pub fn fix_garmin(data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // DLE framing
    data[0] = 0x10;
    data[len - 2] = 0x10;
    data[len - 1] = 0x03;
}

/// Fix SPARTN packet
#[inline(always)]
pub fn fix_spartn(data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    // Preamble: 's' (0x73)
    data[0] = 0x73;

    // SPARTN has CRC-4, CRC-8, CRC-16, and CRC-32 depending on message
    // For simplicity, just ensure preamble
}

// ============================================================================
// Protocol-Specific Mutations
// ============================================================================

/// Mutate Zodiac packet
#[inline(always)]
pub fn mutate_zodiac<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // Zodiac sync: 0xFF 0x81
    data[0] = 0xFF;
    data[1] = 0x81;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_zodiac_message_id(state, data),
        1 => mutate_zodiac_payload(state, data),
        2 => mutate_zodiac_length(state, data),
        3 => inject_zodiac_nav_data(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }

    fix_zodiac(data);
}

/// Zodiac message IDs
const ZODIAC_MESSAGE_IDS: &[u16] = &[
    1000, 1002, 1003, 1005, 1007, 1011, 1012, 1013, // Navigation
    1100, 1102, 1105, 1108, // Satellite data
    1200, 1201, 1211, 1212, // Receiver status
    1300, 1310, // Time
];

#[inline(always)]
fn mutate_zodiac_message_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 6 {
        return;
    }
    let id = ZODIAC_MESSAGE_IDS[(state.rand_mut().next() as usize) % ZODIAC_MESSAGE_IDS.len()];
    data[2] = (id & 0xFF) as u8;
    data[3] = ((id >> 8) & 0xFF) as u8;
}

#[inline(always)]
fn mutate_zodiac_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn mutate_zodiac_length<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 6 {
        return;
    }
    let mutation = state.rand_mut().next() % 4;
    match mutation {
        0 => { data[4] = 0; data[5] = 0; }
        1 => { data[4] = 0xFF; data[5] = 0xFF; }
        _ => { data[4] = state.rand_mut().next() as u8; data[5] = state.rand_mut().next() as u8; }
    }
}

#[inline(always)]
fn inject_zodiac_nav_data<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 20 {
        return;
    }
    // Message 1000: Position/Status/Data
    data[2] = 0xE8; // 1000 & 0xFF
    data[3] = 0x03; // 1000 >> 8

    // Inject GPS week and TOW
    let week: u16 = state.rand_mut().next() as u16;
    let tow: u32 = state.rand_mut().next() as u32;
    data[6..8].copy_from_slice(&week.to_le_bytes());
    data[8..12].copy_from_slice(&tow.to_le_bytes());
}

/// Mutate iTalk packet
#[inline(always)]
pub fn mutate_italk<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // iTalk sync: <! (0x3C 0x21)
    data[0] = 0x3C;
    data[1] = 0x21;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_italk_command(state, data),
        1 => mutate_italk_payload(state, data),
        2 => inject_italk_nav_message(state, data),
        3 => mutate_length_bytes(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }

    fix_italk(data);
}

const ITALK_COMMANDS: &[u8] = &[
    0x01, // Position
    0x02, // Velocity
    0x03, // Time
    0x04, // Raw measurements
    0x05, // Navigation data
    0x10, // Satellite info
    0x20, // Ephemeris
    0x30, // Almanac
    0x40, // SBAS
    0x50, // Configuration
];

#[inline(always)]
fn mutate_italk_command<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 5 {
        return;
    }
    data[2] = if state.rand_mut().next() % 2 == 0 {
        ITALK_COMMANDS[(state.rand_mut().next() as usize) % ITALK_COMMANDS.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

#[inline(always)]
fn mutate_italk_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 6));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_italk_nav_message<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 30 {
        return;
    }
    data[2] = 0x01;
    // Just write random bytes for coordinates - faster than fp math
    for i in 4..20 {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Mutate Garmin binary packet
#[inline(always)]
pub fn mutate_garmin<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Garmin DLE framing: 0x10 ... 0x10 0x03
    data[0] = 0x10;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_garmin_packet_id(state, data),
        1 => mutate_garmin_payload(state, data),
        2 => inject_garmin_pvt(state, data),
        3 => mutate_garmin_dle_stuffing(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }

    fix_garmin(data);
}

const GARMIN_PACKET_IDS: &[u8] = &[
    0x06, // ACK
    0x15, // NAK
    0x33, // PVT Data
    0x34, // RMD Data
    0x35, // Date/Time
    0x37, // Satellite Data
    0x38, // Track Log
    0x63, // Position Record
    0x64, // Track Data
    0x65, // Lap Data
    0xFE, // Protocol Array
    0xFF, // Product Request
];

#[inline(always)]
fn mutate_garmin_packet_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 3 {
        return;
    }
    data[1] = if state.rand_mut().next() % 2 == 0 {
        GARMIN_PACKET_IDS[(state.rand_mut().next() as usize) % GARMIN_PACKET_IDS.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

#[inline(always)]
fn mutate_garmin_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 6 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 3 + ((state.rand_mut().next() as usize) % (len - 5));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_garmin_pvt<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 40 {
        return;
    }
    // PVT Data packet
    data[1] = 0x33;
    data[2] = 0x20; // Size = 32 bytes

    // Position data (semi-circles to degrees)
    let lat: i32 = state.rand_mut().next() as i32;
    let lon: i32 = state.rand_mut().next() as i32;
    data[3..7].copy_from_slice(&lat.to_le_bytes());
    data[7..11].copy_from_slice(&lon.to_le_bytes());
}

#[inline(always)]
fn mutate_garmin_dle_stuffing<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 6 {
        return;
    }
    // Inject DLE (0x10) in payload to test DLE stuffing
    let count = ((state.rand_mut().next() % 3) + 1) as usize;
    for _ in 0..count {
        let pos = 3 + ((state.rand_mut().next() as usize) % (len - 5));
        data[pos] = 0x10;
    }
}

/// Mutate NavCom packet
#[inline(always)]
pub fn mutate_navcom<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // NavCom sync: 0x02 0x7D
    data[0] = 0x02;
    data[1] = 0x7D;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_navcom_message_id(state, data),
        1 => mutate_navcom_payload(state, data),
        2 => inject_navcom_position(state, data),
        3 => mutate_length_bytes(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }

    fix_navcom(data);
}

const NAVCOM_MESSAGE_IDS: &[u8] = &[
    0x20, // Position/Velocity/Time
    0x21, // Raw measurements
    0x22, // Satellite visibility
    0x23, // Ephemeris
    0x24, // Ionospheric/UTC
    0x25, // Almanac
    0x30, // Receiver status
    0x31, // Configuration
];

#[inline(always)]
fn mutate_navcom_message_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }
    data[2] = if state.rand_mut().next() % 2 == 0 {
        NAVCOM_MESSAGE_IDS[(state.rand_mut().next() as usize) % NAVCOM_MESSAGE_IDS.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

#[inline(always)]
fn mutate_navcom_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 6));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_navcom_position<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 30 {
        return;
    }
    data[2] = 0x20;
    // Random bytes for ECEF coordinates - faster than fp math
    for i in 4..28 {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Mutate Superstar2 packet
#[inline(always)]
pub fn mutate_superstar2<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Superstar2 sync: 0xF1 0xD9
    data[0] = 0xF1;
    data[1] = 0xD9;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_superstar2_message(state, data),
        1 => mutate_superstar2_payload(state, data),
        2 => inject_superstar2_nav(state, data),
        3 => mutate_length_bytes(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }

    fix_superstar2(data);
}

const SUPERSTAR2_MESSAGES: &[u8] = &[
    0x01, // Position
    0x02, // Velocity
    0x03, // Time
    0x04, // Satellites
    0x05, // Raw data
    0x10, // Ephemeris
    0x11, // Almanac
    0x20, // Configuration
    0x21, // Port config
    0x30, // Status
];

#[inline(always)]
fn mutate_superstar2_message<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }
    data[2] = if state.rand_mut().next() % 2 == 0 {
        SUPERSTAR2_MESSAGES[(state.rand_mut().next() as usize) % SUPERSTAR2_MESSAGES.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

#[inline(always)]
fn mutate_superstar2_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 6));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_superstar2_nav<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 40 {
        return;
    }
    data[2] = 0x01;
    // Random bytes for coordinates
    for i in 4..20 {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Mutate Oncore packet
#[inline(always)]
pub fn mutate_oncore<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // Oncore sync: @@ (0x40 0x40)
    data[0] = 0x40;
    data[1] = 0x40;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_oncore_command(state, data),
        1 => mutate_oncore_payload(state, data),
        2 => inject_oncore_position(state, data),
        3 => mutate_payload_bytes(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }

    fix_oncore(data);
}

const ONCORE_COMMANDS: &[&[u8]] = &[
    b"Aa", // Time RAIM setup
    b"Ab", // GPS time mode
    b"Ac", // Datum select
    b"Ad", // Position control
    b"Ae", // Self-test
    b"Af", // Altitude/filter
    b"Ag", // Height
    b"Ba", // Position/Status
    b"Bb", // Visible satellites
    b"Ea", // Time and position
    b"En", // Time RAIM
    b"Ga", // Almanac data
];

#[inline(always)]
fn mutate_oncore_command<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }
    let cmd = ONCORE_COMMANDS[(state.rand_mut().next() as usize) % ONCORE_COMMANDS.len()];
    data[2] = cmd[0];
    data[3] = cmd[1];
}

#[inline(always)]
fn mutate_oncore_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 10 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 8));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_oncore_position<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 30 {
        return;
    }
    data[2] = b'E';
    data[3] = b'a';

    // Position in mas (milli-arc-seconds)
    let lat: i32 = state.rand_mut().next() as i32;
    let lon: i32 = state.rand_mut().next() as i32;
    data[4..8].copy_from_slice(&lat.to_be_bytes());
    data[8..12].copy_from_slice(&lon.to_be_bytes());
}

/// Mutate GeoStar packet
#[inline(always)]
pub fn mutate_geostar<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // GeoStar sync: 0x87 0xB5
    data[0] = 0x87;
    data[1] = 0xB5;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_geostar_message(state, data),
        1 => mutate_geostar_payload(state, data),
        2 => inject_geostar_nav(state, data),
        3 => mutate_length_bytes(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }

    fix_geostar(data);
}

const GEOSTAR_MESSAGES: &[u8] = &[
    0x01, // Position
    0x02, // Velocity
    0x03, // Time
    0x04, // DOP
    0x05, // Satellite info
    0x10, // Raw measurements
    0x20, // Navigation message
    0x30, // System status
    0x40, // Receiver config
];

#[inline(always)]
fn mutate_geostar_message<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }
    data[2] = if state.rand_mut().next() % 2 == 0 {
        GEOSTAR_MESSAGES[(state.rand_mut().next() as usize) % GEOSTAR_MESSAGES.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

#[inline(always)]
fn mutate_geostar_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 6));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_geostar_nav<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 40 {
        return;
    }
    data[2] = 0x01;
    // Random bytes for ECEF
    for i in 4..20 {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Mutate SPARTN packet
#[inline(always)]
pub fn mutate_spartn<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // SPARTN preamble: 's' (0x73)
    data[0] = 0x73;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_spartn_header(state, data),
        1 => mutate_spartn_payload(state, data),
        2 => inject_spartn_message(state, data),
        3 => mutate_length_bytes(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }

    fix_spartn(data);
}

const SPARTN_MESSAGE_TYPES: &[u8] = &[
    0, // OCB (Orbit, Clock, Bias)
    1, // HPAC (High-Precision Atmosphere Correction)
    2, // GAD (Geographic Area Definition)
    3, // BPAC (Basic-Precision Atmosphere Correction)
    4, // EAS (Encryption & Authentication Support)
];

#[inline(always)]
fn mutate_spartn_header<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }
    // Message type (4 bits) + payload length
    let msg_type = SPARTN_MESSAGE_TYPES[(state.rand_mut().next() as usize) % SPARTN_MESSAGE_TYPES.len()];
    data[1] = (msg_type << 4) | (state.rand_mut().next() as u8 & 0x0F);
}

#[inline(always)]
fn mutate_spartn_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 6 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 5));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_spartn_message<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 20 {
        return;
    }
    // OCB message
    data[1] = 0x00; // Type 0

    // GNSS ID
    data[2] = (state.rand_mut().next() % 4) as u8;

    // IOD set ID
    data[3] = state.rand_mut().next() as u8;

    // Satellite count
    data[4] = (state.rand_mut().next() % 32) as u8;
}

/// Mutate NMEA2000 (CAN-based) packet
#[inline(always)]
pub fn mutate_nmea2000<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 12 {
        return;
    }

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_nmea2000_pgn(state, data),
        1 => mutate_nmea2000_payload(state, data),
        2 => inject_nmea2000_position(state, data),
        3 => inject_nmea2000_speed(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }
}

/// Common NMEA2000 PGNs (Parameter Group Numbers)
const NMEA2000_PGNS: &[u32] = &[
    126992, // System Time
    127250, // Vessel Heading
    127251, // Rate of Turn
    128259, // Speed (Water)
    128267, // Water Depth
    129025, // Position Rapid Update
    129026, // COG & SOG Rapid Update
    129029, // GNSS Position Data
    129033, // Time & Date
    129038, // AIS Class A Position Report
    129039, // AIS Class B Position Report
    129540, // GNSS Satellites in View
];

#[inline(always)]
fn mutate_nmea2000_pgn<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 8 {
        return;
    }
    let pgn = NMEA2000_PGNS[(state.rand_mut().next() as usize) % NMEA2000_PGNS.len()];
    // CAN ID format: priority (3) + reserved (1) + DP (1) + PF (8) + PS (8) + SA (8)
    // PGN is in PF and PS fields
    data[0] = ((pgn >> 16) & 0xFF) as u8;
    data[1] = ((pgn >> 8) & 0xFF) as u8;
    data[2] = (pgn & 0xFF) as u8;
}

#[inline(always)]
fn mutate_nmea2000_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 5));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_nmea2000_position<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 20 {
        return;
    }
    // PGN 129029: GNSS Position Data
    data[0] = 0x01; // PGN high byte
    data[1] = 0xF8; // PGN mid byte
    data[2] = 0x05; // PGN low byte

    // Latitude/Longitude as scaled integers (1e-7 degrees)
    let lat: i32 = (state.rand_mut().next() as i32) % 900000000;
    let lon: i32 = (state.rand_mut().next() as i32) % 1800000000;
    data[4..8].copy_from_slice(&lat.to_le_bytes());
    data[8..12].copy_from_slice(&lon.to_le_bytes());
}

#[inline(always)]
fn inject_nmea2000_speed<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 12 {
        return;
    }
    // PGN 129026: COG & SOG
    data[0] = 0x01;
    data[1] = 0xF8;
    data[2] = 0x02;

    // SOG (Speed Over Ground) in 0.01 m/s
    let sog: u16 = (state.rand_mut().next() % 10000) as u16;
    data[4..6].copy_from_slice(&sog.to_le_bytes());

    // COG (Course Over Ground) in 0.0001 radians
    let cog: u16 = (state.rand_mut().next() % 62832) as u16;
    data[6..8].copy_from_slice(&cog.to_le_bytes());
}

/// Mutate InertialSense packet (UBX-like format)
#[inline(always)]
pub fn mutate_inertialsense<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // InertialSense uses UBX-like format but with different sync bytes
    // Common sync: 0xFF 0x01
    data[0] = 0xFF;
    data[1] = 0x01;

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => mutate_inertialsense_id(state, data),
        1 => mutate_inertialsense_payload(state, data),
        2 => inject_inertialsense_imu(state, data),
        3 => inject_inertialsense_ins(state, data),
        4 => inject_boundary_values(state, data),
        _ => havoc_bytes(state, data),
    }
}

const INERTIALSENSE_IDS: &[u8] = &[
    0x01, // DID_DEV_INFO
    0x02, // DID_SYS_CMD
    0x03, // DID_FLASH_CONFIG
    0x04, // DID_INS_1
    0x05, // DID_INS_2
    0x06, // DID_GPS1_POS
    0x07, // DID_GPS1_VEL
    0x08, // DID_IMU
    0x09, // DID_MAGNETOMETER
    0x0A, // DID_BAROMETER
    0x10, // DID_INS_3
    0x20, // DID_GPS2_POS
];

#[inline(always)]
fn mutate_inertialsense_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }
    data[2] = if state.rand_mut().next() % 2 == 0 {
        INERTIALSENSE_IDS[(state.rand_mut().next() as usize) % INERTIALSENSE_IDS.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

#[inline(always)]
fn mutate_inertialsense_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 8 {
        return;
    }
    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 6));
        data[pos] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_inertialsense_imu<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 40 {
        return;
    }
    data[2] = 0x08;
    // Random bytes for accelerometer and gyroscope data
    for i in 4..28 {
        data[i] = state.rand_mut().next() as u8;
    }
}

#[inline(always)]
fn inject_inertialsense_ins<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 60 {
        return;
    }
    data[2] = 0x04;
    // Random bytes for quaternion and position
    for i in 4..36 {
        data[i] = state.rand_mut().next() as u8;
    }
}
