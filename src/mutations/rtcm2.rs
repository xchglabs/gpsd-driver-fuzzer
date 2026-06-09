//! RTCM 2.x Protocol mutations
//!
//! RTCM2 uses a complex bit-stuffed format with parity words.

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;

/// RTCM2 message types
const RTCM2_MESSAGE_TYPES: &[u8] = &[
    1,  // Differential GPS Corrections
    2,  // Delta Differential GPS Corrections
    3,  // GPS Reference Station Parameters
    5,  // GPS Constellation Health
    6,  // GPS Null Frame
    7,  // DGPS Radiobeacon Almanac
    9,  // GPS Partial Correction Set
    16, // GPS Special Message
    18, // RTK Uncorrected Carrier Phases
    19, // RTK Uncorrected Pseudoranges
];

/// Mutate RTCM2 packet
#[inline(always)]
pub fn mutate_rtcm2<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    let mutation = state.rand_mut().next() % 7;

    match mutation {
        0 => mutate_message_type(state, data),
        1 => mutate_preamble(state, data),
        2 => mutate_station_id(state, data),
        3 => mutate_word_data(state, data),
        4 => corrupt_parity(state, data),
        5 => mutate_random_bits(state, data),
        _ => havoc_rtcm2(state, data),
    }
}

/// Mutate message type
#[inline(always)]
fn mutate_message_type<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    let msg_type = if state.rand_mut().next() % 2 == 0 {
        RTCM2_MESSAGE_TYPES[(state.rand_mut().next() as usize) % RTCM2_MESSAGE_TYPES.len()]
    } else {
        (state.rand_mut().next() % 64) as u8
    };

    // Message type is in bits 8-13 of first word (after preamble)
    data[1] = (data[1] & 0xC0) | (msg_type & 0x3F);
}

/// Mutate preamble (0x66 0x66 pattern)
#[inline(always)]
fn mutate_preamble<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 2 {
        return;
    }

    if state.rand_mut().next() % 3 == 0 {
        // Corrupt preamble
        data[0] = state.rand_mut().next() as u8;
    } else {
        // Ensure valid preamble
        data[0] = 0x66;
        data[1] = 0x66;
    }
}

/// Mutate station ID
#[inline(always)]
fn mutate_station_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    let station_id: u16 = (state.rand_mut().next() % 1024) as u16;
    // Station ID is 10 bits
    data[2] = ((station_id >> 2) & 0xFF) as u8;
    data[3] = (data[3] & 0x3F) | ((station_id << 6) as u8);
}

/// Mutate word data
#[inline(always)]
fn mutate_word_data<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // RTCM2 uses 30-bit words
    let word_start = ((state.rand_mut().next() as usize) % (len / 4)) * 4;
    if word_start + 4 <= len {
        for i in 0..4 {
            data[word_start + i] = state.rand_mut().next() as u8;
        }
    }
}

/// Corrupt parity bits
#[inline(always)]
fn corrupt_parity<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    // Parity is in last 6 bits of each 30-bit word
    let word_idx = (state.rand_mut().next() as usize) % (len / 4);
    let byte_idx = word_idx * 4 + 3;

    if byte_idx < len {
        data[byte_idx] ^= (state.rand_mut().next() & 0x3F) as u8;
    }
}

/// Mutate random bits
#[inline(always)]
fn mutate_random_bits<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len == 0 {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = (state.rand_mut().next() as usize) % len;
        let bit = (state.rand_mut().next() % 8) as u8;
        data[pos] ^= 1 << bit;
    }
}

/// AFL-style havoc mutation on RTCM2 packet
#[inline(always)]
fn havoc_rtcm2<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 2) as usize;
    for _ in 0..iterations {
        let op = state.rand_mut().next() % 8;
        match op {
            0 => mutate_message_type(state, data),
            1 => mutate_station_id(state, data),
            2 => mutate_word_data(state, data),
            3 => corrupt_parity(state, data),
            4 => {
                let pos = (state.rand_mut().next() as usize) % len;
                data[pos] = state.rand_mut().next() as u8;
            }
            5 => {
                let pos = (state.rand_mut().next() as usize) % len;
                data[pos] ^= 1 << (state.rand_mut().next() % 8);
            }
            6 => {
                let pos = (state.rand_mut().next() as usize) % len;
                data[pos] = data[pos].wrapping_add(((state.rand_mut().next() % 254) + 1) as u8);
            }
            _ => {
                let pos = (state.rand_mut().next() as usize) % len;
                let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
                data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
            }
        }
    }
}
