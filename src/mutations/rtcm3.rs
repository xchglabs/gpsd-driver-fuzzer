//! RTCM 3.x Protocol mutations
//!
//! RTCM3 format:
//! - Preamble: 0xD3
//! - Reserved: 6 bits (should be 0)
//! - Length: 10 bits (message length, 0-1023)
//! - Message: variable (0-1023 bytes)
//! - CRC: 24 bits (CRC-24Q)

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;
use super::checksums;

/// RTCM3 message types
const RTCM3_MESSAGE_TYPES: &[u16] = &[
    // GPS
    1001, 1002, 1003, 1004, // GPS RTK Observables
    1005, 1006,             // Station Coordinates
    1007, 1008,             // Antenna Descriptor
    1009, 1010, 1011, 1012, // GLONASS RTK Observables
    1013,                   // System Parameters
    1019, 1020,             // GPS/GLONASS Ephemeris

    // MSM (Multiple Signal Messages)
    1071, 1072, 1073, 1074, 1075, 1076, 1077, // GPS MSM
    1081, 1082, 1083, 1084, 1085, 1086, 1087, // GLONASS MSM
    1091, 1092, 1093, 1094, 1095, 1096, 1097, // Galileo MSM
    1101, 1102, 1103, 1104, 1105, 1106, 1107, // SBAS MSM
    1111, 1112, 1113, 1114, 1115, 1116, 1117, // QZSS MSM
    1121, 1122, 1123, 1124, 1125, 1126, 1127, // BeiDou MSM

    // Other
    1029, // Unicode Text String
    1030, 1031, // GPS Network RTK Residual
    1032, // Physical Reference Station Position
    1033, // Receiver and Antenna Descriptors
    1230, // GLONASS Code-Phase Biases
];

/// Mutate RTCM3 packet
#[inline(always)]
pub fn mutate_rtcm3<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Ensure preamble
    data[0] = 0xD3;

    let mutation = state.rand_mut().next() % 12;

    match mutation {
        0 => mutate_message_type(state, data),
        1 => mutate_length_field(state, data),
        2 => mutate_reserved_bits(state, data),
        3 => mutate_payload(state, data),
        4 => inject_station_coords(state, data),
        5 => inject_msm_header(state, data),
        6 => inject_antenna_desc(state, data),
        7 => corrupt_preamble(state, data),
        8 => mutate_df_fields(state, data),
        9 => mutate_boundary_values(state, data),
        10 => havoc_rtcm3(state, data),
        _ => inject_ephemeris_fields(state, data),
    }

    // Fix length and CRC
    checksums::fix_rtcm3_length_and_crc(data);
}

/// Mutate message type (12 bits at start of message)
#[inline(always)]
fn mutate_message_type<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 5 {
        return;
    }

    let msg_type = if state.rand_mut().next() % 2 == 0 {
        // Valid message type
        RTCM3_MESSAGE_TYPES[(state.rand_mut().next() as usize) % RTCM3_MESSAGE_TYPES.len()]
    } else {
        // Random/reserved message type
        (state.rand_mut().next() % 4096) as u16
    };

    // Message type is in first 12 bits of message body (after 3-byte header)
    if data.len() >= 5 {
        data[3] = ((msg_type >> 4) & 0xFF) as u8;
        data[4] = ((msg_type << 4) & 0xF0) as u8 | (data[4] & 0x0F);
    }
}

/// Mutate length field (10 bits)
#[inline(always)]
fn mutate_length_field<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 3 {
        return;
    }

    let mutation = state.rand_mut().next() % 5;
    let new_len: u16 = match mutation {
        0 => 0,                                    // Zero
        1 => 1023,                                 // Max valid
        2 => 1024,                                 // Just over max (invalid)
        3 => (data.len() as u16).saturating_add(100), // Larger than actual
        _ => (state.rand_mut().next() % 1024) as u16, // Random valid
    };

    // Length is in bits [6:15] across bytes 1-2
    data[1] = (data[1] & 0xFC) | ((new_len >> 8) & 0x03) as u8;
    data[2] = (new_len & 0xFF) as u8;
}

/// Mutate reserved bits (should be 0)
#[inline(always)]
fn mutate_reserved_bits<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 2 {
        return;
    }

    // Reserved bits are in byte 1, bits [0:5]
    let reserved = (state.rand_mut().next() & 0x3F) as u8;
    data[1] = (data[1] & 0x03) | (reserved << 2);
}

/// Mutate payload bytes
#[inline(always)]
fn mutate_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 9 { // header(3) + min_msg(1) + crc(3)
        return;
    }

    let payload_start = 3;
    let payload_end = len.saturating_sub(3);

    if payload_end <= payload_start {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = payload_start + ((state.rand_mut().next() as usize) % (payload_end - payload_start));
        data[pos] = state.rand_mut().next() as u8;
    }
}

/// Inject station coordinates message (1005/1006)
#[inline(always)]
fn inject_station_coords<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 25 {
        return;
    }

    // Message 1005: Stationary RTK Reference Station ARP
    let msg_type: u16 = if state.rand_mut().next() % 2 == 0 { 1005 } else { 1006 };
    data[3] = ((msg_type >> 4) & 0xFF) as u8;
    data[4] = ((msg_type << 4) & 0xF0) as u8;

    // Station ID (12 bits)
    let station_id: u16 = (state.rand_mut().next() % 4096) as u16;
    data[4] |= ((station_id >> 8) & 0x0F) as u8;
    data[5] = (station_id & 0xFF) as u8;

    // ECEF X coordinate (38 bits, scaled)
    if len > 15 {
        let x: i64 = if state.rand_mut().next() % 3 == 0 {
            i64::MAX >> 26 // Max valid
        } else {
            (state.rand_mut().next() as i64) & 0x3FFFFFFFFF
        };
        // Write high bytes
        for i in 0..5 {
            data[6 + i] = ((x >> (32 - i * 8)) & 0xFF) as u8;
        }
    }
}

/// Inject MSM header
#[inline(always)]
fn inject_msm_header<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 20 {
        return;
    }

    // MSM4 message (compact, full pseudorange and phase)
    let msm_types: &[u16] = &[1074, 1084, 1094, 1104, 1114, 1124];
    let msg_type = msm_types[(state.rand_mut().next() as usize) % msm_types.len()];
    data[3] = ((msg_type >> 4) & 0xFF) as u8;
    data[4] = ((msg_type << 4) & 0xF0) as u8;

    // Station ID
    let station_id: u16 = (state.rand_mut().next() % 4096) as u16;
    data[4] |= ((station_id >> 8) & 0x0F) as u8;
    data[5] = (station_id & 0xFF) as u8;

    // GNSS Epoch Time (30 bits for GPS, ms of week)
    if len > 10 {
        let epoch: u32 = (state.rand_mut().next() % 604800000) as u32; // 0 to 604799999 ms
        data[6] = ((epoch >> 22) & 0xFF) as u8;
        data[7] = ((epoch >> 14) & 0xFF) as u8;
        data[8] = ((epoch >> 6) & 0xFF) as u8;
        data[9] = ((epoch << 2) & 0xFC) as u8;
    }

    // Satellite mask (64 bits for GPS)
    if len > 18 {
        // Random satellite mask
        for i in 0..8 {
            data[10 + i] = state.rand_mut().next() as u8;
        }
    }
}

/// Inject antenna descriptor (1007/1008)
#[inline(always)]
fn inject_antenna_desc<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 15 {
        return;
    }

    let msg_type: u16 = if state.rand_mut().next() % 2 == 0 { 1007 } else { 1008 };
    data[3] = ((msg_type >> 4) & 0xFF) as u8;
    data[4] = ((msg_type << 4) & 0xF0) as u8;

    // Station ID
    data[4] |= ((state.rand_mut().next() >> 8) & 0x0F) as u8;
    data[5] = state.rand_mut().next() as u8;

    // Descriptor counter (8 bits) - controls string length
    let desc_len = if state.rand_mut().next() % 3 == 0 {
        255 // Max, might cause overflow
    } else {
        (state.rand_mut().next() % 32) as u8
    };
    data[6] = desc_len;

    // Fill descriptor with random chars
    for i in 7..len.min(7 + desc_len as usize).min(len - 3) {
        data[i] = b'A' + ((state.rand_mut().next() % 26) as u8);
    }
}

/// Corrupt preamble
#[inline(always)]
fn corrupt_preamble<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.is_empty() {
        return;
    }

    let corruption = state.rand_mut().next() % 3;
    match corruption {
        0 => data[0] = 0xD2, // Off by one
        1 => data[0] = 0xD4, // Off by one other way
        _ => data[0] = state.rand_mut().next() as u8,
    }
}

/// Mutate DF (Data Field) values
#[inline(always)]
fn mutate_df_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // RTCM uses many bit-packed fields
    // Mutate at random bit boundaries
    let pos = 3 + ((state.rand_mut().next() as usize) % (len - 6));
    let bit_pos = (state.rand_mut().next() % 8) as u8;

    // Flip bit
    data[pos] ^= 1 << bit_pos;

    // Also mutate adjacent byte for multi-byte field effect
    if pos + 1 < len - 3 {
        data[pos + 1] = state.rand_mut().next() as u8;
    }
}

/// Inject boundary test values
#[inline(always)]
fn mutate_boundary_values<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 6 {
        return;
    }

    let pos = 3 + ((state.rand_mut().next() as usize) % (len - 6));

    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
    data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
}

/// AFL-style havoc mutation on RTCM3 packet
#[inline(always)]
fn havoc_rtcm3<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len <= 6 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 2) as usize;
    for _ in 0..iterations {
        let op = state.rand_mut().next() % 8;
        match op {
            0 => mutate_message_type(state, data),
            1 => mutate_payload(state, data),
            2 => mutate_reserved_bits(state, data),
            3 => mutate_df_fields(state, data),
            4 => {
                let pos = 3 + ((state.rand_mut().next() as usize) % (len - 6));
                data[pos] = state.rand_mut().next() as u8;
            }
            5 => {
                let pos = 3 + ((state.rand_mut().next() as usize) % (len - 6));
                data[pos] ^= 1 << (state.rand_mut().next() % 8);
            }
            6 => {
                let pos = 3 + ((state.rand_mut().next() as usize) % (len - 6));
                data[pos] = data[pos].wrapping_add(((state.rand_mut().next() % 254) + 1) as u8);
            }
            _ => {
                let pos = 3 + ((state.rand_mut().next() as usize) % (len - 6));
                let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
                data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
            }
        }
    }
}

/// Inject GPS/GLONASS ephemeris fields (message types 1019/1020)
#[inline(always)]
fn inject_ephemeris_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 30 {
        return;
    }

    // Pick GPS (1019) or GLONASS (1020) ephemeris
    let msg_type: u16 = if state.rand_mut().next() % 2 == 0 { 1019 } else { 1020 };
    data[3] = ((msg_type >> 4) & 0xFF) as u8;
    data[4] = ((msg_type << 4) & 0xF0) as u8 | (data[4] & 0x0F);

    // Satellite ID (6 bits after message type)
    let sv: u8 = if state.rand_mut().next() % 3 == 0 {
        (state.rand_mut().next() % 64) as u8 // potentially invalid
    } else {
        ((state.rand_mut().next() % 32) + 1) as u8 // valid GPS PRN 1-32
    };
    data[4] = (data[4] & 0xF0) | ((sv >> 2) & 0x0F);
    if len > 5 {
        data[5] = (sv << 6) | (state.rand_mut().next() as u8 & 0x3F);
    }

    // Fill remaining ephemeris fields with random data
    let end = len.saturating_sub(3).min(30);
    for i in 6..end {
        data[i] = state.rand_mut().next() as u8;
    }
}
