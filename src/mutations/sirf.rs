//! SiRF Binary Protocol mutations
//!
//! SiRF format:
//! - Start: 0xA0 0xA1
//! - Length: 2 bytes (big-endian, payload length)
//! - Payload: variable
//! - Checksum: 2 bytes (15-bit sum, big-endian)
//! - End: 0xB0 0xB3

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;
use super::checksums;

/// SiRF message IDs
const SIRF_MESSAGE_IDS: &[u8] = &[
    0x02, // Measure Navigation Data Out
    0x04, // Measured Tracker Data Out
    0x06, // Software Version String
    0x07, // Clock Status Data
    0x08, // 50 BPS Data
    0x09, // CPU Throughput
    0x0B, // Command Acknowledgment
    0x0C, // Command NAcknowledgment
    0x0D, // Visible List
    0x0E, // Almanac Data
    0x0F, // Ephemeris Data
    0x12, // OK To Send
    0x1B, // DGPS Status
    0x29, // Geodetic Navigation Data
    0x32, // SBAS Parameters
    0x34, // PPS Time
    0x38, // Test Mode 3/4/5
    0x41, // Navigation Library Measurement Data
    0x46, // Navigation Library DGPS Data
    0x5C, // CW Controller Output
    0xFF, // Development Data
];

/// Mutate SiRF packet
#[inline(always)]
pub fn mutate_sirf<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Ensure sync bytes
    data[0] = 0xA0;
    data[1] = 0xA1;

    let mutation = state.rand_mut().next() % 9;

    match mutation {
        0 => mutate_message_id(state, data),
        1 => mutate_length_field(state, data),
        2 => mutate_payload(state, data),
        3 => inject_nav_data(state, data),
        4 => inject_ephemeris(state, data),
        5 => corrupt_framing(state, data),
        6 => mutate_payload_integers(state, data),
        7 => mutate_boundary_values(state, data),
        _ => havoc_sirf(state, data),
    }

    // Fix checksum and end bytes
    fix_sirf_packet(data);
}

/// Fix SiRF packet structure
#[inline(always)]
fn fix_sirf_packet(data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Ensure sync bytes
    data[0] = 0xA0;
    data[1] = 0xA1;

    // Calculate and set payload length
    let payload_len = len.saturating_sub(8); // Total - sync(2) - len(2) - checksum(2) - end(2)
    if payload_len > 0xFFFF {
        return;
    }

    // Big-endian length
    data[2] = ((payload_len >> 8) & 0xFF) as u8;
    data[3] = (payload_len & 0xFF) as u8;

    // Ensure end bytes
    data[len - 2] = 0xB0;
    data[len - 1] = 0xB3;

    // Calculate checksum
    if payload_len > 0 {
        let checksum = checksums::sirf_checksum(&data[4..4 + payload_len]);
        data[4 + payload_len] = ((checksum >> 8) & 0xFF) as u8;
        data[4 + payload_len + 1] = (checksum & 0xFF) as u8;
    }
}

/// Mutate message ID (first byte of payload)
#[inline(always)]
fn mutate_message_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 5 {
        return;
    }

    if state.rand_mut().next() % 2 == 0 {
        // Valid message ID
        data[4] = SIRF_MESSAGE_IDS[(state.rand_mut().next() as usize) % SIRF_MESSAGE_IDS.len()];
    } else {
        // Random/invalid ID
        data[4] = state.rand_mut().next() as u8;
    }
}

/// Corrupt length field
#[inline(always)]
fn mutate_length_field<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    let mutation = state.rand_mut().next() % 5;
    match mutation {
        0 => {
            // Zero length
            data[2] = 0;
            data[3] = 0;
        }
        1 => {
            // Max length
            data[2] = 0xFF;
            data[3] = 0xFF;
        }
        2 => {
            // Very large
            data[2] = 0x7F;
            data[3] = 0xFF;
        }
        3 => {
            // One byte
            data[2] = 0;
            data[3] = 1;
        }
        _ => {
            // Random
            data[2] = state.rand_mut().next() as u8;
            data[3] = state.rand_mut().next() as u8;
        }
    }
}

/// Mutate payload bytes
#[inline(always)]
fn mutate_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 12 {
        return;
    }

    let payload_start = 4;
    let payload_end = len.saturating_sub(4);

    if payload_end <= payload_start {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = payload_start + ((state.rand_mut().next() as usize) % (payload_end - payload_start));
        data[pos] = state.rand_mut().next() as u8;
    }
}

/// Inject navigation data (MID 0x02)
#[inline(always)]
fn inject_nav_data<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 50 {
        return;
    }

    // Set MID for Measure Navigation Data Out
    data[4] = 0x02;

    // X position (4 bytes at offset 1)
    if len > 9 {
        let x: i32 = if state.rand_mut().next() % 3 == 0 {
            i32::MAX
        } else {
            state.rand_mut().next() as i32
        };
        data[5..9].copy_from_slice(&x.to_be_bytes());
    }

    // Y position (4 bytes at offset 5)
    if len > 13 {
        let y: i32 = if state.rand_mut().next() % 3 == 0 {
            i32::MIN
        } else {
            state.rand_mut().next() as i32
        };
        data[9..13].copy_from_slice(&y.to_be_bytes());
    }

    // Z position (4 bytes at offset 9)
    if len > 17 {
        let z: i32 = state.rand_mut().next() as i32;
        data[13..17].copy_from_slice(&z.to_be_bytes());
    }
}

/// Inject ephemeris data (MID 0x0F)
#[inline(always)]
fn inject_ephemeris<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 100 {
        return;
    }

    // Set MID for Ephemeris Data
    data[4] = 0x0F;

    // SV ID (should be 1-32 for GPS)
    data[5] = if state.rand_mut().next() % 3 == 0 {
        // Invalid SV ID
        (state.rand_mut().next() % 200 + 33) as u8
    } else {
        // Valid SV ID
        ((state.rand_mut().next() % 32) + 1) as u8
    };

    // GPS week
    if len > 8 {
        let week: u16 = state.rand_mut().next() as u16;
        data[6..8].copy_from_slice(&week.to_be_bytes());
    }
}

/// Corrupt framing bytes
#[inline(always)]
fn corrupt_framing<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    let corruption = state.rand_mut().next() % 4;
    match corruption {
        0 => {
            // Wrong start
            data[0] = 0xA1;
            data[1] = 0xA0;
        }
        1 => {
            // Wrong end
            data[len - 2] = 0xB3;
            data[len - 1] = 0xB0;
        }
        2 => {
            // Partial sync
            data[0] = 0xA0;
            data[1] = 0x00;
        }
        _ => {
            // Random end
            data[len - 2] = state.rand_mut().next() as u8;
            data[len - 1] = state.rand_mut().next() as u8;
        }
    }
}

/// Mutate multi-byte integers in payload
#[inline(always)]
fn mutate_payload_integers<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 12 {
        return;
    }

    let payload_start = 4;
    let payload_end = len.saturating_sub(4);

    if payload_end <= payload_start + 4 {
        return;
    }

    // Find 4-byte aligned position
    let pos = payload_start + (((state.rand_mut().next() as usize) % (payload_end - payload_start - 4)) & !3);

    let mutation = state.rand_mut().next() % 4;
    match mutation {
        0 => {
            // Max signed 32-bit (big-endian)
            data[pos..pos + 4].copy_from_slice(&[0x7F, 0xFF, 0xFF, 0xFF]);
        }
        1 => {
            // Min signed 32-bit (big-endian)
            data[pos..pos + 4].copy_from_slice(&[0x80, 0x00, 0x00, 0x00]);
        }
        2 => {
            // Max unsigned 32-bit
            data[pos..pos + 4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        }
        _ => {
            // Zero
            data[pos..pos + 4].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        }
    }
}

/// Inject boundary test values
#[inline(always)]
fn mutate_boundary_values<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    let payload_start = 4;
    let payload_end = len.saturating_sub(4);

    if payload_end <= payload_start {
        return;
    }

    let pos = payload_start + ((state.rand_mut().next() as usize) % (payload_end - payload_start));

    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
    data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
}

/// AFL-style havoc mutation on SiRF packet
#[inline(always)]
fn havoc_sirf<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 2) as usize;
    for _ in 0..iterations {
        let op = state.rand_mut().next() % 8;
        match op {
            0 => mutate_message_id(state, data),
            1 => mutate_payload(state, data),
            2 => mutate_payload_integers(state, data),
            3 => mutate_boundary_values(state, data),
            4 => {
                if len > 8 {
                    let pos = 4 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] = state.rand_mut().next() as u8;
                }
            }
            5 => {
                if len > 8 {
                    let pos = 4 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] ^= 1 << (state.rand_mut().next() % 8);
                }
            }
            6 => {
                if len > 8 {
                    let pos = 4 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] = data[pos].wrapping_add(((state.rand_mut().next() % 254) + 1) as u8);
                }
            }
            _ => mutate_boundary_values(state, data),
        }
    }
}
