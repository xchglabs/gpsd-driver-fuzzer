//! GREIS Protocol mutations (Javad GNSS receivers)
//!
//! GREIS format varies but common patterns:
//! - Text-based messages starting with 2-letter ID
//! - Binary messages with checksum

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;
use super::checksums;

/// GREIS message IDs
const GREIS_MESSAGE_IDS: &[&[u8]] = &[
    b"RE", // Reply
    b"ER", // Error
    b"RC", // Receiver Clock
    b"GT", // GPS Time
    b"SI", // Satellite Info
    b"SS", // Satellite Status
    b"EL", // Elevation
    b"AZ", // Azimuth
    b"TO", // Time Offset
    b"PO", // Position
    b"VE", // Velocity
    b"PM", // Pulse Mode
    b"RN", // Raw Navigation
    b"SG", // Signal
    b"DP", // DOP
];

/// Mutate GREIS packet
#[inline(always)]
pub fn mutate_greis<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    let mutation = state.rand_mut().next() % 9;

    match mutation {
        0 => mutate_message_id(state, data),
        1 => mutate_payload(state, data),
        2 => inject_numeric_fields(state, data),
        3 => inject_text_fields(state, data),
        4 => corrupt_structure(state, data),
        5 => mutate_checksum_area(state, data),
        6 => havoc_greis(state, data),
        // New: satellite info/clock messages with high counts
        7 => inject_si_message(state, data),
        _ => inject_rc_message(state, data),
    }

    // Fix checksum
    checksums::fix_greis_checksum(data);
}

/// Mutate message ID
#[inline(always)]
fn mutate_message_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 2 {
        return;
    }

    let id = GREIS_MESSAGE_IDS[(state.rand_mut().next() as usize) % GREIS_MESSAGE_IDS.len()];
    data[0] = id[0];
    data[1] = id[1];
}

/// Mutate payload
#[inline(always)]
fn mutate_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 5 {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 2 + ((state.rand_mut().next() as usize) % (len - 3));
        data[pos] = state.rand_mut().next() as u8;
    }
}

/// Inject numeric field values
#[inline(always)]
fn inject_numeric_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // GREIS uses various numeric formats
    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 6));

    let mutation = state.rand_mut().next() % 4;
    match mutation {
        0 => {
            // Double precision float (8 bytes)
            if pos + 8 <= len - 1 {
                let val: f64 = f64::from_bits(state.rand_mut().next());
                data[pos..pos + 8].copy_from_slice(&val.to_le_bytes());
            }
        }
        1 => {
            // Single precision float (4 bytes)
            if pos + 4 <= len - 1 {
                let val: f32 = f32::from_bits(state.rand_mut().next() as u32);
                data[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
            }
        }
        2 => {
            // 32-bit integer
            if pos + 4 <= len - 1 {
                let val: i32 = state.rand_mut().next() as i32;
                data[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
            }
        }
        _ => {
            // 16-bit integer
            if pos + 2 <= len - 1 {
                let val: i16 = state.rand_mut().next() as i16;
                data[pos..pos + 2].copy_from_slice(&val.to_le_bytes());
            }
        }
    }
}

/// Inject text fields
#[inline(always)]
fn inject_text_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    let start = 2 + ((state.rand_mut().next() as usize) % (len - 6));
    let field_len = ((state.rand_mut().next() % 8) + 1) as usize;

    for i in 0..field_len.min(len - start - 1) {
        data[start + i] = b'A' + ((state.rand_mut().next() % 26) as u8);
    }
}

/// Corrupt message structure
#[inline(always)]
fn corrupt_structure<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 3 {
        return;
    }

    let corruption = state.rand_mut().next() % 3;
    match corruption {
        0 => {
            // Invalid message ID (lowercase)
            data[0] = data[0].to_ascii_lowercase();
        }
        1 => {
            // Non-printable chars
            data[0] = state.rand_mut().next() as u8;
        }
        _ => {
            // Control characters in message
            if len > 4 {
                data[3] = 0x00;
            }
        }
    }
}

/// Mutate bytes near checksum
#[inline(always)]
fn mutate_checksum_area<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    // Mutate last few bytes before checksum position
    let pos = len - 2;
    data[pos] = state.rand_mut().next() as u8;
}

/// Inject SI (Satellite Info) message with high satellite count.
/// Finding #4: GREIS SI sets satellites_visible = (len - 1). When payload is large
/// enough, this exceeds MAXCHANNELS(184), causing skyview[] heap overflow.
/// The SI message format: "SI" + 1-byte-per-satellite data + checksum.
/// satellites_visible = payload_length - 1 (the -1 is for the checksum byte).
#[inline(always)]
fn inject_si_message<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Set message ID to SI
    data[0] = b'S';
    data[1] = b'I';

    // Fill payload with satellite data bytes.
    // GREIS SI: each byte after the header represents one satellite's info.
    // satellites_visible = message_length - header(2) - checksum(1) = payload bytes.
    // To overflow: need payload > 184 bytes, so total message > 187 bytes.
    // We work within the existing buffer size, but fill it maximally.
    // The fix_greis_checksum will handle the last byte.
    for i in 2..len.saturating_sub(1) {
        // Generate satellite status bytes (PRN-like values)
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Inject RC (Receiver Clock) message.
/// Finding #4: RC writes to session->gpsdata.raw.meas[] using the satellite
/// count set by the preceding SI message. If SI set a high count, RC overflows.
#[inline(always)]
fn inject_rc_message<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Set message ID to RC
    data[0] = b'R';
    data[1] = b'C';

    // RC payload contains clock offset data
    // Fill with random doubles (8 bytes each)
    for i in 2..len.saturating_sub(1) {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// AFL-style havoc mutation on GREIS packet
#[inline(always)]
fn havoc_greis<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 2) as usize;
    for _ in 0..iterations {
        let op = state.rand_mut().next() % 8;
        match op {
            0 => mutate_message_id(state, data),
            1 => mutate_payload(state, data),
            2 => inject_numeric_fields(state, data),
            3 => inject_text_fields(state, data),
            4 => {
                if len > 3 {
                    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 3));
                    data[pos] = state.rand_mut().next() as u8;
                }
            }
            5 => {
                if len > 3 {
                    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 3));
                    data[pos] ^= 1 << (state.rand_mut().next() % 8);
                }
            }
            6 => {
                if len > 3 {
                    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 3));
                    data[pos] = data[pos].wrapping_add(((state.rand_mut().next() % 254) + 1) as u8);
                }
            }
            _ => {
                if len > 3 {
                    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 3));
                    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
                    data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
                }
            }
        }
    }
}
