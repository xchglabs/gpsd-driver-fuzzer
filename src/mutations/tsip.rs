//! Trimble TSIP Protocol mutations
//!
//! TSIP format:
//! - Start: DLE (0x10)
//! - Packet ID: 1 byte
//! - Data: variable (with DLE stuffing - 0x10 -> 0x10 0x10)
//! - End: DLE ETX (0x10 0x03)

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;

/// TSIP packet IDs (reports from receiver)
const TSIP_REPORT_IDS: &[u8] = &[
    0x13, // Parsing Error Notification
    0x41, // GPS Time
    0x42, // Single Precision Position Fix
    0x43, // Velocity Fix
    0x45, // Software Version Information
    0x46, // Health of Receiver
    0x47, // Signal Levels
    0x4A, // Single Precision LLA Position
    0x4B, // Machine/Code ID and Status
    0x55, // I/O Options
    0x56, // Velocity Fix ENU
    0x57, // Last Fix Information
    0x58, // Satellite System Data
    0x5A, // Raw Measurement Data
    0x5B, // Satellite Ephemeris Status
    0x5C, // Satellite Tracking Status
    0x5F, // UTC Parameters
    0x6D, // All-In-View Satellite Selection
    0x82, // Differential Position Fix Mode
    0x83, // Double Precision XYZ
    0x84, // Double Precision LLA
    0x8F, // Superpacket
];

/// Mutate TSIP packet
#[inline(always)]
pub fn mutate_tsip<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    // Ensure framing
    data[0] = 0x10; // DLE
    data[len - 2] = 0x10; // DLE
    data[len - 1] = 0x03; // ETX

    let mutation = state.rand_mut().next() % 12;

    match mutation {
        0 => mutate_packet_id(state, data),
        1 => mutate_payload(state, data),
        2 => inject_dle_stuffing(state, data),
        3 => corrupt_dle_stuffing(state, data),
        4 => inject_position_data(state, data),
        5 => inject_velocity_data(state, data),
        6 => corrupt_framing(state, data),
        7 => mutate_superpacket(state, data),
        8 => havoc_tsip(state, data),
        // New: satellite count/index overflow mutations (weight ~25% = 3/12)
        9 => inject_satellite_tracking(state, data),
        10 => inject_superpacket_a2(state, data),
        _ => inject_signal_levels(state, data),
    }
}

/// Mutate packet ID
#[inline(always)]
fn mutate_packet_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 2 {
        return;
    }

    data[1] = if state.rand_mut().next() % 2 == 0 {
        TSIP_REPORT_IDS[(state.rand_mut().next() as usize) % TSIP_REPORT_IDS.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

/// Mutate payload bytes
#[inline(always)]
fn mutate_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    let payload_start = 2;
    let payload_end = len - 2;

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = payload_start + ((state.rand_mut().next() as usize) % (payload_end - payload_start));
        data[pos] = state.rand_mut().next() as u8;
    }
}

/// Inject DLE stuffing (0x10 bytes that need escaping)
#[inline(always)]
fn inject_dle_stuffing<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    let payload_start = 2;
    let payload_end = len - 2;

    // Insert some 0x10 bytes in payload
    let count = ((state.rand_mut().next() % 3) + 1) as usize;
    for _ in 0..count {
        let pos = payload_start + ((state.rand_mut().next() as usize) % (payload_end - payload_start));
        data[pos] = 0x10;
    }
}

/// Corrupt DLE stuffing (improper escaping)
#[inline(always)]
fn corrupt_dle_stuffing<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Find 0x10 bytes and corrupt their escaping
    for i in 2..len - 3 {
        if data[i] == 0x10 && data[i + 1] == 0x10 {
            // Remove the escape
            data[i + 1] = state.rand_mut().next() as u8;
            break;
        }
    }
}

/// Inject position data (packet 0x4A or 0x84)
#[inline(always)]
fn inject_position_data<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 20 {
        return;
    }
    data[1] = 0x4A;
    // Random bytes for lat/lon/alt - includes occasional NaN/Inf patterns
    let pattern = state.rand_mut().next() % 8;
    if pattern == 0 {
        data[2..6].copy_from_slice(&[0x7F, 0xC0, 0x00, 0x00]); // NaN
    } else if pattern == 1 {
        data[2..6].copy_from_slice(&[0x7F, 0x80, 0x00, 0x00]); // Inf
    } else {
        for i in 2..14 {
            data[i] = state.rand_mut().next() as u8;
        }
    }
}

/// Inject velocity data (packet 0x43 or 0x56)
#[inline(always)]
fn inject_velocity_data<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 18 {
        return;
    }
    data[1] = 0x43;
    // Random bytes for velocity components
    for i in 2..14 {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Corrupt framing
#[inline(always)]
fn corrupt_framing<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    let corruption = state.rand_mut().next() % 4;
    match corruption {
        0 => data[0] = 0x11, // Wrong start DLE
        1 => data[len - 1] = 0x04, // Wrong ETX
        2 => data[len - 2] = 0x11, // Wrong end DLE
        _ => {
            // Insert fake end sequence in middle
            if len > 6 {
                let pos = 2 + ((state.rand_mut().next() as usize) % (len - 6));
                data[pos] = 0x10;
                data[pos + 1] = 0x03;
            }
        }
    }
}

/// Mutate superpacket (0x8F)
#[inline(always)]
fn mutate_superpacket<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Superpacket
    data[1] = 0x8F;

    // Subpacket ID
    data[2] = state.rand_mut().next() as u8;

    // Fill with random data
    for i in 3..len - 2 {
        if state.rand_mut().next() % 4 == 0 {
            data[i] = state.rand_mut().next() as u8;
        }
    }
}

/// GPSD-relevant satellite count/index boundary values for MAXCHANNELS(184).
const SAT_INDICES: &[u8] = &[0, 1, 32, 183, 184, 185, 200, 224, 225, 230, 255];

/// Inject satellite tracking status (packet 0x5C).
/// Finding #6: TSIP 0x5C uses the PRN byte directly as an array index
/// into skyview[] without bounds checking against MAXCHANNELS(184).
#[inline(always)]
fn inject_satellite_tracking<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Packet 0x5C: Satellite Tracking Status
    data[1] = 0x5C;

    // Byte 2: PRN/satellite number - used as skyview[] index
    data[2] = SAT_INDICES[state.rand_mut().next() as usize % SAT_INDICES.len()];

    // Byte 3: signal level (float, 4 bytes)
    for i in 3..len.saturating_sub(2).min(7) {
        data[i] = state.rand_mut().next() as u8;
    }

    // Byte 7: elevation (float, 4 bytes)
    for i in 7..len.saturating_sub(2).min(11) {
        data[i] = state.rand_mut().next() as u8;
    }

    // Byte 11: azimuth (float, 4 bytes)
    for i in 11..len.saturating_sub(2).min(15) {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Inject superpacket 0xA2 subcode 0x00 (satellite summary).
/// Finding #7: Report 0x8F-0xA2-0x00 iterates over satellite data using
/// an index from the packet, without MAXCHANNELS bounds check.
#[inline(always)]
fn inject_superpacket_a2<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Superpacket 0x8F, report 0xA2, subcode 0x00
    data[1] = 0x8F;
    data[2] = 0xA2;
    if len > 3 {
        data[3] = 0x00; // Subcode
    }

    // Byte 4: satellite index - used for array access
    if len > 4 {
        data[4] = SAT_INDICES[state.rand_mut().next() as usize % SAT_INDICES.len()];
    }

    // Fill remaining with satellite data
    for i in 5..len.saturating_sub(2) {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Inject signal levels packet (0x47) with high satellite count.
/// Packet 0x47 contains a count byte followed by per-satellite signal data.
/// A high count causes iteration past MAXCHANNELS.
#[inline(always)]
fn inject_signal_levels<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 6 {
        return;
    }

    // Packet 0x47: Signal Levels for All Satellites
    data[1] = 0x47;

    // Byte 2: count of satellites
    data[2] = SAT_INDICES[state.rand_mut().next() as usize % SAT_INDICES.len()];

    // Per-satellite: PRN (1 byte) + signal level (4 bytes float) = 5 bytes each
    for i in 3..len.saturating_sub(2) {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// AFL-style havoc mutation on TSIP packet
#[inline(always)]
fn havoc_tsip<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 2) as usize;
    for _ in 0..iterations {
        let op = state.rand_mut().next() % 8;
        match op {
            0 => mutate_packet_id(state, data),
            1 => mutate_payload(state, data),
            2 => inject_dle_stuffing(state, data),
            3 => mutate_superpacket(state, data),
            4 => {
                if len > 4 {
                    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 4));
                    data[pos] = state.rand_mut().next() as u8;
                }
            }
            5 => {
                if len > 4 {
                    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 4));
                    data[pos] ^= 1 << (state.rand_mut().next() % 8);
                }
            }
            6 => {
                if len > 4 {
                    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 4));
                    data[pos] = data[pos].wrapping_add(((state.rand_mut().next() % 254) + 1) as u8);
                }
            }
            _ => {
                if len > 4 {
                    let pos = 2 + ((state.rand_mut().next() as usize) % (len - 4));
                    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
                    data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
                }
            }
        }
    }
}
