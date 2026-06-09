//! SkyTraq Protocol mutations
//!
//! SkyTraq uses SiRF-like binary format

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;

/// SkyTraq message IDs
const SKYTRAQ_MESSAGE_IDS: &[u8] = &[
    0x01, // System Restart
    0x02, // Query Software Version
    0x03, // Query Software CRC
    0x04, // Set Factory Defaults
    0x05, // Configure Serial Port
    0x08, // Configure NMEA
    0x09, // Configure Message Type
    0x0E, // Configure System Position Rate
    0x11, // Configure Navigation Mode
    0x17, // Query Position Update Rate
    0x64, // Navigation Data Message
    0x65, // Satellite Data Message
];

/// Mutate SkyTraq packet (delegates to SiRF-like format)
#[inline(always)]
pub fn mutate_skytraq<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Ensure sync bytes (same as SiRF)
    data[0] = 0xA0;
    data[1] = 0xA1;

    let mutation = state.rand_mut().next() % 10;

    match mutation {
        0 => mutate_message_id(state, data),
        1 => mutate_payload(state, data),
        2 => inject_nav_data(state, data),
        3 => inject_config(state, data),
        4 => corrupt_length(state, data),
        5 => mutate_boundary_values(state, data),
        6 => havoc_skytraq(state, data),
        // New: high satellite count messages
        7 => inject_raw_measurement(state, data),
        8 => inject_sat_data(state, data),
        _ => inject_raw_measurement(state, data),
    }

    // Fix structure
    fix_skytraq_packet(data);
}

/// Fix packet structure
#[inline(always)]
fn fix_skytraq_packet(data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Sync bytes
    data[0] = 0xA0;
    data[1] = 0xA1;

    // Calculate payload length
    let payload_len = len.saturating_sub(8);

    // Big-endian length
    data[2] = ((payload_len >> 8) & 0xFF) as u8;
    data[3] = (payload_len & 0xFF) as u8;

    // End bytes
    data[len - 2] = 0x0D;
    data[len - 1] = 0x0A;

    // Calculate checksum
    if payload_len > 0 {
        let mut checksum: u8 = 0;
        for i in 4..4 + payload_len {
            checksum ^= data[i];
        }
        data[4 + payload_len] = checksum;
    }
}

/// Mutate message ID
#[inline(always)]
fn mutate_message_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 5 {
        return;
    }

    data[4] = if state.rand_mut().next() % 2 == 0 {
        SKYTRAQ_MESSAGE_IDS[(state.rand_mut().next() as usize) % SKYTRAQ_MESSAGE_IDS.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

/// Mutate payload
#[inline(always)]
fn mutate_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = 4 + ((state.rand_mut().next() as usize) % (len - 7));
        data[pos] = state.rand_mut().next() as u8;
    }
}

/// Inject navigation data message
#[inline(always)]
fn inject_nav_data<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 40 {
        return;
    }

    // Navigation Data Message (0x64)
    data[4] = 0x64;

    // Fix type
    data[5] = (state.rand_mut().next() % 4) as u8;

    // Number of SVs - use GPSD-relevant boundary values for MAXCHANNELS(184)
    const SAT_COUNTS: &[u8] = &[0, 1, 15, 183, 184, 185, 200, 225, 230, 255];
    data[6] = SAT_COUNTS[state.rand_mut().next() as usize % SAT_COUNTS.len()];

    // GPS week
    if len > 9 {
        let week: u16 = state.rand_mut().next() as u16;
        data[7] = ((week >> 8) & 0xFF) as u8;
        data[8] = (week & 0xFF) as u8;
    }

    // TOW (time of week in ms)
    if len > 13 {
        let tow: u32 = (state.rand_mut().next() % 604800000) as u32;
        data[9..13].copy_from_slice(&tow.to_be_bytes());
    }
}

/// Inject configuration message
#[inline(always)]
fn inject_config<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 12 {
        return;
    }

    // Configure NMEA (0x08)
    data[4] = 0x08;

    // NMEA message types
    for i in 5..len.min(12) {
        data[i] = (state.rand_mut().next() % 256) as u8;
    }
}

/// Corrupt length field
#[inline(always)]
fn corrupt_length<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    let mutation = state.rand_mut().next() % 4;
    match mutation {
        0 => {
            data[2] = 0;
            data[3] = 0;
        }
        1 => {
            data[2] = 0xFF;
            data[3] = 0xFF;
        }
        _ => {
            data[2] = state.rand_mut().next() as u8;
            data[3] = state.rand_mut().next() as u8;
        }
    }
}

/// Inject boundary values
#[inline(always)]
fn mutate_boundary_values<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    let pos = 4 + ((state.rand_mut().next() as usize) % (len - 7));
    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
    data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
}

/// Inject raw measurement message (0xDD) with high nmeas count.
/// Finding #3: SkyTraq raw measurement overflows skyview[] when nmeas > MAXCHANNELS(184).
#[inline(always)]
fn inject_raw_measurement<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 12 {
        return;
    }

    // Message ID 0xDD = Raw Measurement
    data[4] = 0xDD;

    // IOD (Issue of Data)
    data[5] = state.rand_mut().next() as u8;

    // nmeas - satellite count at GPSD-relevant boundaries
    const SAT_COUNTS: &[u8] = &[0, 1, 183, 184, 185, 200, 225, 230, 255];
    data[6] = SAT_COUNTS[state.rand_mut().next() as usize % SAT_COUNTS.len()];

    // GPS week number
    if len > 8 {
        data[7] = state.rand_mut().next() as u8;
        data[8] = state.rand_mut().next() as u8;
    }

    // Fill remaining payload with per-satellite data
    for i in 9..len.saturating_sub(3) {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// Inject satellite data message (0xDE) with high nsvs count.
#[inline(always)]
fn inject_sat_data<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // Message ID 0xDE = Satellite Data
    data[4] = 0xDE;

    // nsvs - number of satellites visible
    const SAT_COUNTS: &[u8] = &[0, 1, 183, 184, 185, 200, 230, 255];
    data[5] = SAT_COUNTS[state.rand_mut().next() as usize % SAT_COUNTS.len()];

    // Fill per-satellite records
    for i in 6..len.saturating_sub(3) {
        data[i] = state.rand_mut().next() as u8;
    }
}

/// AFL-style havoc mutation on SkyTraq packet
#[inline(always)]
fn havoc_skytraq<S: HasRand>(state: &mut S, data: &mut [u8]) {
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
            2 => inject_nav_data(state, data),
            3 => mutate_boundary_values(state, data),
            4 => {
                if len > 7 {
                    let pos = 4 + ((state.rand_mut().next() as usize) % (len - 7));
                    data[pos] = state.rand_mut().next() as u8;
                }
            }
            5 => {
                if len > 7 {
                    let pos = 4 + ((state.rand_mut().next() as usize) % (len - 7));
                    data[pos] ^= 1 << (state.rand_mut().next() % 8);
                }
            }
            6 => {
                if len > 7 {
                    let pos = 4 + ((state.rand_mut().next() as usize) % (len - 7));
                    data[pos] = data[pos].wrapping_add(((state.rand_mut().next() % 254) + 1) as u8);
                }
            }
            _ => mutate_boundary_values(state, data),
        }
    }
}
