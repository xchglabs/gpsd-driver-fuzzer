//! u-blox UBX protocol mutations
//!
//! UBX format:
//! - Sync chars: 0xB5 0x62
//! - Class: 1 byte
//! - ID: 1 byte
//! - Length: 2 bytes (little-endian, payload length)
//! - Payload: variable
//! - Checksum: 2 bytes (Fletcher-16 over class, id, length, payload)

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;
use super::checksums;

/// UBX message classes
const UBX_CLASSES: &[u8] = &[
    0x01, // NAV - Navigation Results
    0x02, // RXM - Receiver Manager
    0x04, // INF - Information
    0x05, // ACK - Acknowledgement
    0x06, // CFG - Configuration
    0x09, // UPD - Firmware Update
    0x0A, // MON - Monitoring
    0x0B, // AID - AssistNow Aiding
    0x0D, // TIM - Timing
    0x10, // ESF - External Sensor Fusion
    0x13, // MGA - Multiple GNSS Assistance
    0x21, // LOG - Logging
    0x27, // SEC - Security
    0x28, // HNR - High Rate Navigation
];

/// Common UBX-NAV message IDs
const UBX_NAV_IDS: &[u8] = &[
    0x01, // NAV-POSECEF
    0x02, // NAV-POSLLH
    0x03, // NAV-STATUS
    0x04, // NAV-DOP
    0x05, // NAV-ATT
    0x06, // NAV-SOL
    0x07, // NAV-PVT
    0x09, // NAV-ODO
    0x10, // NAV-RESETODO
    0x11, // NAV-VELECEF
    0x12, // NAV-VELNED
    0x13, // NAV-HPPOSECEF
    0x14, // NAV-HPPOSLLH
    0x20, // NAV-TIMEGPS
    0x21, // NAV-TIMEUTC
    0x22, // NAV-CLOCK
    0x23, // NAV-TIMEGLO
    0x24, // NAV-TIMEBDS
    0x25, // NAV-TIMEGAL
    0x26, // NAV-TIMELS
    0x30, // NAV-SVINFO
    0x31, // NAV-DGPS
    0x32, // NAV-SBAS
    0x34, // NAV-ORB
    0x35, // NAV-SAT
    0x39, // NAV-GEOFENCE
    0x3B, // NAV-SVIN
    0x3C, // NAV-RELPOSNED
    0x42, // NAV-SLAS
    0x43, // NAV-SIG
    0x60, // NAV-AOPSTATUS
    0x61, // NAV-EOE
];

/// Mutate UBX packet
#[inline(always)]
pub fn mutate_ubx<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Ensure sync bytes
    data[0] = 0xB5;
    data[1] = 0x62;

    let mutation = state.rand_mut().next() % 14;

    match mutation {
        0 => mutate_class(state, data),
        1 => mutate_message_id(state, data),
        2 => mutate_length_field(state, data),
        3 => mutate_payload_bytes(state, data),
        4 => mutate_payload_structure(state, data),
        5 => inject_nav_pvt_fields(state, data),
        6 => inject_cfg_fields(state, data),
        7 => corrupt_sync(state, data),
        8 => mutate_payload_integers(state, data),
        9 => mutate_boundary_values(state, data),
        10 => inject_rxm_rawx_fields(state, data),
        11 => havoc_ubx(state, data),
        // New: NAV-SAT with high satellite counts
        12 | _ => inject_nav_sat_fields(state, data),
    }

    // Always fix length and checksum
    checksums::fix_ubx_length_and_checksum(data);
}

/// Mutate message class
#[inline(always)]
fn mutate_class<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 3 {
        return;
    }

    if state.rand_mut().next() % 2 == 0 {
        // Valid class
        data[2] = UBX_CLASSES[(state.rand_mut().next() as usize) % UBX_CLASSES.len()];
    } else {
        // Invalid/unknown class
        data[2] = state.rand_mut().next() as u8;
    }
}

/// Mutate message ID
#[inline(always)]
fn mutate_message_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    if data[2] == 0x01 && state.rand_mut().next() % 2 == 0 {
        // NAV class - use valid ID
        data[3] = UBX_NAV_IDS[(state.rand_mut().next() as usize) % UBX_NAV_IDS.len()];
    } else {
        // Random ID
        data[3] = state.rand_mut().next() as u8;
    }
}

/// Corrupt length field (before fix)
#[inline(always)]
fn mutate_length_field<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 6 {
        return;
    }

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => {
            // Zero length
            data[4] = 0;
            data[5] = 0;
        }
        1 => {
            // Max length
            data[4] = 0xFF;
            data[5] = 0xFF;
        }
        2 => {
            // Larger than actual
            let actual_payload = data.len().saturating_sub(8);
            let fake_len = actual_payload + 100;
            data[4] = (fake_len & 0xFF) as u8;
            data[5] = ((fake_len >> 8) & 0xFF) as u8;
        }
        3 => {
            // Smaller than actual
            data[4] = 1;
            data[5] = 0;
        }
        4 => {
            // Boundary value
            data[4] = 0xFF;
            data[5] = 0x7F;
        }
        _ => {
            // Random
            data[4] = state.rand_mut().next() as u8;
            data[5] = state.rand_mut().next() as u8;
        }
    }
}

/// Mutate random payload bytes
#[inline(always)]
fn mutate_payload_bytes<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // Mutate within payload (after header, before checksum)
    let payload_start = 6;
    let payload_end = len.saturating_sub(2);

    if payload_end <= payload_start {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let pos = payload_start + ((state.rand_mut().next() as usize) % (payload_end - payload_start));
        data[pos] = state.rand_mut().next() as u8;
    }
}

/// Mutate payload structure (multi-byte values)
#[inline(always)]
fn mutate_payload_structure<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 14 { // Need room for 4-byte value
        return;
    }

    let payload_start = 6;
    let payload_end = len.saturating_sub(6);

    if payload_end <= payload_start {
        return;
    }

    let pos = payload_start + ((state.rand_mut().next() as usize) % (payload_end - payload_start));

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => {
            // 32-bit max
            if pos + 4 <= len - 2 {
                data[pos..pos + 4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
            }
        }
        1 => {
            // 32-bit min signed
            if pos + 4 <= len - 2 {
                data[pos..pos + 4].copy_from_slice(&[0x00, 0x00, 0x00, 0x80]);
            }
        }
        2 => {
            // 32-bit max signed
            if pos + 4 <= len - 2 {
                data[pos..pos + 4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0x7F]);
            }
        }
        3 => {
            // 16-bit max
            if pos + 2 <= len - 2 {
                data[pos..pos + 2].copy_from_slice(&[0xFF, 0xFF]);
            }
        }
        4 => {
            // Zero block
            if pos + 4 <= len - 2 {
                data[pos..pos + 4].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            }
        }
        _ => {
            // Random 32-bit
            if pos + 4 <= len - 2 {
                for i in 0..4 {
                    data[pos + i] = state.rand_mut().next() as u8;
                }
            }
        }
    }
}

/// Inject NAV-PVT-like field values
#[inline(always)]
fn inject_nav_pvt_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 20 {
        return;
    }

    // NAV-PVT is class 0x01, ID 0x07
    data[2] = 0x01;
    data[3] = 0x07;

    // Inject interesting values at typical field positions
    let payload_start = 6;

    // iTOW at offset 0 (4 bytes)
    if payload_start + 4 <= len - 2 {
        let itow = state.rand_mut().next() as u32;
        data[payload_start..payload_start + 4].copy_from_slice(&itow.to_le_bytes());
    }

    // Year at offset 4 (2 bytes)
    if payload_start + 6 <= len - 2 {
        let year_mutation = state.rand_mut().next() % 4;
        let year: u16 = match year_mutation {
            0 => 0,      // Invalid
            1 => 9999,   // Far future
            2 => 1969,   // Before GPS epoch
            _ => 2024,   // Valid
        };
        data[payload_start + 4..payload_start + 6].copy_from_slice(&year.to_le_bytes());
    }

    // Lat/Lon at typical offsets (4 bytes each, scaled 1e-7)
    if payload_start + 28 <= len - 2 {
        let lat_mutation = state.rand_mut().next() % 3;
        let lat: i32 = match lat_mutation {
            0 => 900_000_001,  // >90 degrees
            1 => -900_000_001, // <-90 degrees
            _ => (state.rand_mut().next() as i32) % 900_000_000,
        };
        data[payload_start + 24..payload_start + 28].copy_from_slice(&lat.to_le_bytes());
    }
}

/// Inject CFG message fields
#[inline(always)]
fn inject_cfg_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 12 {
        return;
    }

    // CFG class
    data[2] = 0x06;

    // Common CFG message IDs
    let cfg_ids: &[u8] = &[0x00, 0x01, 0x02, 0x04, 0x06, 0x08, 0x09, 0x11, 0x13, 0x16, 0x17, 0x1B, 0x24, 0x34, 0x3E, 0x8A];
    data[3] = cfg_ids[(state.rand_mut().next() as usize) % cfg_ids.len()];

    // CFG messages often have key-value structures
    if len >= 14 {
        // Inject configuration key
        let key = state.rand_mut().next() as u32;
        data[6..10].copy_from_slice(&key.to_le_bytes());
    }
}

/// Corrupt sync bytes (to test recovery)
#[inline(always)]
fn corrupt_sync<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 2 {
        return;
    }

    let corruption = state.rand_mut().next() % 4;
    match corruption {
        0 => data[0] = 0xB4, // Off by one
        1 => data[1] = 0x63, // Off by one
        2 => {
            data[0] = 0x62;
            data[1] = 0xB5; // Swapped
        }
        _ => data[0] = state.rand_mut().next() as u8,
    }
}

/// Mutate payload integers with boundary values
#[inline(always)]
fn mutate_payload_integers<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    let payload_start = 6;
    let payload_end = len.saturating_sub(2);

    if payload_end <= payload_start + 2 {
        return;
    }

    // Find 2-byte or 4-byte aligned positions
    let pos = payload_start + (((state.rand_mut().next() as usize) % (payload_end - payload_start)) & !1);

    if pos + 2 > len - 2 {
        return;
    }

    let mutation = state.rand_mut().next() % 8;
    match mutation {
        0 => {
            data[pos] = 0xFF;
            data[pos + 1] = 0x7F; // i16::MAX
        }
        1 => {
            data[pos] = 0x00;
            data[pos + 1] = 0x80; // i16::MIN
        }
        2 => {
            data[pos] = 0xFF;
            data[pos + 1] = 0xFF; // u16::MAX
        }
        3 => {
            data[pos] = 0x00;
            data[pos + 1] = 0x00; // Zero
        }
        4 => {
            data[pos] = 0x01;
            data[pos + 1] = 0x00; // One
        }
        5 => {
            data[pos] = 0xFE;
            data[pos + 1] = 0xFF; // -2
        }
        _ => {
            // Random 16-bit
            data[pos] = state.rand_mut().next() as u8;
            data[pos + 1] = state.rand_mut().next() as u8;
        }
    }
}

/// Inject boundary test values
#[inline(always)]
fn mutate_boundary_values<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    let payload_start = 6;
    let pos = payload_start + ((state.rand_mut().next() as usize) % (len - payload_start - 2));

    // Insert known problematic values
    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
    data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
}

/// Inject RXM-RAWX fields (class 0x02, ID 0x15)
/// Complex raw measurement message with variable-length satellite array
#[inline(always)]
fn inject_rxm_rawx_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 24 { // 8 header/cksum + 16 min payload
        return;
    }

    data[2] = 0x02; // RXM class
    data[3] = 0x15; // RAWX ID

    let p = 6; // payload start

    // rcvTow (offset 0, 8 bytes double - receiver time of week)
    if p + 8 <= len - 2 {
        for i in 0..8 {
            data[p + i] = state.rand_mut().next() as u8;
        }
    }

    // week (offset 8, u16)
    if p + 10 <= len - 2 {
        let week: u16 = state.rand_mut().next() as u16;
        data[p + 8..p + 10].copy_from_slice(&week.to_le_bytes());
    }

    // leapS (offset 10, i8)
    if p + 11 <= len - 2 {
        data[p + 10] = match state.rand_mut().next() % 4 {
            0 => 0,
            1 => 18,    // current leap second
            2 => 0xFF,  // -1
            _ => state.rand_mut().next() as u8,
        };
    }

    // numMeas (offset 11, u8) — controls array size, critical for bounds.
    // Finding #5: when numMeas > MAXCHANNELS(184), meas[] overflow occurs.
    if p + 12 <= len - 2 {
        const NUM_MEAS_VALS: &[u8] = &[0, 1, 64, 183, 184, 185, 200, 225, 230, 255];
        data[p + 11] = NUM_MEAS_VALS[state.rand_mut().next() as usize % NUM_MEAS_VALS.len()];
    }

    // Per-measurement blocks (32 bytes each, starting at offset 16)
    if p + 48 <= len - 2 {
        // Fill first measurement block with interesting values
        let m = p + 16;
        // prMes (8 bytes double - pseudorange)
        for i in 0..8 {
            data[m + i] = state.rand_mut().next() as u8;
        }
        // cpMes (8 bytes double - carrier phase)
        for i in 8..16 {
            data[m + i] = state.rand_mut().next() as u8;
        }
        // doMes (4 bytes float - doppler)
        for i in 16..20 {
            data[m + i] = state.rand_mut().next() as u8;
        }
        // gnssId (1 byte)
        data[m + 20] = (state.rand_mut().next() % 7) as u8;
        // svId (1 byte)
        data[m + 21] = match state.rand_mut().next() % 3 {
            0 => 0,
            1 => 255,
            _ => ((state.rand_mut().next() % 32) + 1) as u8,
        };
        // sigId (1 byte)
        data[m + 22] = (state.rand_mut().next() % 8) as u8;
        // freqId (1 byte)
        data[m + 23] = state.rand_mut().next() as u8;
    }
}

/// Inject NAV-SAT fields (class 0x01, ID 0x35) with high numSvs.
/// NAV-SAT reports satellite information. numSvs controls the per-satellite
/// array iteration. When numSvs > MAXCHANNELS(184), skyview[] overflows.
#[inline(always)]
fn inject_nav_sat_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 16 { // 8 header/cksum + 8 min payload
        return;
    }

    data[2] = 0x01; // NAV class
    data[3] = 0x35; // SAT ID

    let p = 6; // payload start

    // iTOW (offset 0, 4 bytes)
    if p + 4 <= len - 2 {
        for i in 0..4 {
            data[p + i] = state.rand_mut().next() as u8;
        }
    }

    // version (offset 4, u8)
    if p + 5 <= len - 2 {
        data[p + 4] = 0x01;
    }

    // numSvs (offset 5, u8) - satellite count at GPSD-relevant boundaries
    if p + 6 <= len - 2 {
        const NUM_SVS_VALS: &[u8] = &[0, 1, 183, 184, 185, 200, 225, 230, 255];
        data[p + 5] = NUM_SVS_VALS[state.rand_mut().next() as usize % NUM_SVS_VALS.len()];
    }

    // reserved (offset 6, 2 bytes)
    if p + 8 <= len - 2 {
        data[p + 6] = 0;
        data[p + 7] = 0;
    }

    // Per-satellite blocks (12 bytes each starting at offset 8)
    let block_start = p + 8;
    if block_start + 12 <= len - 2 {
        // gnssId
        data[block_start] = (state.rand_mut().next() % 7) as u8;
        // svId
        data[block_start + 1] = state.rand_mut().next() as u8;
        // cno (signal strength)
        data[block_start + 2] = (state.rand_mut().next() % 60) as u8;
        // elev (elevation, signed)
        data[block_start + 3] = state.rand_mut().next() as u8;
        // azim (2 bytes)
        data[block_start + 4] = state.rand_mut().next() as u8;
        data[block_start + 5] = state.rand_mut().next() as u8;
        // prRes (2 bytes)
        data[block_start + 6] = state.rand_mut().next() as u8;
        data[block_start + 7] = state.rand_mut().next() as u8;
        // flags (4 bytes)
        for i in 8..12 {
            data[block_start + i] = state.rand_mut().next() as u8;
        }
    }
}

/// AFL-style havoc mutation on UBX packet
#[inline(always)]
fn havoc_ubx<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 2) as usize;
    for _ in 0..iterations {
        let op = state.rand_mut().next() % 8;
        match op {
            0 => mutate_class(state, data),
            1 => mutate_message_id(state, data),
            2 => mutate_payload_bytes(state, data),
            3 => mutate_payload_integers(state, data),
            4 => {
                if len > 8 {
                    let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] = state.rand_mut().next() as u8;
                }
            }
            5 => {
                if len > 8 {
                    let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] ^= 1 << (state.rand_mut().next() % 8);
                }
            }
            6 => {
                if len > 8 {
                    let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] = data[pos].wrapping_add(((state.rand_mut().next() % 254) + 1) as u8);
                }
            }
            _ => mutate_boundary_values(state, data),
        }
    }
}
