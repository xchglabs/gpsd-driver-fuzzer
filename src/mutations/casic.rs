//! CASIC Protocol mutations (Chinese GNSS chipsets)
//!
//! CASIC format (similar to UBX):
//! - Sync: 0xBA 0xCE
//! - Class: 1 byte
//! - ID: 1 byte
//! - Length: 2 bytes (little-endian)
//! - Payload: variable
//! - Checksum: 2 bytes (Fletcher-16)

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;
use super::checksums;

/// CASIC message classes
const CASIC_CLASSES: &[u8] = &[
    0x01, // NAV
    0x02, // RXM
    0x04, // INF
    0x05, // ACK
    0x06, // CFG
    0x0A, // MON
    0x0D, // TIM
    0x10, // AID
];

/// Mutate CASIC packet
#[inline(always)]
pub fn mutate_casic<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Ensure sync bytes
    data[0] = 0xBA;
    data[1] = 0xCE;

    let mutation = state.rand_mut().next() % 7;

    match mutation {
        0 => mutate_class(state, data),
        1 => mutate_id(state, data),
        2 => mutate_length(state, data),
        3 => mutate_payload(state, data),
        4 => corrupt_sync(state, data),
        5 => mutate_boundary_values(state, data),
        _ => havoc_casic(state, data),
    }

    // Fix checksum
    checksums::fix_casic_checksum(data);
}

/// Mutate message class
#[inline(always)]
fn mutate_class<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 3 {
        return;
    }

    data[2] = if state.rand_mut().next() % 2 == 0 {
        CASIC_CLASSES[(state.rand_mut().next() as usize) % CASIC_CLASSES.len()]
    } else {
        state.rand_mut().next() as u8
    };
}

/// Mutate message ID
#[inline(always)]
fn mutate_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    data[3] = state.rand_mut().next() as u8;
}

/// Mutate length field
#[inline(always)]
fn mutate_length<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 6 {
        return;
    }

    let mutation = state.rand_mut().next() % 4;
    match mutation {
        0 => {
            data[4] = 0;
            data[5] = 0;
        }
        1 => {
            data[4] = 0xFF;
            data[5] = 0xFF;
        }
        _ => {
            data[4] = state.rand_mut().next() as u8;
            data[5] = state.rand_mut().next() as u8;
        }
    }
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
        let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
        data[pos] = state.rand_mut().next() as u8;
    }
}

/// Corrupt sync bytes
#[inline(always)]
fn corrupt_sync<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 2 {
        return;
    }

    let corruption = state.rand_mut().next() % 3;
    match corruption {
        0 => data[0] = 0xBB,
        1 => data[1] = 0xCF,
        _ => {
            data[0] = state.rand_mut().next() as u8;
            data[1] = state.rand_mut().next() as u8;
        }
    }
}

/// Inject boundary values
#[inline(always)]
fn mutate_boundary_values<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
    data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
}

/// AFL-style havoc mutation on CASIC packet
#[inline(always)]
fn havoc_casic<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 2) as usize;
    for _ in 0..iterations {
        let op = state.rand_mut().next() % 8;
        match op {
            0 => mutate_class(state, data),
            1 => mutate_id(state, data),
            2 => mutate_payload(state, data),
            3 => mutate_boundary_values(state, data),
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
