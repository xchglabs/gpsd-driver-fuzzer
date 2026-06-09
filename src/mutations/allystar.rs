//! Allystar binary protocol mutations
//!
//! Allystar binary is a sloppy copy of UBX Binary (per driver_allystar.c):
//! - Sync: 0xF1 0xD9 (instead of UBX 0xB5 0x62)
//! - Class: 1 byte
//! - ID: 1 byte
//! - Length: 2 bytes (little-endian, payload length)
//! - Payload: variable
//! - Checksum: 2 bytes (Fletcher-16, same algorithm as UBX)

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;
use super::checksums;

/// Allystar message classes (from driver_allystar.c ally_classes_t)
const ALLY_CLASSES: &[u8] = &[
    0x01, // NAV - Navigation
    0x02, // RXM - Receiver Manager
    0x05, // ACK - Acknowledges
    0x06, // CFG - Configuration
    0x0a, // MON - System monitoring
    0x0b, // AID - AGPS (Deprecated)
    0xf0, // NMEA - for CFG-MSG
    0xf8, // RTCM - for CFG-MSG
];

/// Allystar NAV message IDs (class 0x01)
const ALLY_NAV_IDS: &[u8] = &[
    0x01, // NAV-POSECEF
    0x02, // NAV-POSLLH
    0x04, // NAV-DOP
    0x05, // NAV-TIME
    0x11, // NAV-VELECEF
    0x12, // NAV-VELNED
    0x21, // NAV-TIMEUTC
    0x22, // NAV-CLOCK
    0x23, // NAV-CLOCK2
    0x26, // NAV-PVERR
    0x30, // NAV-SVINFO
    0x32, // NAV-SVSTATE
    0xc0, // NAV-AUTO
    0xc1, // NAV-PVT
];

/// Allystar CFG message IDs (class 0x06)
const ALLY_CFG_IDS: &[u8] = &[
    0x00, // CFG-PRT
    0x01, // CFG-MSG
    0x07, // CFG-PPS
    0x09, // CFG-CFG
    0x0a, // CFG-DOP
    0x0b, // CFG-ELEV
    0x0c, // CFG-NAVSAT
    0x0d, // CFG-HEIGHT
    0x0e, // CFG-SBAS
    0x0f, // CFG-SPDHOLD
    0x10, // CFG-EPHSAVE
    0x11, // CFG-NUMSV
    0x12, // CFG-SURVEY
    0x13, // CFG-FIXEDLLA
    0x14, // CFG-FIXEDECEF
    0x15, // CFG-ANTIJAM
    0x16, // CFG-BDGEO
    0x17, // CFG-CARRSMOOTH
    0x18, // CFG-GEOFENCE
    0x40, // CFG-SIMPLERST
    0x41, // CFG-SLEEP
    0x42, // CFG-PWRCTL
    0x43, // CFG-NMEAVER
    0x44, // CFG-PWRCTL2
];

/// Allystar MON message IDs (class 0x0a)
const ALLY_MON_IDS: &[u8] = &[
    0x04, // MON-VER
    0x05, // MON-INFO
    0x08, // MON-TRKCHAN
    0x09, // MON-RCVCLK
    0x0a, // MON-CWI
];

/// Allystar RXM message IDs (class 0x02)
const ALLY_RXM_IDS: &[u8] = &[
    0x01, // RXM-DUMPRAW / RXM-DUM
    0x02, // RXM-GALSAR
    0x57, // RXM-UNK
];

/// Mutate Allystar binary packet
#[inline(always)]
pub fn mutate_allystar<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    // Ensure Allystar sync bytes
    data[0] = 0xF1;
    data[1] = 0xD9;

    let mutation = state.rand_mut().next() % 12;

    match mutation {
        0 => mutate_class(state, data),
        1 => mutate_message_id(state, data),
        2 => mutate_length_field(state, data),
        3 => mutate_payload_bytes(state, data),
        4 => mutate_payload_structure(state, data),
        5 => inject_nav_pvt_fields(state, data),
        6 => inject_nav_posllh_fields(state, data),
        7 => inject_cfg_fields(state, data),
        8 => corrupt_sync(state, data),
        9 => mutate_boundary_values(state, data),
        10 => mutate_payload_integers(state, data),
        _ => havoc_allystar(state, data),
    }

    // Fix length and checksum (Fletcher-16, same as UBX)
    checksums::fix_allystar_length_and_checksum(data);
}

/// Mutate message class
#[inline(always)]
fn mutate_class<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 3 {
        return;
    }

    if state.rand_mut().next() % 2 == 0 {
        data[2] = ALLY_CLASSES[(state.rand_mut().next() as usize) % ALLY_CLASSES.len()];
    } else {
        data[2] = state.rand_mut().next() as u8;
    }
}

/// Mutate message ID based on class
#[inline(always)]
fn mutate_message_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    if state.rand_mut().next() % 2 == 0 {
        match data[2] {
            0x01 => data[3] = ALLY_NAV_IDS[(state.rand_mut().next() as usize) % ALLY_NAV_IDS.len()],
            0x06 => data[3] = ALLY_CFG_IDS[(state.rand_mut().next() as usize) % ALLY_CFG_IDS.len()],
            0x0a => data[3] = ALLY_MON_IDS[(state.rand_mut().next() as usize) % ALLY_MON_IDS.len()],
            0x02 => data[3] = ALLY_RXM_IDS[(state.rand_mut().next() as usize) % ALLY_RXM_IDS.len()],
            0x05 => data[3] = (state.rand_mut().next() % 2) as u8, // ACK/NAK
            _ => data[3] = state.rand_mut().next() as u8,
        }
    } else {
        data[3] = state.rand_mut().next() as u8;
    }
}

/// Corrupt length field
#[inline(always)]
fn mutate_length_field<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 6 {
        return;
    }

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => { data[4] = 0; data[5] = 0; }
        1 => { data[4] = 0xFF; data[5] = 0xFF; }
        2 => {
            let actual_payload = data.len().saturating_sub(8);
            let fake_len = actual_payload + 100;
            data[4] = (fake_len & 0xFF) as u8;
            data[5] = ((fake_len >> 8) & 0xFF) as u8;
        }
        3 => { data[4] = 1; data[5] = 0; }
        4 => { data[4] = 0xFF; data[5] = 0x7F; }
        _ => {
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
    if len < 14 {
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
            if pos + 4 <= len - 2 {
                data[pos..pos + 4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
            }
        }
        1 => {
            if pos + 4 <= len - 2 {
                data[pos..pos + 4].copy_from_slice(&[0x00, 0x00, 0x00, 0x80]);
            }
        }
        2 => {
            if pos + 4 <= len - 2 {
                data[pos..pos + 4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0x7F]);
            }
        }
        3 => {
            if pos + 2 <= len - 2 {
                data[pos..pos + 2].copy_from_slice(&[0xFF, 0xFF]);
            }
        }
        4 => {
            if pos + 4 <= len - 2 {
                data[pos..pos + 4].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            }
        }
        _ => {
            if pos + 4 <= len - 2 {
                for i in 0..4 {
                    data[pos + i] = state.rand_mut().next() as u8;
                }
            }
        }
    }
}

/// Inject NAV-PVT fields (class 0x01, ID 0xC1)
/// Payload layout from driver_allystar.c msg_nav_pvt (~line 1118)
#[inline(always)]
fn inject_nav_pvt_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 96 { // 8 header/checksum + 88 payload minimum
        return;
    }

    data[2] = 0x01; // NAV class
    data[3] = 0xC1; // PVT ID

    let p = 6; // payload start

    // iTOW (offset 0, 4 bytes)
    let itow = state.rand_mut().next() as u32;
    data[p..p + 4].copy_from_slice(&itow.to_le_bytes());

    // year (offset 4, 2 bytes)
    let year: u16 = match state.rand_mut().next() % 5 {
        0 => 0,
        1 => 9999,
        2 => 1969,
        3 => 2024,
        _ => state.rand_mut().next() as u16,
    };
    data[p + 4..p + 6].copy_from_slice(&year.to_le_bytes());

    // month (offset 6)
    data[p + 6] = match state.rand_mut().next() % 3 {
        0 => 0, 1 => 13, _ => ((state.rand_mut().next() % 12) + 1) as u8,
    };
    // day (offset 7)
    data[p + 7] = match state.rand_mut().next() % 3 {
        0 => 0, 1 => 32, _ => ((state.rand_mut().next() % 28) + 1) as u8,
    };

    // fixType (offset 20) - values 0-7 handled in driver, 8+ hits default
    data[p + 20] = match state.rand_mut().next() % 4 {
        0 => (state.rand_mut().next() % 8) as u8,
        1 => 0xFF,
        2 => 8,
        _ => state.rand_mut().next() as u8,
    };

    // numSV (offset 23)
    data[p + 23] = match state.rand_mut().next() % 3 {
        0 => 0,
        1 => 255,
        _ => (state.rand_mut().next() % 32) as u8,
    };

    // lon (offset 24, i32, 1e-7 deg)
    let lon: i32 = match state.rand_mut().next() % 3 {
        0 => 1_800_000_001,
        1 => -1_800_000_001,
        _ => (state.rand_mut().next() as i32) % 1_800_000_000,
    };
    data[p + 24..p + 28].copy_from_slice(&lon.to_le_bytes());

    // lat (offset 28, i32, 1e-7 deg)
    let lat: i32 = match state.rand_mut().next() % 3 {
        0 => 900_000_001,
        1 => -900_000_001,
        _ => (state.rand_mut().next() as i32) % 900_000_000,
    };
    data[p + 28..p + 32].copy_from_slice(&lat.to_le_bytes());
}

/// Inject NAV-POSLLH fields (class 0x01, ID 0x02)
/// 28-byte payload: iTOW(4) lon(4) lat(4) altHAE(4) altMSL(4) hAcc(4) vAcc(4)
#[inline(always)]
fn inject_nav_posllh_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 36 { // 8 + 28
        return;
    }

    data[2] = 0x01; // NAV class
    data[3] = 0x02; // POSLLH ID

    let p = 6;

    // iTOW
    let itow = state.rand_mut().next() as u32;
    data[p..p + 4].copy_from_slice(&itow.to_le_bytes());

    // lon (1e-7 deg)
    let lon: i32 = match state.rand_mut().next() % 3 {
        0 => i32::MAX,
        1 => i32::MIN,
        _ => state.rand_mut().next() as i32,
    };
    data[p + 4..p + 8].copy_from_slice(&lon.to_le_bytes());

    // lat (1e-7 deg)
    let lat: i32 = match state.rand_mut().next() % 3 {
        0 => i32::MAX,
        1 => i32::MIN,
        _ => state.rand_mut().next() as i32,
    };
    data[p + 8..p + 12].copy_from_slice(&lat.to_le_bytes());

    // altHAE (mm)
    let alt: i32 = match state.rand_mut().next() % 3 {
        0 => i32::MAX,
        1 => i32::MIN,
        _ => state.rand_mut().next() as i32,
    };
    data[p + 12..p + 16].copy_from_slice(&alt.to_le_bytes());
}

/// Inject CFG message fields
#[inline(always)]
fn inject_cfg_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 12 {
        return;
    }

    data[2] = 0x06; // CFG class
    data[3] = ALLY_CFG_IDS[(state.rand_mut().next() as usize) % ALLY_CFG_IDS.len()];

    if len >= 14 {
        let key = state.rand_mut().next() as u32;
        data[6..10].copy_from_slice(&key.to_le_bytes());
    }
}

/// Corrupt sync bytes
#[inline(always)]
fn corrupt_sync<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 2 {
        return;
    }

    let corruption = state.rand_mut().next() % 4;
    match corruption {
        0 => data[0] = 0xF0, // Off by one
        1 => data[1] = 0xDA, // Off by one
        2 => { data[0] = 0xD9; data[1] = 0xF1; } // Swapped
        _ => data[0] = state.rand_mut().next() as u8,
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

    let values: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
    data[pos] = values[(state.rand_mut().next() as usize) % values.len()];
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

    let pos = payload_start + (((state.rand_mut().next() as usize) % (payload_end - payload_start)) & !1);
    if pos + 2 > len - 2 {
        return;
    }

    let mutation = state.rand_mut().next() % 8;
    match mutation {
        0 => { data[pos] = 0xFF; data[pos + 1] = 0x7F; }
        1 => { data[pos] = 0x00; data[pos + 1] = 0x80; }
        2 => { data[pos] = 0xFF; data[pos + 1] = 0xFF; }
        3 => { data[pos] = 0x00; data[pos + 1] = 0x00; }
        4 => { data[pos] = 0x01; data[pos + 1] = 0x00; }
        5 => { data[pos] = 0xFE; data[pos + 1] = 0xFF; }
        _ => {
            data[pos] = state.rand_mut().next() as u8;
            data[pos + 1] = state.rand_mut().next() as u8;
        }
    }
}

/// AFL-style havoc mutation on Allystar packet
#[inline(always)]
fn havoc_allystar<S: HasRand>(state: &mut S, data: &mut [u8]) {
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
                // Random byte flip in payload
                if len > 8 {
                    let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] = state.rand_mut().next() as u8;
                }
            }
            5 => {
                // Bit flip
                if len > 8 {
                    let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] ^= 1 << (state.rand_mut().next() % 8);
                }
            }
            6 => {
                // Arithmetic
                if len > 8 {
                    let pos = 6 + ((state.rand_mut().next() as usize) % (len - 8));
                    data[pos] = data[pos].wrapping_add(((state.rand_mut().next() % 254) + 1) as u8);
                }
            }
            _ => mutate_boundary_values(state, data),
        }
    }
}
