//! NMEA 0183 protocol mutations - Optimized for speed
//!
//! NMEA format: $TALKER,field1,field2,...,fieldN*XX<CR><LF>
//! - Starts with $ or !
//! - Talker ID (2 chars) + Sentence type (3 chars)
//! - Comma-separated fields
//! - Ends with *XX checksum (XOR of bytes between $ and *)

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;
use super::checksums;

/// Maximum number of commas to track (NMEA sentences rarely exceed 20 fields)
const MAX_COMMAS: usize = 32;

/// GPSD-specific satellite count boundary values as ASCII strings.
/// field[] OOB at count > 19, skyview[] OOB at count > 184 (MAXCHANNELS).
const HIGH_COUNTS: &[&[u8]] = &[
    b"19", b"20", b"21", b"25", b"50", b"99",
    b"183", b"184", b"185", b"200", b"230", b"255",
    b"999", b"9999",
];

/// Format string specifiers safe for NMEA fields (no comma, no asterisk).
/// Finding #25: %p/%n in PGRMT flows through json_stringify -> vsnprintf.
const FMT_STRINGS: &[&[u8]] = &[
    b"%p",  b"%s",  b"%n",  b"%x",  b"%d",
    b"%p%p%p%p%p",
    b"%1$p", b"%2$p", b"%3$p", b"%10$p", b"%20$p",
    b"%1$n", b"%2$n", b"%3$n",
    b"%1$s", b"%2$s",
    b"AAAA%p%p%p",
    b"%p|%p|%p|%p",
];

/// High-risk NMEA sentence bodies that reach proven-vulnerable code paths.
/// These proprietary sentences trigger Ashtech/Garmin/STI drivers.
/// NOTE: PASHR,SAT excluded - it's a known bug (Finding #8/#29) that floods
/// the crash queue with duplicates, drowning out exploration of new paths.
const HIGH_RISK_SENTENCES: &[&[u8]] = &[
    b"PASHR,RID",   // Ashtech driver trigger -> DEVICEID_SET
    b"PGRMT",       // Finding #25 - format string via subtype
    b"PGRMC",       // Garmin driver trigger -> DEVICEID_SET
    b"PSTI,033",    // Finding #20 - field[24] OOB in STI driver
    b"GPGSV",       // Finding #17-#19 - GSV satellite parsing loops
    b"GPGSA",       // GSA has per-satellite PRN fields
    b"PXDR",        // XDR environmental data, variable field count
];

/// NMEA talker IDs for mutation
const TALKER_IDS: &[&[u8]] = &[
    b"GP", b"GN", b"GL", b"GA", b"GB", b"GQ", b"GI", b"BD", b"QZ",
    b"LC", b"EC", b"CD", b"TI", b"YX", b"II", b"WI", b"IN", b"HC",
    b"AI", b"AB", b"AD", b"AN", b"AR", b"AS", b"AT", b"AX",
];

/// NMEA sentence types for mutation
const SENTENCE_TYPES: &[&[u8]] = &[
    b"GGA", b"GLL", b"GSA", b"GSV", b"RMC", b"VTG", b"ZDA",
    b"HDT", b"ROT", b"DBT", b"DPT", b"MTW", b"MWV", b"VHW",
    b"VDM", b"VDO", b"TXT", b"GBS", b"GST", b"GRS", b"DTM",
];

/// Find comma positions without heap allocation
/// Returns (comma_positions, count)
#[inline(always)]
fn find_commas(data: &[u8]) -> ([usize; MAX_COMMAS], usize) {
    let mut commas = [0usize; MAX_COMMAS];
    let mut count = 0;

    for (i, &b) in data.iter().enumerate() {
        if b == b',' && count < MAX_COMMAS {
            commas[count] = i;
            count += 1;
        }
    }

    (commas, count)
}

/// Mutate NMEA sentence
#[inline(always)]
pub fn mutate_nmea<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    let mutation = state.rand_mut().next() % 15;

    match mutation {
        0 => mutate_talker_id(state, data),
        1 => mutate_sentence_type(state, data),
        2 => mutate_field_value(state, data),
        3 => mutate_field_count(state, data),
        4 => mutate_coordinates(state, data),
        5 => mutate_timestamp(state, data),
        6 => mutate_field_length(state, data),
        7 => mutate_special_chars(state, data),
        8 => corrupt_structure(state, data),
        9 => mutate_numeric_field(state, data),
        10 => havoc_nmea(state, data),
        // New vulnerability-targeted mutations (weight ~27% = 4/15)
        11 | 12 => mutate_high_risk_sentence(state, data),
        13 => mutate_format_string(state, data),
        _ => mutate_satellite_count(state, data),
    }

    // Always fix checksum after mutation
    checksums::fix_nmea_checksum(data);
}

/// Mutate AIVDM (AIS) sentence
#[inline(always)]
pub fn mutate_aivdm<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 15 {
        return;
    }

    let mutation = state.rand_mut().next() % 7;

    match mutation {
        0 => mutate_ais_payload(state, data),
        1 => mutate_field_value(state, data),
        2 => mutate_ais_message_type(state, data),
        3 | 4 => mutate_numeric_field(state, data),
        // New: structure-aware AIS count field mutation (weight ~29% = 2/7)
        _ => mutate_ais_count_fields(state, data),
    }

    checksums::fix_nmea_checksum(data);
}

/// Replace talker ID with random valid ID
#[inline(always)]
fn mutate_talker_id<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 3 || (data[0] != b'$' && data[0] != b'!') {
        return;
    }

    let id = TALKER_IDS[(state.rand_mut().next() as usize) % TALKER_IDS.len()];
    data[1] = id[0];
    data[2] = id[1];
}

/// Replace sentence type
#[inline(always)]
fn mutate_sentence_type<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.len() < 6 || (data[0] != b'$' && data[0] != b'!') {
        return;
    }

    let stype = SENTENCE_TYPES[(state.rand_mut().next() as usize) % SENTENCE_TYPES.len()];
    if data.len() >= 3 + stype.len() {
        data[3..3 + stype.len()].copy_from_slice(stype);
    }
}

/// Mutate a random field value (no heap allocation)
#[inline(always)]
fn mutate_field_value<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    let (commas, count) = find_commas(data);

    if count < 2 {
        return;
    }

    // Pick a random field
    let field_idx = (state.rand_mut().next() as usize) % (count - 1);
    let start = commas[field_idx] + 1;
    let end = commas[field_idx + 1];

    if start >= end || end > len {
        return;
    }

    // Mutate the field
    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => {
            // Empty field
            for i in start..end {
                data[i] = b',';
            }
        }
        1 => {
            // Random digits
            for i in start..end {
                data[i] = b'0' + ((state.rand_mut().next() % 10) as u8);
            }
        }
        2 => {
            // Very large number
            if end - start >= 6 {
                data[start..start + 6].copy_from_slice(b"999999");
            }
        }
        3 => {
            // Negative number
            if start < end {
                data[start] = b'-';
            }
        }
        4 => {
            // Invalid chars
            for i in start..end {
                data[i] = state.rand_mut().next() as u8;
            }
        }
        _ => {
            // Decimal overflow
            if end - start >= 4 {
                data[start..start + 4].copy_from_slice(b"0.00");
            }
        }
    }
}

/// Add or remove fields
#[inline(always)]
fn mutate_field_count<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // Find a random position and insert/remove a comma
    let pos = (state.rand_mut().next() as usize) % len;
    if state.rand_mut().next() % 2 == 0 {
        // Insert comma
        data[pos] = b',';
    } else {
        // Remove comma (replace with digit)
        if data[pos] == b',' {
            data[pos] = b'0';
        }
    }
}

/// Mutate coordinate fields (lat/lon)
#[inline(always)]
fn mutate_coordinates<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();

    // Look for coordinate patterns (DDMM.MMMM or DDDMM.MMMM)
    for i in 0..len.saturating_sub(10) {
        if data[i].is_ascii_digit() && i + 4 < len && data[i + 4] == b'.' {
            // Found potential coordinate
            let mutation = state.rand_mut().next() % 4;
            match mutation {
                0 => {
                    // Invalid latitude (>90)
                    data[i] = b'9';
                    data[i + 1] = b'9';
                }
                1 => {
                    // Invalid longitude (>180)
                    data[i] = b'1';
                    data[i + 1] = b'9';
                    data[i + 2] = b'9';
                }
                2 => {
                    // Negative (should use N/S/E/W)
                    if i > 0 {
                        data[i - 1] = b'-';
                    }
                }
                _ => {
                    // Random digits
                    for j in 0..4 {
                        if i + j < len {
                            data[i + j] = b'0' + ((state.rand_mut().next() % 10) as u8);
                        }
                    }
                }
            }
            break;
        }
    }
}

/// Mutate timestamp fields (HHMMSS.sss)
#[inline(always)]
fn mutate_timestamp<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();

    // Look for timestamp pattern
    for i in 0..len.saturating_sub(8) {
        // Check for HHMMSS pattern (6 digits followed by . or ,)
        if data[i..i + 6].iter().all(|&b| b.is_ascii_digit()) {
            if i + 6 < len && (data[i + 6] == b'.' || data[i + 6] == b',') {
                let mutation = state.rand_mut().next() % 4;
                match mutation {
                    0 => {
                        // Invalid hour (>23)
                        data[i] = b'2';
                        data[i + 1] = b'5';
                    }
                    1 => {
                        // Invalid minute (>59)
                        data[i + 2] = b'7';
                        data[i + 3] = b'0';
                    }
                    2 => {
                        // Invalid second (>59)
                        data[i + 4] = b'8';
                        data[i + 5] = b'0';
                    }
                    _ => {
                        // All 9s
                        for j in 0..6 {
                            data[i + j] = b'9';
                        }
                    }
                }
                break;
            }
        }
    }
}

/// Create overly long fields (no heap allocation)
#[inline(always)]
fn mutate_field_length<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    let (commas, count) = find_commas(data);

    if count < 2 {
        return;
    }

    let field_idx = (state.rand_mut().next() as usize) % (count - 1);
    let start = commas[field_idx] + 1;
    let end = commas[field_idx + 1].min(len);

    // Fill field with repeating character
    let fill_char = b"AAAA9999....----"[(state.rand_mut().next() as usize) % 16];
    for i in start..end {
        data[i] = fill_char;
    }
}

/// Inject special characters
#[inline(always)]
fn mutate_special_chars<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 5 {
        return;
    }

    let pos = 1 + ((state.rand_mut().next() as usize) % (len - 2));

    let special = [b'\r', b'\n', b'\0', b'$', b'!', b'*', b'\\', 0xFF, 0x00, 0x1B];
    data[pos] = special[(state.rand_mut().next() as usize) % special.len()];
}

/// Corrupt NMEA structure
#[inline(always)]
fn corrupt_structure<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 5 {
        return;
    }

    let corruption = state.rand_mut().next() % 5;
    match corruption {
        0 => data[0] = b'%', // Wrong start char
        1 => {
            // Remove checksum delimiter
            if let Some(pos) = data.iter().position(|&b| b == b'*') {
                data[pos] = b',';
            }
        }
        2 => {
            // Double start char
            data[1] = b'$';
        }
        3 => {
            // Wrong case
            for i in 1..6.min(len) {
                if data[i].is_ascii_uppercase() {
                    data[i] = data[i].to_ascii_lowercase();
                }
            }
        }
        _ => {
            // Missing terminator
            if len > 2 {
                data[len - 1] = b'X';
                data[len - 2] = b'X';
            }
        }
    }
}

/// Mutate numeric fields with interesting values
#[inline(always)]
fn mutate_numeric_field<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();

    // Find sequences of digits
    let mut i = 0;
    while i < len {
        if data[i].is_ascii_digit() {
            let start = i;
            while i < len && (data[i].is_ascii_digit() || data[i] == b'.') {
                i += 1;
            }
            let end = i;

            if end - start >= 2 {
                let mutation = state.rand_mut().next() % 4;
                match mutation {
                    0 => {
                        // All zeros
                        for j in start..end {
                            if data[j] != b'.' {
                                data[j] = b'0';
                            }
                        }
                    }
                    1 => {
                        // All nines
                        for j in start..end {
                            if data[j] != b'.' {
                                data[j] = b'9';
                            }
                        }
                    }
                    2 => {
                        // Scientific notation
                        if end - start >= 4 && start + 2 < len {
                            data[start + 1] = b'E';
                            data[start + 2] = b'+';
                        }
                    }
                    _ => {
                        // Random
                        for j in start..end {
                            if data[j] != b'.' {
                                data[j] = b'0' + ((state.rand_mut().next() % 10) as u8);
                            }
                        }
                    }
                }
                break;
            }
        }
        i += 1;
    }
}

/// Mutate AIS payload (6-bit encoded) - no heap allocation
#[inline(always)]
fn mutate_ais_payload<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    let (commas, count) = find_commas(data);

    if count < 6 {
        return;
    }

    let start = commas[4] + 1;
    let end = commas[5];

    if start >= end || end > len {
        return;
    }

    // AIS uses 6-bit ASCII armor (characters 0-W, plus some special)
    // Valid range is 0x30-0x57 and 0x60-0x77
    for i in start..end {
        if state.rand_mut().next() % 4 == 0 {
            // Generate valid 6-bit armored character
            let val = state.rand_mut().next() % 64;
            data[i] = if val < 40 {
                0x30 + (val as u8)
            } else {
                0x60 + ((val - 40) as u8)
            };
        }
    }
}

/// Mutate AIS message type (first 6 bits of payload) - no heap allocation
#[inline(always)]
fn mutate_ais_message_type<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    let (commas, count) = find_commas(data);

    if count < 6 {
        return;
    }

    let start = commas[4] + 1;
    if start >= len {
        return;
    }

    // First character encodes message type (1-27)
    let msg_type = ((state.rand_mut().next() % 27) + 1) as u8;
    data[start] = if msg_type < 40 {
        0x30 + msg_type
    } else {
        0x60 + (msg_type - 40)
    };
}

// ---- Vulnerability-targeted mutations (Changes 2, 3, 6) ----

/// Replace sentence body with a high-risk proprietary sentence template.
/// Targets proven-vulnerable code paths (PASHR,SAT/PGRMT/PSTI etc).
#[inline(always)]
fn mutate_high_risk_sentence<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 15 || (data[0] != b'$' && data[0] != b'!') {
        return;
    }

    let template = HIGH_RISK_SENTENCES[state.rand_mut().next() as usize % HIGH_RISK_SENTENCES.len()];

    // Find checksum delimiter
    let star = match data.iter().position(|&b| b == b'*') {
        Some(p) => p,
        None => return,
    };

    // We need to fit: $ + template + extra_fields + *XX\r\n
    // Overwrite from data[1] to star with the template + filler fields
    let available = star - 1; // bytes between $ and *
    if available < template.len() {
        return;
    }

    // Write template starting at data[1]
    data[1..1 + template.len()].copy_from_slice(template);

    // Fill remaining space with comma-separated filler
    let remaining_start = 1 + template.len();
    if remaining_start < star {
        // Add comma after template if not already there
        data[remaining_start] = b',';
        // Fill rest with digits and commas to create fields
        for i in (remaining_start + 1)..star {
            if (i - remaining_start) % 4 == 0 {
                data[i] = b',';
            } else {
                data[i] = b'0' + ((state.rand_mut().next() % 10) as u8);
            }
        }
    }

    // For PGRMT, inject format string in field[1]
    if template == b"PGRMT" {
        let pgrmt_end = 1 + template.len();
        if pgrmt_end < star {
            data[pgrmt_end] = b',';
            let fmt = FMT_STRINGS[state.rand_mut().next() as usize % FMT_STRINGS.len()];
            let fmt_end = (pgrmt_end + 1 + fmt.len()).min(star);
            let copy_len = fmt_end - pgrmt_end - 1;
            if copy_len <= fmt.len() {
                data[pgrmt_end + 1..pgrmt_end + 1 + copy_len].copy_from_slice(&fmt[..copy_len]);
            }
        }
    }
}

/// Specifically find and amplify satellite count fields in NMEA sentences.
/// Targets the numeric field that controls loop iteration counts.
/// NOTE: Skips PASHR,SAT (known bug #29 floods crash queue with duplicates).
#[inline(always)]
fn mutate_satellite_count<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // Skip PASHR,SAT - it's a known bug that drowns out new findings
    if len >= 12 && &data[1..10] == b"PASHR,SAT" {
        // Fall back to generic numeric mutation instead
        return mutate_numeric_field(state, data);
    }

    let (commas, count) = find_commas(data);
    if count < 3 {
        return;
    }

    // For GSV: count is field[3] (total sats) - between comma[2] and comma[3]
    // For GSA: many PRN fields starting at field[3]
    // For PSTI,033: field[24] OOB
    // Strategy: find a numeric field and replace with a high count value

    // Pick which field to target - prefer fields 2 and 3 (common count positions)
    let target_field = if state.rand_mut().next() % 3 == 0 {
        // Random field
        (state.rand_mut().next() as usize) % count.saturating_sub(1)
    } else {
        // Target field 2 or 3 (common count positions)
        (1 + (state.rand_mut().next() as usize % 2)).min(count.saturating_sub(2))
    };

    let start = commas[target_field] + 1;
    let end = if target_field + 1 < count {
        commas[target_field + 1]
    } else {
        // Last field before checksum
        data.iter().position(|&b| b == b'*').unwrap_or(len)
    };

    if start >= end || end > len {
        return;
    }

    let high_count = HIGH_COUNTS[state.rand_mut().next() as usize % HIGH_COUNTS.len()];
    let field_len = end - start;
    let copy_len = high_count.len().min(field_len);

    // Write count value into field, pad with spaces if field is longer
    data[start..start + copy_len].copy_from_slice(&high_count[..copy_len]);
    for i in (start + copy_len)..end {
        data[i] = b' '; // space-pad (atoi stops at non-digit, so this is fine)
    }
}

/// Inject format string specifiers into NMEA field values.
/// Finding #25: %p/%n in PGRMT flows through json_stringify -> vsnprintf.
#[inline(always)]
fn mutate_format_string<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    let (commas, count) = find_commas(data);
    if count < 2 {
        return;
    }

    // Pick a field to inject format string into
    // Prefer field[1] (PGRMT subtype field) but also try others
    let target_field = if state.rand_mut().next() % 2 == 0 && count >= 2 {
        0 // field[1] - right after sentence type
    } else {
        (state.rand_mut().next() as usize) % count.saturating_sub(1)
    };

    let start = commas[target_field] + 1;
    let end = if target_field + 1 < count {
        commas[target_field + 1]
    } else {
        data.iter().position(|&b| b == b'*').unwrap_or(len)
    };

    if start >= end || end > len {
        return;
    }

    let fmt = FMT_STRINGS[state.rand_mut().next() as usize % FMT_STRINGS.len()];
    let field_len = end - start;
    let copy_len = fmt.len().min(field_len);

    data[start..start + copy_len].copy_from_slice(&fmt[..copy_len]);
    // Fill rest with harmless chars
    for i in (start + copy_len)..end {
        data[i] = b'X';
    }
}

/// Structure-aware AIS count field mutation.
/// Targets 5-bit count fields in AIS Type 6/8 messages (DAC=1, FID=25/17/27).
/// Findings #14,#15,#16: count overflows in specific DAC/FID combinations.
#[inline(always)]
fn mutate_ais_count_fields<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    let (commas, count) = find_commas(data);

    if count < 6 {
        return;
    }

    // AIS payload is between comma[4] and comma[5]
    let start = commas[4] + 1;
    let end = commas[5];

    if start >= end || end > len || end - start < 20 {
        return; // Need enough payload bytes for header + DAC + FID + count
    }

    // AIS 6-bit armored encoding: each char encodes 6 bits
    // char -> 6-bit value: if c >= 96 then c - 56, else c - 48
    // 6-bit value -> char: if v >= 40 then v + 56, else v + 48

    // Helper: encode 6-bit value to armored ASCII char
    let encode_6bit = |v: u8| -> u8 {
        let v = v & 0x3F; // mask to 6 bits
        if v >= 40 { v + 56 } else { v + 48 }
    };

    // We need to set specific bit fields in the AIS payload:
    // Bits 0-5: message type (6=addressed, 8=broadcast)
    // For Type 6: DAC at bits 72-81 (10 bits), FID at bits 82-87 (6 bits)
    // For Type 8: DAC at bits 40-49 (10 bits), FID at bits 50-55 (6 bits)
    //
    // Since each armored char = 6 bits:
    // char[0] = bits 0-5 (message type)
    // For Type 8: char[6..9] contain DAC+FID area
    //   bits 36-41 = char[6], bits 42-47 = char[7], bits 48-53 = char[8], bits 54-59 = char[9]
    //   DAC (bits 40-49): spans char[6](bits 4-5) + char[7](all) + char[8](bits 0-1)
    //   FID (bits 50-55): char[8](bits 2-5) + char[9](bits 0-1)

    let payload_len = end - start;

    // Choose attack: Type 8 is simpler (no destination MMSI to worry about)
    let attack = state.rand_mut().next() % 3;

    match attack {
        0 => {
            // Type 8, DAC=1, FID=25 (cargo count overflow)
            // Set message type = 8 in char[0]
            if payload_len > 12 {
                data[start] = encode_6bit(8);
                // Set DAC=1, FID=25 in the appropriate character positions
                // For Type 8: after 2-bit repeat + 30-bit MMSI = 40 bits before DAC
                // char[6] = bits 36-41, char[7] = bits 42-47, char[8] = bits 48-53
                // DAC bits 40-49: last 2 bits of char[6] + all of char[7] + first 2 bits of char[8]
                // DAC=1 = 0b0000000001
                // FID=25 = 0b011001
                // Set char[6] with last 2 bits = 00 (DAC high bits)
                data[start + 6] = encode_6bit(0b000000);
                // char[7] = middle 6 bits of DAC=1 -> 0b000000 (bits 2-7 of DAC)
                data[start + 7] = encode_6bit(0b000001);
                // char[8] = last 2 bits of DAC (01) + first 4 bits of FID (0110) = 0b010110
                data[start + 8] = encode_6bit(0b010110);
                // char[9] = last 2 bits of FID (01) + 4 bits of data
                data[start + 9] = encode_6bit(0b010000 | (state.rand_mut().next() as u8 & 0x0F));

                // Now corrupt the count field deeper in the payload
                // For DAC1 FID25: cargos count is at a specific offset
                // Set bytes after the header to have high count values
                if payload_len > 16 {
                    let count_char = start + 14 + (state.rand_mut().next() as usize % 4);
                    if count_char < end {
                        // Set to high 5-bit values (28-31) to overflow cargo array
                        data[count_char] = encode_6bit(28 + (state.rand_mut().next() as u8 % 4));
                    }
                }
            }
        }
        1 => {
            // Type 8, DAC=1, FID=17 (target count overflow)
            if payload_len > 12 {
                data[start] = encode_6bit(8);
                data[start + 6] = encode_6bit(0b000000);
                data[start + 7] = encode_6bit(0b000001);
                // FID=17 = 0b010001
                // char[8] = last 2 bits of DAC (01) + first 4 bits of FID (0100) = 0b010100
                data[start + 8] = encode_6bit(0b010100);
                // char[9] = last 2 bits of FID (01) + 4 bits of data
                data[start + 9] = encode_6bit(0b010000 | (state.rand_mut().next() as u8 & 0x0F));

                // Corrupt target count field
                if payload_len > 14 {
                    let count_char = start + 12 + (state.rand_mut().next() as usize % 3);
                    if count_char < end {
                        // Set high values for target count (4-7 to overflow)
                        data[count_char] = encode_6bit(4 + (state.rand_mut().next() as u8 % 28));
                    }
                }
            }
        }
        _ => {
            // Type 6, DAC=1, FID=27 (waypoint count overflow)
            if payload_len > 16 {
                data[start] = encode_6bit(6);
                // Type 6 has: 2-bit repeat + 30-bit MMSI + 2-bit seqno + 30-bit dest_MMSI
                //   + 1-bit retransmit + 1-bit spare = 66 bits before DAC
                // char[11] = bits 66-71, contains start of DAC
                // DAC bits 72-81, FID bits 82-87
                // char[12] = bits 72-77 (first 6 bits of DAC)
                // char[13] = bits 78-83 (last 4 of DAC + first 2 of FID)
                // DAC=1 = 0b0000000001
                data[start + 12] = encode_6bit(0b000000); // first 6 bits of DAC
                // char[13] = last 4 bits of DAC (0001) + first 2 bits of FID
                // FID=27 = 0b011011
                data[start + 13] = encode_6bit(0b000101); // 0001 + 01
                // char[14] = last 4 bits of FID (1011) + 2 bits spare
                data[start + 14] = encode_6bit(0b101100);

                // Corrupt waypoint count
                if payload_len > 18 {
                    let count_char = start + 16 + (state.rand_mut().next() as usize % 3);
                    if count_char < end {
                        // High waypoint count (16-31)
                        data[count_char] = encode_6bit(16 + (state.rand_mut().next() as u8 % 16));
                    }
                }
            }
        }
    }
}

/// AFL-style havoc mutation on NMEA sentence
#[inline(always)]
fn havoc_nmea<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 10 {
        return;
    }

    // Find the content area (between $ and *)
    let start = data.iter().position(|&b| b == b'$' || b == b'!').unwrap_or(0) + 1;
    let end = data.iter().position(|&b| b == b'*').unwrap_or(len);
    if end <= start {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 2) as usize;
    for _ in 0..iterations {
        let op = state.rand_mut().next() % 8;
        match op {
            0 => mutate_talker_id(state, data),
            1 => mutate_sentence_type(state, data),
            2 => mutate_field_value(state, data),
            3 => mutate_coordinates(state, data),
            4 => {
                let pos = start + ((state.rand_mut().next() as usize) % (end - start));
                data[pos] = state.rand_mut().next() as u8;
            }
            5 => {
                let pos = start + ((state.rand_mut().next() as usize) % (end - start));
                data[pos] ^= 1 << (state.rand_mut().next() % 8);
            }
            6 => mutate_special_chars(state, data),
            _ => mutate_numeric_field(state, data),
        }
    }
}
