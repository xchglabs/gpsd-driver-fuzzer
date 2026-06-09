use libafl::state::HasRand;
use libafl_bolts::rands::Rand;
use std::num::NonZeroUsize;

// Use checksum functions from the new mutations module
use crate::mutations::checksums::fix_nmea_checksum;

/// Corrupt NMEA checksum by XORing with random value
#[inline(always)]
fn corrupt_nmea_checksum<S: HasRand>(state: &mut S, data: &mut [u8]) {
    // Find * and corrupt the checksum bytes after it
    if let Some(star_pos) = data.iter().position(|&b| b == b'*') {
        if star_pos + 2 < data.len() {
            let corrupt_val = (state.rand_mut().next() & 0xFF) as u8;
            data[star_pos + 1] ^= corrupt_val;
        }
    }
}

#[derive(Copy, Clone)]
pub enum MutationType {
    Addition, 
    Subtraction,
    Division,
    Multiplication,
    Xor, 
    SwapBytes,
    BitFlip,
    InsertBytes,
    BlockSwap,
    MagicBytes,
    FixChecksum,
    MutateHeaderSwap,
    MagicBytesRandom,
    MutateRandField,
    EndianSwap,
    RandomInjection,
    MutateUnicode,
    ControlChars,
    SatelliteID,
    MutateTimeStamp,
    FieldBoundaries,
    LengthField,
}

pub const MUTATION_TYPES: [MutationType; 22] = [
    MutationType::Addition,
    MutationType::Subtraction,
    MutationType::Division,
    MutationType::Multiplication,
    MutationType::Xor,
    MutationType::SwapBytes,
    MutationType::BitFlip,
    MutationType::InsertBytes,
    MutationType::BlockSwap,
    MutationType::MagicBytes, 
    MutationType::FixChecksum,
    MutationType::MutateHeaderSwap,
    MutationType::MagicBytesRandom,
    MutationType::MutateRandField,
    MutationType::EndianSwap,
    MutationType::RandomInjection,
    MutationType::MutateUnicode,
    MutationType::ControlChars,
    MutationType::SatelliteID,
    MutationType::MutateTimeStamp,
    MutationType::FieldBoundaries,
    MutationType::LengthField,
];

/// Length field corruption - corrupts length fields in binary protocols
pub fn mutate_length_field<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 4 {
        return input;
    }
    
    // Common positions where length fields appear in GPS protocols
    let potential_length_positions = vec![
        2, 3, 4, 5, 6, 7, 8,  // Common header + length positions
        input_length.saturating_sub(4),
        input_length.saturating_sub(3),
        input_length.saturating_sub(2),
        input_length / 2,
        input_length / 3,
        input_length / 4,
    ];
    
    for &pos in &potential_length_positions {
        if pos < input_length.saturating_sub(1) {
            let mutation_type = state.rand_mut().next() % 6;
            match mutation_type {
                0 => {
                    // Set to zero (common bug trigger)
                    input[pos] = 0;
                }
                1 => {
                    // Set to maximum value
                    input[pos] = 0xFF;
                }
                2 => {
                    // Set to actual remaining length
                    let remaining = (input_length - pos - 1) as u8;
                    input[pos] = remaining;
                }
                3 => {
                    // Set to random large value
                    input[pos] = (state.rand_mut().next() % 200 + 50) as u8;
                }
                4 => {
                    // Set to negative value (if interpreted as signed)
                    input[pos] = (state.rand_mut().next() % 128 + 128) as u8;
                }
                _ => {
                    // Set to random small value
                    input[pos] = (state.rand_mut().next() % 10) as u8;
                }
            }
            break; // Only mutate one length field per call
        }
    }
    
    input
}

/// Field boundary crossing mutation - creates values that cross expected field boundaries
pub fn mutate_field_boundaries<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 8 {
        return input;
    }
    
    // Look for comma separators (NMEA) or field boundaries
    let mut field_positions = Vec::new();
    for (i, &byte) in input.iter().enumerate() {
        if byte == b',' || byte == b'*' || byte == b';' || byte == 0x00 || byte == 0xFF {
            field_positions.push(i);
        }
    }
    
    if field_positions.is_empty() {
        // No obvious field separators, create some boundaries
        let num_boundaries = (state.rand_mut().next() % 5) + 1;
        for _ in 0..num_boundaries {
            let pos = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            
            let boundary_type = state.rand_mut().next() % 4;
            match boundary_type {
                0 => input[pos] = b',',
                1 => input[pos] = b'*',
                2 => input[pos] = 0x00,
                _ => input[pos] = 0xFF,
            }
        }
    } else {
        // Corrupt existing boundaries
        let pos_idx = state.rand_mut().below(
            NonZeroUsize::new(field_positions.len()).unwrap()
        ) as usize;
        let pos = field_positions[pos_idx];
        
        let corruption_type = state.rand_mut().next() % 5;
        match corruption_type {
            0 => input[pos] = (state.rand_mut().next() % 256) as u8, // Random byte
            1 => input[pos] = b' ', // Space
            2 => input[pos] = b'\n', // Newline
            3 => input[pos] = b'\r', // Carriage return
            _ => input[pos] = b'\t', // Tab
        }
    }
    
    input
}

/// Time/date corruption mutation
pub fn mutate_timestamp<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    // Look for timestamp-like patterns and corrupt them
    for (i, window) in input.windows(6).enumerate() {
        // Look for HHMMSS pattern
        if window.iter().all(|&b| b.is_ascii_digit()) {
            let corruption_type = state.rand_mut().next() % 6;
            match corruption_type {
                0 => {
                    // Invalid hour
                    input[i] = b'2';
                    input[i + 1] = ((state.rand_mut().next() % 6) + 5) as u8 + b'0'; // 25-29
                }
                1 => {
                    // Invalid minute
                    input[i + 2] = ((state.rand_mut().next() % 4) + 6) as u8 + b'0'; // 60-69
                    input[i + 3] = ((state.rand_mut().next() % 10)) as u8 + b'0';
                }
                2 => {
                    // Invalid second
                    input[i + 4] = ((state.rand_mut().next() % 4) + 6) as u8 + b'0'; // 60-69
                    input[i + 5] = ((state.rand_mut().next() % 10)) as u8 + b'0';
                }
                3 => {
                    // Add decimal places
                    if i + 6 < input.len() {
                        input[i + 6] = b'.';
                    }
                }
                4 => {
                    // Replace with letters
                    input[i] = (state.rand_mut().next() % 26) as u8 + b'A';
                }
                _ => {
                    // Add timezone indicator
                    if i + 6 < input.len() {
                        input[i + 6] = b'Z';
                    }
                }
            }
            break; // Only corrupt one timestamp per call
        }
    }
    
    input
}

/// Satellite ID corruption - corrupts satellite PRN/ID fields
pub fn mutate_satellite_ids<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 4 {
        return input;
    }
    
    // Look for patterns that might be satellite IDs
    for i in 0..input_length.saturating_sub(2) {
        if input[i].is_ascii_digit() && input[i + 1].is_ascii_digit() {
            // Found a 2-digit number, might be a satellite ID
            if state.rand_mut().next() % 10 == 0 { // 10% chance
                let corruption_type = state.rand_mut().next() % 6;
                match corruption_type {
                    0 => {
                        // Set to 0 (invalid)
                        input[i] = b'0';
                        input[i + 1] = b'0';
                    }
                    1 => {
                        // Set to very high number
                        let high_id = (state.rand_mut().next() % 50) + 200; // 200-249
                        let high_str = format!("{:02}", high_id);
                        input[i] = high_str.bytes().nth(0).unwrap_or(b'9');
                        input[i + 1] = high_str.bytes().nth(1).unwrap_or(b'9');
                    }
                    2 => {
                        // Negative number
                        input[i] = b'-';
                        input[i + 1] = (state.rand_mut().next() % 10) as u8 + b'0';
                    }   
                    3 => {
                        // Letters instead of numbers
                        input[i] = (state.rand_mut().next() % 26) as u8 + b'A';
                        input[i + 1] = (state.rand_mut().next() % 26) as u8 + b'A';
                    }
                    4 => {
                        // Special characters
                        input[i] = b'*';
                        input[i + 1] = b'#';
                    }
                    5 => {
                        input[i] = state.rand_mut().next() as u8;
                        input[i + 1] = state.rand_mut().next() as u8;
                    }
                    _ => {
                        // Random valid-ish satellite ID
                        let sat_id = (state.rand_mut().next() % 32) + 1; // 1-32
                        let sat_str = format!("{:02}", sat_id);
                        input[i] = sat_str.bytes().nth(0).unwrap_or(b'0');
                        input[i + 1] = sat_str.bytes().nth(1).unwrap_or(b'1');
                    }
                }
                break;
            }
        }
    }
    
    input
}

/// Control character injection
pub fn mutate_control_chars<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    // Control characters that might cause issues
    let control_chars = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // NUL, SOH, STX, ETX, EOT, ENQ, ACK, BEL
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, // BS, HT, LF, VT, FF, CR, SO, SI
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, // DLE, DC1-4, NAK, SYN, ETB
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, // CAN, EM, SUB, ESC, FS, GS, RS, US
        0x7F, // DEL
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, // Extended control chars
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0xFF, // High bit set
    ];
    
    let num_injections = (state.rand_mut().next() % 5) + 1; // 1-5 injections
    
    for _ in 0..num_injections {
        let pos = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        
        let control_char = control_chars[state.rand_mut().below(
            NonZeroUsize::new(control_chars.len()).unwrap()
        ) as usize];
        
        input[pos] = control_char;
    }
    
    input
}

/// Unicode/UTF-8 corruption
pub fn mutate_unicode<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 2 {
        return input;
    }
    
    let pos = state.rand_mut().below(
        NonZeroUsize::new(input_length - 1).unwrap()
    ) as usize;
    
    let unicode_type = state.rand_mut().next() % 6;
    match unicode_type {
        0 => {
            // Invalid UTF-8 start byte
            input[pos] = 0xC0 | ((state.rand_mut().next() % 2) as u8);
        }
        1 => {
            // Overlong encoding
            input[pos] = 0xC0;
            if pos + 1 < input_length {
                input[pos + 1] = 0x80 | ((state.rand_mut().next() % 64) as u8);
            }
        }
        2 => {
            // Lonely start character
            input[pos] = 0xC0 | ((state.rand_mut().next() % 32) as u8);
        }
        3 => {
            // Invalid continuation byte
            input[pos] = 0x80 | ((state.rand_mut().next() % 64) as u8);
        }
        4 => {
            // Surrogate pairs (invalid in UTF-8)
            input[pos] = 0xED;
            if pos + 1 < input_length {
                input[pos + 1] = 0xA0 | ((state.rand_mut().next() % 32) as u8);
            }
        }
        _ => {
            // High bit patterns
            input[pos] = 0xF0 | ((state.rand_mut().next() % 8) as u8);
            if pos + 1 < input_length {
                input[pos + 1] = 0x80 | ((state.rand_mut().next() % 64) as u8);
            }
        }
    }
    
    input
}


/// Random data injection at random positions
pub fn mutate_random_injection<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    let injection_length = ((state.rand_mut().next() % 32) + 1) as usize; // 1-32 bytes
    let start_pos = state.rand_mut().below(
        NonZeroUsize::new(input_length).unwrap()
    ) as usize;
    
    for i in 0..injection_length {
        let pos = (start_pos + i) % input_length;
        input[pos] = state.rand_mut().next() as u8;
    }
    
    input
}

/// Endianness swap for binary protocols
pub fn mutate_endian_swap<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 4 {
        return input;
    }
    
    // Swap 2-byte and 4-byte values
    let swap_type = state.rand_mut().next() % 3;
    
    match swap_type {
        0 => {
            // 16-bit swaps
            for i in (0..input_length - 1).step_by(2) {
                input.swap(i, i + 1);
            }
        }
        1 => {
            // 32-bit swaps
            for i in (0..input_length - 3).step_by(4) {
                input.swap(i, i + 3);
                input.swap(i + 1, i + 2);
            }
        }
        _ => {
            // Random byte swaps within 4-byte boundaries
            let num_swaps = (state.rand_mut().next() % 8) + 1;
            for _ in 0..num_swaps {
                let start = state.rand_mut().below(
                    NonZeroUsize::new(input_length - 3).unwrap()
                ) as usize;
                let align_start = (start / 4) * 4;
                let idx1 = align_start + (state.rand_mut().next() % 4) as usize;
                let idx2 = align_start + (state.rand_mut().next() % 4) as usize;
                if idx1 < input_length && idx2 < input_length && idx1 != idx2 {
                    input.swap(idx1, idx2);
                }
            }
        }
    }
    
    input
}

/// (Somewhat) Structure-aware field corruption
pub fn mutate_structured_fields<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 8 {
        return input;
    }
    
    // Look for structured data patterns
    let input_str = String::from_utf8_lossy(input);
    
    // Find comma-separated fields (NMEA style)
    let fields: Vec<&str> = input_str.split(',').collect();
    
    if fields.len() > 2 {
        let field_idx = state.rand_mut().below(
            NonZeroUsize::new(fields.len()).unwrap()
        ) as usize;
        
        // Find the field in the original input
        let mut field_start = 0;
        for (i, field) in fields.iter().enumerate() {
            if i == field_idx {
                break;
            }
            field_start += field.len() + 1; // +1 for comma
        }
        
        let field_len = fields[field_idx].len();
        if field_start + field_len <= input_length {
            let corruption_type = state.rand_mut().next() % 8;
            match corruption_type {
                0 => {
                    // Empty field
                    for i in 0..field_len {
                        if field_start + i < input_length {
                            input[field_start + i] = b' ';
                        }
                    }
                }
                1 => {
                    // Random data
                    for i in 0..field_len {
                        if field_start + i < input_length {
                            input[field_start + i] = state.rand_mut().next() as u8;
                        }
                    }
                }
                2 => {
                    // All zeros
                    for i in 0..field_len {
                        if field_start + i < input_length {
                            input[field_start + i] = b'0';
                        }
                    }
                }
                3 => {
                    // All nines
                    for i in 0..field_len {
                        if field_start + i < input_length {
                            input[field_start + i] = b'9';
                        }
                    }
                }
                4 => {
                    // Negative sign injection
                    if field_start < input_length {
                        input[field_start] = b'-';
                    }
                }
                5 => {
                    // Decimal point corruption
                    for i in 0..field_len {
                        if field_start + i < input_length && input[field_start + i].is_ascii_digit() {
                            input[field_start + i] = b'.';
                            break;
                        }
                    }
                }
                6 => {
                    // Scientific notation
                    let mid_point = field_len / 2;
                    if field_start + mid_point < input_length {
                        input[field_start + mid_point] = b'E';
                        if field_start + mid_point + 1 < input_length {
                            input[field_start + mid_point + 1] = b'+';
                        }
                    }
                }
                _ => {
                    // Very long field (overflow attempt)
                    for i in 0..field_len {
                        if field_start + i < input_length {
                            input[field_start + i] = b'A';
                        }
                    }
                }
            }
        }
    }
    
    input
}

/// Improved magic bytes with randomization
pub fn mutate_magic_bytes_random<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    // Generate random GPS-like magic bytes
    let mutation_type = state.rand_mut().next() % 4;
    
    match mutation_type {
        0 => {
            // Random NMEA-style header
            if input_length >= 3 {
                input[0] = b'$';
                input[1] = (state.rand_mut().next() % 26) as u8 + b'A'; // Random letter
                input[2] = (state.rand_mut().next() % 26) as u8 + b'A'; // Random letter
            }
        }
        1 => {
            // Random binary sync pattern
            if input_length >= 2 {
                input[0] = state.rand_mut().next() as u8;
                input[1] = state.rand_mut().next() as u8;
                
                // Make it look more like a real sync pattern
                if state.rand_mut().next() % 2 == 0 {
                    input[0] |= 0x80; // Set high bit
                    input[1] |= 0x80;
                }
            }
        }
        2 => {
            // Random UBX-style header
            if input_length >= 4 {
                input[0] = 0xB5;
                input[1] = 0x62;
                input[2] = (state.rand_mut().next() % 0x30) as u8; // Class
                input[3] = state.rand_mut().next() as u8; // ID
            }
        }
        _ => {
            // Random control/special characters
            let num_chars = ((state.rand_mut().next() % 8) + 1) as usize;
            for i in 0..num_chars.min(input_length) {
                let char_type = state.rand_mut().next() % 4;
                input[i] = match char_type {
                    0 => (state.rand_mut().next() % 32) as u8,        // Control chars
                    1 => ((state.rand_mut().next() % 96) + 32) as u8, // Printable chars
                    2 => ((state.rand_mut().next() % 128) + 128) as u8, // High bit set
                    _ => state.rand_mut().next() as u8,               // Completely random
                };
            }
        }
    }
    
    input
}

pub fn mutate_header_swap<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 4 {
        return input;
    }
    
    // Comprehensive GPS protocol header patterns for all supported packet types
    const HEADER_PATTERNS: &[&[u8]] = &[
        // NMEA headers (Packet Type 1)
        b"$GP", b"$GN", b"$GL", b"$GA", b"$GB", b"$GQ", b"$GI", b"$BD", b"$QZ",
        b"$LC", b"$EC", b"$CD", b"$TI", b"$YX", b"$II", b"$WI", b"$IN", b"$HC",
        b"$HE", b"$HN", b"$CC", b"$CR", b"$CS", b"$CT", b"$CV", b"$CX",
        
        // NMEA 2000 headers (Packet Type 15) - CAN-based
        b"\x09\xF0", b"\x09\xF1", b"\x09\xF2", b"\x09\xF3", // PGN prefixes
        b"\x1F\x01", b"\x1F\x02", b"\x1F\x03", b"\x1F\x04", // Fast packet headers
        
        // AIVDM headers (Packet Type 2) - AIS messages
        b"!AI", b"$AI", b"!AB", b"$AB", b"!AD", b"$AD", b"!AN", b"$AN",
        b"!AR", b"$AR", b"!AS", b"$AS", b"!AT", b"$AT", b"!AX", b"$AX",
        
        // GARMINTXT headers (Packet Type 3)
        b"$PGR", b"$PGRM", b"$PGRMZ", b"$PGRMM", b"$PGRME", b"$PGRMF",
        b"$PGRMB", b"$PGRMC", b"$PGRMT", b"$PGRMO", b"$PGRMI",
        
        // SiRF headers (Packet Type 4)
        b"\xA0\xA1", // SiRF start sequence
        b"\xB0\xB3", // SiRF end sequence
        b"\xA0\xA1\x00\x02", // SiRF message header with length
        b"\xA0\xA1\x00\x08", // SiRF Nav Data
        b"\xA0\xA1\x00\x29", // SiRF Geodetic Nav Data
        
        // Zodiac headers (Packet Type 5)
        b"\xFF\x81", // Zodiac sync pattern
        b"\x81\xFF", // Alternative Zodiac sync
        b"\xFF\x81\x00", // Zodiac with message ID
        b"\xFF\x81\x01", b"\xFF\x81\x02", b"\xFF\x81\x03",
        
        // TSIP headers (Packet Type 6) - Trimble Standard Interface Protocol
        b"\x10\x03", // TSIP DLE ETX
        b"\x10\x10", // TSIP DLE stuffing
        b"\x10\x41", b"\x10\x42", b"\x10\x43", b"\x10\x45", b"\x10\x46",
        b"\x10\x47", b"\x10\x4A", b"\x10\x4B", b"\x10\x56", b"\x10\x57",
        b"\x10\x5A", b"\x10\x5B", b"\x10\x5C", b"\x10\x6D", b"\x10\x82",
        b"\x10\x83", b"\x10\x84", b"\x10\x1E", b"\x10\x1F",
        
        // Evermore headers (Packet Type 7)
        b"\xA0\xA1\x00", // Evermore sync
        b"\xA0\xA1\x00\x04", // Evermore message header
        b"\xA0\xA1\x00\x05", // Evermore position
        b"\xA0\xA1\x00\x06", // Evermore status
        
        // iTalk headers (Packet Type 8)
        b"<!", // iTalk start
        b"><", // iTalk end
        b"<!\x01", b"<!\x02", b"<!\x03", b"<!\x04", // iTalk message types
        
        // Garmin headers (Packet Type 9)
        b"\x10", // Garmin DLE
        b"@\x40", // Garmin binary
        b"$PGRM", // Garmin proprietary NMEA
        b"\x10\x00", b"\x10\x01", b"\x10\x02", b"\x10\x06", // Garmin message IDs
        
        // NavCom headers (Packet Type 10)
        b"\x02\x7D", // NavCom sync
        b"\x02\x03", // NavCom start
        b"\x02\x7D\x00", b"\x02\x7D\x01", b"\x02\x7D\x02", // NavCom message types
        
        // u-blox UBX headers (Packet Type 11)
        b"\xB5\x62", // UBX sync chars
        b"\xB5\x62\x01", // UBX-NAV
        b"\xB5\x62\x02", // UBX-RXM
        b"\xB5\x62\x04", // UBX-INF
        b"\xB5\x62\x05", // UBX-ACK
        b"\xB5\x62\x06", // UBX-CFG
        b"\xB5\x62\x09", // UBX-UPD
        b"\xB5\x62\x0A", // UBX-MON
        b"\xB5\x62\x0B", // UBX-AID
        b"\xB5\x62\x0D", // UBX-TIM
        b"\xB5\x62\x10", // UBX-ESF
        b"\xB5\x62\x13", // UBX-MGA
        b"\xB5\x62\x21", // UBX-LOG
        b"\xB5\x62\x27", // UBX-SEC
        b"\xB5\x62\x28", // UBX-HNR
        
        // SuperStar II headers (Packet Type 12)
        b"\xF1\xD9", // SuperStar II sync
        b"\xF1\xD9\x00", b"\xF1\xD9\x01", b"\xF1\xD9\x02", // Message types
        b"\xD9\xF1", // Alternative sync
        
        // Oncore headers (Packet Type 13) - Motorola
        b"\x02\x34", // Oncore sync
        b"@@", // Oncore command prefix
        b"@@A", b"@@B", b"@@C", b"@@D", b"@@E", b"@@F", // Oncore commands
        b"@@G", b"@@H", b"@@I", b"@@J", b"@@K", b"@@L",
        
        // GeoStar headers (Packet Type 14)
        b"GEOS", // GeoStar signature
        b"\x47\x45\x4F\x53", // GEOS in hex
        b"GS\x00", b"GS\x01", b"GS\x02", // GeoStar message prefixes
        
        // GREIS headers (Packet Type 16) - Javad
        b"RE", // GREIS reply
        b"ER", // GREIS error
        b"RT", // GREIS real-time
        b"RE\x00", b"RE\x01", b"RE\x02", // GREIS message types
        b"ER\x00", b"ER\x01", b"ER\x02",
        
        // SkyTraq headers (Packet Type 17)
        b"\xA0\xA1", // SkyTraq uses SiRF-like protocol
        b"\xA1\xA0", // Alternative sync
        b"\xA4\xA6", // MediaTek variation
        
        // Allystar headers (Packet Type 18)
        b"$PQTM", // Allystar proprietary
        b"$PQXF", // Allystar extended
        b"\xF1\xF2", // Allystar binary sync
        b"AS", // Allystar prefix
        
        // CASIC headers (Packet Type 19) - Chinese GNSS
        b"\xBA\xCE", // CASIC sync
        b"CAS", // CASIC text
        b"\xBA\xCE\x00", b"\xBA\xCE\x01", b"\xBA\xCE\x02", // Message types
        
        // Inertial Sense headers (Packet Type 20)
        b"UBLX", // IS signature
        b"PSTI", // IS proprietary
        b"IS", // IS prefix
        b"\x55\xBB", // IS binary sync
        
        // RTCM2 headers (Packet Type 21)
        b"\x66\x66", // RTCM 2.x preamble
        b"\x99\x99", // RTCM 2.x alternative
        b"\x66\x66\x40", // RTCM 2.x with station ID start
        
        // RTCM3 headers (Packet Type 22)
        b"\xD3\x00", // RTCM 3.x preamble
        b"\xD3\x01", b"\xD3\x02", b"\xD3\x03", // RTCM 3.x variants
        b"\xD3\x00\x13", // RTCM 3.x message 1005
        b"\xD3\x00\x1F", // RTCM 3.x message 1077
        b"\xD3\x00\x35", // RTCM 3.x message 1230
        
        // JSON headers (Packet Type 23)
        b"{\"cl", // {"class"
        b"{\"T", // {"TPV"
        b"{\"S", // {"SKY"
        b"{\"G", // {"GST"
        b"{\"A", // {"ATT"
        b"{\"W", // {"WATCH"
        b"{\"D", // {"DEVICES"
        b"{\"V", // {"VERSION"
        b"{\"E", // {"ERROR"
        
        // Additional protocol variations and proprietary formats
        b"\xC0\xC1", // Fastrax IT03
        b"\x24\x50", // Ashtech/Thales ($P)
        b"\xAA\x44", // Novatel OEM4/5/6
        b"\xAA\x45", // Novatel OEM7
        b"$PASHR", // Ashtech heading
        b"$PTNL", // Trimble Navigation
        b"$PMTK", // MediaTek proprietary
        b"$PSRF", // SiRF proprietary
        b"$PMGNST", // Magellan status
        b"$PRWIZCH", // Rockwell Collins
        b"$PSAT", // Satellite-based augmentation
        b"$PSTIS", // Starlink
        b"$PCPGPW", // Proprietary sentences
        
        // Binary sync patterns for various manufacturers
        b"\x99\x66", // iTrax03
        b"\xAA\xAA", // Generic sync pattern
        b"\x55\x55", // Generic sync pattern
        b"\xFF\xFF", // Generic sync pattern
        b"\x00\x00", // Null padding
        b"\xDE\xAD", // Deadbeef variations
        b"\xBE\xEF",
        b"\xCA\xFE",
        b"\xFA\xCE",
    ];
    
    // Select random pattern
    let pattern_idx = (state.rand_mut().next() as usize) % HEADER_PATTERNS.len();
    let pattern = HEADER_PATTERNS[pattern_idx];
    
    // Early return if pattern too large
    if pattern.len() > input_length {
        return input;
    }
    
    // 50/50 chance: beginning vs random position
    let position = if state.rand_mut().next() & 1 == 0 {
        // Place at beginning
        0
    } else {
        // Place at random position
        let max_pos = input_length - pattern.len();
        if max_pos == 0 {
            0
        } else {
            (state.rand_mut().next() as usize) % (max_pos + 1)
        }
    };
    
    // Fast copy using copy_from_slice
    unsafe {
        std::ptr::copy_nonoverlapping(
            pattern.as_ptr(),
            input.as_mut_ptr().add(position),
            pattern.len()
        );
    }
    
    input
}

pub fn mutate_addition<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    // Use state for random boolean instead of random_bool
    if state.rand_mut().next() % 2 == 0 {
        // Multiple bytes mutation
        let max_bytes = if input_length > 2 { input_length } else { 2 };
        let bytes_to_mutate: usize = (state.rand_mut().below(
            NonZeroUsize::new(max_bytes - 1).unwrap()
        ) as usize) + 2;

        for _ in 0..bytes_to_mutate {
            let index_to_mutate = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            let increment = (state.rand_mut().next() % 0xfe) as u8 + 1; // 1-254
            input[index_to_mutate] = input[index_to_mutate].wrapping_add(increment);
        }

    } else {
        // Single byte mutation
        let index_to_mutate = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        let increment = (state.rand_mut().next() % 0xfe) as u8 + 1; // 1-254
        input[index_to_mutate] = input[index_to_mutate].wrapping_add(increment);
    }
    
    input
}

pub fn mutate_subtraction<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    if state.rand_mut().next() % 2 == 0 {
        // Multiple bytes mutation
        let max_bytes = if input_length > 2 { input_length } else { 2 };
        let bytes_to_mutate: usize = (state.rand_mut().below(
            NonZeroUsize::new(max_bytes - 1).unwrap()
        ) as usize) + 2;

        for _ in 0..bytes_to_mutate {
            let index_to_mutate = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            let value = (state.rand_mut().next() % 0xfe) as u8 + 1;
            input[index_to_mutate] = input[index_to_mutate].wrapping_sub(value);
        }
    } else {
        // Single byte mutation
        let index_to_mutate = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        let value = (state.rand_mut().next() % 0xfe) as u8 + 1;
        input[index_to_mutate] = input[index_to_mutate].wrapping_sub(value);
    }
    
    input
}


pub fn mutate_division<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    if state.rand_mut().next() % 2 == 0 {
        // Multiple bytes mutation
        let max_bytes = if input_length > 2 { input_length } else { 2 };
        let bytes_to_mutate: usize = (state.rand_mut().below(
            NonZeroUsize::new(max_bytes - 1).unwrap()
        ) as usize) + 2;

        for _ in 0..bytes_to_mutate {
            let index_to_mutate = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            let divisor = (state.rand_mut().next() % 0xfe) as u8 + 1; // Avoid division by zero
            input[index_to_mutate] = input[index_to_mutate] / divisor;
        }
    } else {
        // Single byte mutation
        let index_to_mutate = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        let divisor = (state.rand_mut().next() % 0xfe) as u8 + 1; // Avoid division by zero
        input[index_to_mutate] = input[index_to_mutate] / divisor;
    }
    
    input
}


pub fn mutate_multiplication<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    if state.rand_mut().next() % 2 == 0 {
        // Multiple bytes mutation
        let max_bytes = if input_length > 2 { input_length } else { 2 };
        let bytes_to_mutate: usize = (state.rand_mut().below(
            NonZeroUsize::new(max_bytes - 1).unwrap()
        ) as usize) + 2;

        for _ in 0..bytes_to_mutate {
            let index_to_mutate = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            let multiplier = (state.rand_mut().next() % 8) as u8 + 1; // Keep multiplier small to avoid overflow
            input[index_to_mutate] = input[index_to_mutate].wrapping_mul(multiplier);
        }
    } else {
        // Single byte mutation
        let index_to_mutate = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        let multiplier = (state.rand_mut().next() % 8) as u8 + 1; // Keep multiplier small
        input[index_to_mutate] = input[index_to_mutate].wrapping_mul(multiplier);
    }
    
    input
}


pub fn mutate_xor<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    if state.rand_mut().next() % 2 == 0 {
        // Multiple bytes mutation
        let max_bytes = if input_length > 2 { input_length } else { 2 };
        let bytes_to_mutate: usize = (state.rand_mut().below(
            NonZeroUsize::new(max_bytes - 1).unwrap()
        ) as usize) + 2;

        for _ in 0..bytes_to_mutate {
            let index_to_mutate = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            let key = (state.rand_mut().next() % 0xfe) as u8 + 1;
            input[index_to_mutate] ^= key;
        }
    } else {
        // Single byte mutation
        let index_to_mutate = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        let key = (state.rand_mut().next() % 0xfe) as u8 + 1;
        input[index_to_mutate] ^= key;
    }
    
    input
}


pub fn mutate_swap_bytes<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 2 {
        return input;
    }
    
    if state.rand_mut().next() % 2 == 0 {
        // Multiple byte swaps
        let max_swaps = if input_length > 4 { input_length / 2 } else { 2 };
        let swaps_to_do: usize = (state.rand_mut().below(
            NonZeroUsize::new(max_swaps - 1).unwrap()
        ) as usize) + 1;

        for _ in 0..swaps_to_do {
            let idx1 = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            let idx2 = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            
            if idx1 != idx2 {
                input.swap(idx1, idx2);
            }
        }
    } else {
        // Single byte swap
        let idx1 = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        let idx2 = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        
        if idx1 != idx2 {
            input.swap(idx1, idx2);
        }
    }
    
    input
}

/// Bit flip mutation - flips random bits in the input
pub fn mutate_bit_flip<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    // Flip 1-8 bits randomly
    let bits_to_flip = (state.rand_mut().next() % 8) + 1;
    
    for _ in 0..bits_to_flip {
        let byte_idx = state.rand_mut().below(
            NonZeroUsize::new(input_length).unwrap()
        ) as usize;
        let bit_idx = state.rand_mut().next() % 8;
        
        input[byte_idx] ^= 1 << bit_idx;
    }
    
    input
}

/// Insert bytes mutation - inserts random bytes at random positions
pub fn mutate_insert_bytes<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    // For simplicity, we'll overwrite existing bytes with "inserted" random data
    let bytes_to_insert = (state.rand_mut().next() % 16) + 1; // 1-16 bytes
    
    for _ in 0..bytes_to_insert {
        if input_length > 0 {
            let idx = state.rand_mut().below(
                NonZeroUsize::new(input_length).unwrap()
            ) as usize;
            input[idx] = state.rand_mut().next() as u8;
        }
    }
    
    input
}

/// Block swap mutation - swaps blocks of bytes
pub fn mutate_block_swap<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length < 4 {
        return input;
    }
    
    // Swap blocks of 2-8 bytes
    let block_size = ((state.rand_mut().next() % 7) + 2) as usize; // 2-8 bytes
    
    if input_length >= block_size * 2 {
        let max_start = input_length - block_size;
        let start1 = state.rand_mut().below(
            NonZeroUsize::new(max_start).unwrap()
        ) as usize;
        let start2 = state.rand_mut().below(
            NonZeroUsize::new(max_start).unwrap()
        ) as usize;
        
        // Make sure blocks don't overlap
        if (start1 + block_size <= start2) || (start2 + block_size <= start1) {
            for i in 0..block_size {
                input.swap(start1 + i, start2 + i);
            }
        }
    }
    
    input
}

/// Magic byte injection - injects common GPS protocol magic bytes
pub fn mutate_magic_bytes<'a, S>(state: &mut S, input: &'a mut [u8]) -> &'a mut [u8]
where
    S: HasRand,
{
    let input_length = input.len();
    
    if input_length == 0 {
        return input;
    }
    
    // Comprehensive GPS/GNSS protocol magic bytes
    let magic_bytes: &[&[u8]] = &[
        // NMEA 0183 Protocol Talkers
        b"$GP",     // GPS
        b"$GN",     // GNSS (combined)
        b"$GL",     // GLONASS
        b"$GA",     // Galileo
        b"$GB",     // BeiDou
        b"$GQ",     // QZSS
        b"$GI",     // NavIC/IRNSS
        b"$BD",     // BeiDou (alternative)
        b"$QZ",     // QZSS (alternative)
        b"$PQ",     // Proprietary QZSS
        b"$LC",     // Loran-C
        b"$EC",     // Electronic Chart Display
        b"$CD",     // Digital Selective Calling
        b"$TI",     // Turn Indicator
        b"$YX",     // Transducer
        b"$II",     // Integrated Instrumentation
        b"$WI",     // Weather Instruments
        b"$IN",     // Integrated Navigation
        b"$HC",     // Heading/Compass
        b"$HE",     // Gyro, North Seeking
        b"$HN",     // Gyro, Non-North Seeking
        b"$CC",     // Computer Calculator
        b"$CD",     // Communications - Digital Selective Calling
        b"$CR",     // Communications - Radio
        b"$CS",     // Communications - Satellite
        b"$CT",     // Communications - Radio-Telephone
        b"$CV",     // Communications - Radio-Telephone (DSC)
        b"$CX",     // Communications - Scanning Receiver
        
        // Binary Protocol Sync Patterns
        b"\xA0\xA1", // SiRF start sequence
        b"\xB0\xB3", // SiRF end sequence
        b"\xB5\x62", // u-blox UBX sync chars
        b"\x10\x03", // Trimble TSIP start
        b"\x10\x10", // Trimble TSIP DLE stuffing
        b"\xFF\x81", // Zodiac start
        b"@\x40",    // Garmin binary
        b"\xD3\x00", // RTCM 3.x preamble
        b"\x66\x66", // RTCM 2.x preamble
        b"\xAA\x44", // Novatel OEM4/5/6
        b"\xAA\x45", // Novatel OEM7
        b"\x02\x34", // Motorola Oncore
        b"\x81\xFF", // SkyTraq
        b"\xA4\xA6", // MediaTek
        b"\xC0\xC1", // Fastrax IT03
        b"\x24\x50", // Ashtech/Thales ($P)
        b"\xF1\xD9", // SuperStarII
        b"\x99\x66", // iTrax03
        b"\xAA\xAA", // Generic sync pattern
        b"\x55\x55", // Generic sync pattern
        b"\xFF\xFF", // Generic sync pattern
        b"\x00\x00", // Null padding
        
        // RTCM Message Type Prefixes
        b"\xD3\x00\x13", // RTCM 3.x message header
        b"\xD3\x00\x1F", // RTCM 3.x message header
        b"\xD3\x00\x35", // RTCM 3.x message header
        
        // UBX Message Classes
        b"\xB5\x62\x01", // UBX-NAV
        b"\xB5\x62\x02", // UBX-RXM
        b"\xB5\x62\x04", // UBX-INF
        b"\xB5\x62\x05", // UBX-ACK
        b"\xB5\x62\x06", // UBX-CFG
        b"\xB5\x62\x09", // UBX-UPD
        b"\xB5\x62\x0A", // UBX-MON
        b"\xB5\x62\x0B", // UBX-AID
        b"\xB5\x62\x0D", // UBX-TIM
        b"\xB5\x62\x10", // UBX-ESF
        b"\xB5\x62\x13", // UBX-MGA
        b"\xB5\x62\x21", // UBX-LOG
        b"\xB5\x62\x27", // UBX-SEC
        b"\xB5\x62\x28", // UBX-HNR
        
        // SiRF Message IDs (common ones)
        b"\xA0\xA1\x00\x02\x01", // SiRF Set Message Rate
        b"\xA0\xA1\x00\x08\x02", // SiRF Nav Data
        b"\xA0\xA1\x00\x29\x29", // SiRF Geodetic Nav Data
        
        // TSIP Command/Report IDs
        b"\x10\x1E",     // TSIP Primary Timing
        b"\x10\x1F",     // TSIP Primary Timing
        b"\x10\x41",     // TSIP GPS Time
        b"\x10\x42",     // TSIP Single Position
        b"\x10\x43",     // TSIP Velocity Fix
        b"\x10\x45",     // TSIP Software Version
        b"\x10\x46",     // TSIP Health of Receiver
        b"\x10\x47",     // TSIP Signal Levels
        b"\x10\x4A",     // TSIP Single Position LLA
        b"\x10\x4B",     // TSIP Machine Code/Status
        b"\x10\x56",     // TSIP Velocity Fix ENU
        b"\x10\x57",     // TSIP Last Position and Velocity
        b"\x10\x5A",     // TSIP Raw Measurement Data
        b"\x10\x5B",     // TSIP Satellite Ephemeris Status
        b"\x10\x5C",     // TSIP Satellite Tracking Status
        b"\x10\x6D",     // TSIP All-In-View Satellite Selection
        b"\x10\x82",     // TSIP Differential Position Fix Mode
        b"\x10\x83",     // TSIP Double-Precision XYZ Position
        b"\x10\x84",     // TSIP Double-Precision LLA Position
        
        // Common NMEA sentence starters
        b"$GPGGA", // Global Positioning System Fix Data
        b"$GPGLL", // Geographic Position - Latitude/Longitude
        b"$GPGSA", // GPS DOP and active satellites
        b"$GPGSV", // GPS Satellites in view
        b"$GPRMC", // Recommended minimum specific GPS/Transit data
        b"$GPVTG", // Track made good and Ground speed
        b"$GPZDA", // Date & Time
        b"$GNGGA", // GNSS Fix Data
        b"$GNGLL", // GNSS Geographic Position
        b"$GNGSA", // GNSS DOP and active satellites
        b"$GNGSV", // GNSS Satellites in view
        b"$GNRMC", // GNSS Recommended minimum data
        b"$GNVTG", // GNSS Track made good and Ground speed
        b"$GLGSV", // GLONASS Satellites in view
        b"$GAGSV", // Galileo Satellites in view
        b"$GBGSV", // BeiDou Satellites in view
        b"$QZGSV", // QZSS Satellites in view
        
        // Proprietary extensions
        b"$PMTK",   // MediaTek proprietary
        b"$PSRF",   // SiRF proprietary
        b"$PGRM",   // Garmin proprietary
        b"$PGRMZ",  // Garmin altitude
        b"$PGRMM",  // Garmin map datum
        b"$PGRME",  // Garmin estimated error
        b"$PMGNST", // Magellan status
        b"$PRWIZCH", // Rockwell Collins
        b"$PTNL",   // Trimble Navigation
        b"$PASHR",  // Ashtech heading
        b"$PSAT",   // Satellite-based augmentation
        b"$PSTIS",  // Starlink
        b"$PCPGPW", // Proprietary sentences

        // Additional Binary Protocols
        b"s",       // SPARTN preamble (0x73)
        b"\x73",    // SPARTN preamble (hex)
        b"\xF5\xDC\x80", // Allystar CASIC preamble
        b"\xF1\xD9", // SuperStar II (already above but useful)
        b"\x02",    // Evermore preamble
        b"\x02\x04", // Evermore ID + length
        b"\x81\xFF", // SkyTraq binary (already above)
        b"\x04\x10", // Navcom preamble
        b"\x3C\x21", // iTalk preamble ('<!')
        b"<!",      // iTalk preamble (text form)
        b"\x40\x40", // Garmin binary
        b"@@",      // Garmin binary (text form)
        b"\xD3",    // RTCM3 preamble single byte
        b"\x87\xB5", // Geostar preamble
        b"\xAB\x43\x52\x45\x44", // GREIS preamble "CRED"
        b"RE",      // GREIS messages often start with RE
        b"PC",      // GREIS PC messages
        b"~~",      // GREIS ~~ message wrapper
        b"\x55\xAA", // Generic binary sync (big endian)
        b"\xAA\x55", // Generic binary sync (little endian)

        // AIS/AIVDM specific
        b"!AIVDM", // AIS VDM message
        b"!AIVDO", // AIS VDO message
        b"!BSVDM", // Base station VDM
        b"!ABVDM", // AIS alternative prefix

        // JSON protocol
        b"{\"class\":", // GPSD JSON class header
        b"?WATCH;",    // GPSD watch command
        b"?DEVICE;",   // GPSD device command
        b"?POLL;",     // GPSD poll command
    ];
    
    let magic = magic_bytes[state.rand_mut().below(
        NonZeroUsize::new(magic_bytes.len()).unwrap()
    ) as usize];
    
    if input_length >= magic.len() {
        let start_pos = state.rand_mut().below(
            NonZeroUsize::new(input_length - magic.len() + 1).unwrap()
        ) as usize;
        
        input[start_pos..start_pos + magic.len()].copy_from_slice(magic);
    }
    
    input
}

pub fn mutate_fix_checksum<'a, S>(state: &mut S, input: &'a mut [u8], packet_type: i32) -> &'a mut [u8]
where
    S: HasRand,
{
    let fix_checksum = (state.rand_mut().next() % 100) < 60;

    match packet_type {
        1 => { // NMEA_PACKET
            if fix_checksum {
                let _ = fix_nmea_checksum(input);
            } else {
                corrupt_nmea_checksum(state, input);
            }
        }
        _ => {}
    }
    input
}

/// Apply a specific mutation type to the input buffer.
/// This is used by the session-based fuzzer with raw byte inputs.
pub fn apply_mutation<S>(state: &mut S, bytes: &mut [u8], packet_type: i32, mutation: MutationType)
where
    S: HasRand,
{
    match mutation {
        MutationType::Addition => { mutate_addition(state, bytes); }
        MutationType::Subtraction => { mutate_subtraction(state, bytes); }
        MutationType::Division => { mutate_division(state, bytes); }
        MutationType::Multiplication => { mutate_multiplication(state, bytes); }
        MutationType::Xor => { mutate_xor(state, bytes); }
        MutationType::SwapBytes => { mutate_swap_bytes(state, bytes); }
        MutationType::BitFlip => { mutate_bit_flip(state, bytes); }
        MutationType::InsertBytes => { mutate_insert_bytes(state, bytes); }
        MutationType::BlockSwap => { mutate_block_swap(state, bytes); }
        MutationType::MagicBytes => { mutate_magic_bytes(state, bytes); }
        MutationType::FixChecksum => { mutate_fix_checksum(state, bytes, packet_type); }
        MutationType::MutateHeaderSwap => { mutate_header_swap(state, bytes); }
        MutationType::MagicBytesRandom => { mutate_magic_bytes_random(state, bytes); }
        MutationType::MutateRandField => { mutate_structured_fields(state, bytes); }
        MutationType::EndianSwap => { mutate_endian_swap(state, bytes); }
        MutationType::RandomInjection => { mutate_random_injection(state, bytes); }
        MutationType::MutateUnicode => { mutate_unicode(state, bytes); }
        MutationType::ControlChars => { mutate_control_chars(state, bytes); }
        MutationType::SatelliteID => { mutate_satellite_ids(state, bytes); }
        MutationType::MutateTimeStamp => { mutate_timestamp(state, bytes); }
        MutationType::FieldBoundaries => { mutate_field_boundaries(state, bytes); }
        MutationType::LengthField => { mutate_length_field(state, bytes); }
    }
}
