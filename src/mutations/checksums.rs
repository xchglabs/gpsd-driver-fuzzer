//! Checksum algorithms for GPS protocols
//!
//! This module provides checksum calculation and fixing for all major GPS protocols.
//! Each function is designed to be fast and work in-place.

// ============================================================================
// NMEA XOR Checksum
// ============================================================================

/// Calculate NMEA XOR checksum for bytes between $ and *
#[inline(always)]
pub fn nmea_checksum(data: &[u8]) -> u8 {
    let mut checksum = 0u8;
    let mut in_sentence = false;

    for &byte in data {
        if byte == b'$' || byte == b'!' {
            in_sentence = true;
            continue;
        }
        if byte == b'*' {
            break;
        }
        if in_sentence {
            checksum ^= byte;
        }
    }
    checksum
}

/// Fix NMEA checksum in place
/// Returns true if checksum was fixed, false if no valid NMEA structure found
#[inline(always)]
pub fn fix_nmea_checksum(data: &mut [u8]) -> bool {
    // Find $ or !
    let start = match data.iter().position(|&b| b == b'$' || b == b'!') {
        Some(pos) => pos,
        None => return false,
    };

    // Find * after start
    let star = match data[start..].iter().position(|&b| b == b'*') {
        Some(pos) => start + pos,
        None => return false,
    };

    // Need room for 2 hex digits after *
    if star + 3 > data.len() {
        return false;
    }

    // Calculate checksum
    let mut checksum = 0u8;
    for &byte in &data[start + 1..star] {
        checksum ^= byte;
    }

    // Write hex checksum
    let hex_chars = b"0123456789ABCDEF";
    data[star + 1] = hex_chars[(checksum >> 4) as usize];
    data[star + 2] = hex_chars[(checksum & 0x0F) as usize];

    true
}

// ============================================================================
// UBX Fletcher-16 Checksum
// ============================================================================

/// Calculate UBX Fletcher-16 checksum
/// UBX checksum covers: class, id, length, and payload
#[inline(always)]
pub fn ubx_checksum(data: &[u8]) -> (u8, u8) {
    let mut ck_a: u8 = 0;
    let mut ck_b: u8 = 0;

    for &byte in data {
        ck_a = ck_a.wrapping_add(byte);
        ck_b = ck_b.wrapping_add(ck_a);
    }

    (ck_a, ck_b)
}

/// Fix UBX checksum in place
/// UBX format: 0xB5 0x62 <class> <id> <len_lo> <len_hi> <payload...> <ck_a> <ck_b>
#[inline(always)]
pub fn fix_ubx_checksum(data: &mut [u8]) -> bool {
    // Minimum UBX packet: sync(2) + class(1) + id(1) + len(2) + checksum(2) = 8
    if data.len() < 8 {
        return false;
    }

    // Check sync bytes
    if data[0] != 0xB5 || data[1] != 0x62 {
        return false;
    }

    // Get payload length (little-endian 16-bit at offset 4)
    let payload_len = u16::from_le_bytes([data[4], data[5]]) as usize;

    // Total packet length: 6 (header) + payload + 2 (checksum)
    let expected_len = 6 + payload_len + 2;
    if data.len() < expected_len {
        return false;
    }

    // Calculate checksum over class, id, length, and payload
    let checksum_data = &data[2..6 + payload_len];
    let (ck_a, ck_b) = ubx_checksum(checksum_data);

    // Write checksum
    data[6 + payload_len] = ck_a;
    data[6 + payload_len + 1] = ck_b;

    true
}

/// Fix UBX length field based on actual data, then fix checksum
#[inline(always)]
pub fn fix_ubx_length_and_checksum(data: &mut [u8]) -> bool {
    if data.len() < 8 {
        return false;
    }

    if data[0] != 0xB5 || data[1] != 0x62 {
        return false;
    }

    // Calculate payload length based on actual data size
    let payload_len = data.len().saturating_sub(8);
    if payload_len > 0xFFFF {
        return false;
    }

    // Fix length field
    data[4] = (payload_len & 0xFF) as u8;
    data[5] = ((payload_len >> 8) & 0xFF) as u8;

    // Now fix checksum
    let checksum_data = &data[2..6 + payload_len];
    let (ck_a, ck_b) = ubx_checksum(checksum_data);

    data[6 + payload_len] = ck_a;
    data[6 + payload_len + 1] = ck_b;

    true
}

// ============================================================================
// SiRF Checksum
// ============================================================================

/// Calculate SiRF checksum (15-bit sum of payload bytes)
#[inline(always)]
pub fn sirf_checksum(payload: &[u8]) -> u16 {
    let mut sum: u16 = 0;
    for &byte in payload {
        sum = sum.wrapping_add(byte as u16);
    }
    sum & 0x7FFF
}

/// Fix SiRF packet checksum
/// SiRF format: 0xA0 0xA1 <len_hi> <len_lo> <payload...> <cksum_hi> <cksum_lo> 0xB0 0xB3
#[inline(always)]
pub fn fix_sirf_checksum(data: &mut [u8]) -> bool {
    // Minimum: sync(2) + len(2) + checksum(2) + end(2) = 8
    if data.len() < 8 {
        return false;
    }

    // Check sync bytes
    if data[0] != 0xA0 || data[1] != 0xA1 {
        return false;
    }

    // Get payload length (big-endian 16-bit at offset 2)
    let payload_len = u16::from_be_bytes([data[2], data[3]]) as usize;

    // Total packet length: 4 (header) + payload + 2 (checksum) + 2 (end)
    let expected_len = 4 + payload_len + 4;
    if data.len() < expected_len {
        return false;
    }

    // Calculate checksum over payload
    let payload = &data[4..4 + payload_len];
    let checksum = sirf_checksum(payload);

    // Write checksum (big-endian)
    data[4 + payload_len] = ((checksum >> 8) & 0xFF) as u8;
    data[4 + payload_len + 1] = (checksum & 0xFF) as u8;

    // Ensure end bytes
    data[4 + payload_len + 2] = 0xB0;
    data[4 + payload_len + 3] = 0xB3;

    true
}

// ============================================================================
// RTCM3 CRC-24Q
// ============================================================================

/// CRC-24Q lookup table (precomputed for speed)
/// Generated using polynomial 0x1864CFB
#[rustfmt::skip]
const CRC24Q_TABLE: [u32; 256] = [
    0x000000, 0x864CFB, 0x8AD50D, 0x0C99F6, 0x93E6E1, 0x15AA1A, 0x1933EC, 0x9F7F17,
    0xA18139, 0x27CDC2, 0x2B5434, 0xAD18CF, 0x3267D8, 0xB42B23, 0xB8B2D5, 0x3EFE2E,
    0xC54E89, 0x430272, 0x4F9B84, 0xC9D77F, 0x56A868, 0xD0E493, 0xDC7D65, 0x5A319E,
    0x64CFB0, 0xE2834B, 0xEE1ABD, 0x685646, 0xF72951, 0x7165AA, 0x7DFC5C, 0xFBB0A7,
    0x0CD1E9, 0x8A9D12, 0x8604E4, 0x00481F, 0x9F3708, 0x197BF3, 0x15E205, 0x93AEFE,
    0xAD50D0, 0x2B1C2B, 0x2785DD, 0xA1C926, 0x3EB631, 0xB8FACA, 0xB4633C, 0x322FC7,
    0xC99F60, 0x4FD39B, 0x434A6D, 0xC50696, 0x5A7981, 0xDC357A, 0xD0AC8C, 0x56E077,
    0x681E59, 0xEE52A2, 0xE2CB54, 0x6487AF, 0xFBF8B8, 0x7DB443, 0x712DB5, 0xF7614E,
    0x19A3D2, 0x9FEF29, 0x9376DF, 0x153A24, 0x8A4533, 0x0C09C8, 0x00903E, 0x86DCC5,
    0xB822EB, 0x3E6E10, 0x32F7E6, 0xB4BB1D, 0x2BC40A, 0xAD88F1, 0xA11107, 0x275DFC,
    0xDCED5B, 0x5AA1A0, 0x563856, 0xD074AD, 0x4F0BBA, 0xC94741, 0xC5DEB7, 0x43924C,
    0x7D6C62, 0xFB2099, 0xF7B96F, 0x71F594, 0xEE8A83, 0x68C678, 0x645F8E, 0xE21375,
    0x15723B, 0x933EC0, 0x9FA736, 0x19EBCD, 0x8694DA, 0x00D821, 0x0C41D7, 0x8A0D2C,
    0xB4F302, 0x32BFF9, 0x3E260F, 0xB86AF4, 0x2715E3, 0xA15918, 0xADC0EE, 0x2B8C15,
    0xD03CB2, 0x567049, 0x5AE9BF, 0xDCA544, 0x43DA53, 0xC596A8, 0xC90F5E, 0x4F43A5,
    0x71BD8B, 0xF7F170, 0xFB6886, 0x7D247D, 0xE25B6A, 0x641791, 0x688E67, 0xEEC29C,
    0x3347A4, 0xB50B5F, 0xB992A9, 0x3FDE52, 0xA0A145, 0x26EDBE, 0x2A7448, 0xAC38B3,
    0x92C69D, 0x148A66, 0x181390, 0x9E5F6B, 0x01207C, 0x876C87, 0x8BF571, 0x0DB98A,
    0xF6092D, 0x7045D6, 0x7CDC20, 0xFA90DB, 0x65EFCC, 0xE3A337, 0xEF3AC1, 0x69763A,
    0x578814, 0xD1C4EF, 0xDD5D19, 0x5B11E2, 0xC46EF5, 0x42220E, 0x4EBBF8, 0xC8F703,
    0x3F964D, 0xB9DAB6, 0xB54340, 0x330FBB, 0xAC70AC, 0x2A3C57, 0x26A5A1, 0xA0E95A,
    0x9E1774, 0x185B8F, 0x14C279, 0x928E82, 0x0DF195, 0x8BBD6E, 0x872498, 0x016863,
    0xFAD8C4, 0x7C943F, 0x700DC9, 0xF64132, 0x693E25, 0xEF72DE, 0xE3EB28, 0x65A7D3,
    0x5B59FD, 0xDD1506, 0xD18CF0, 0x57C00B, 0xC8BF1C, 0x4EF3E7, 0x426A11, 0xC426EA,
    0x2AE476, 0xACA88D, 0xA0317B, 0x267D80, 0xB90297, 0x3F4E6C, 0x33D79A, 0xB59B61,
    0x8B654F, 0x0D29B4, 0x01B042, 0x87FCB9, 0x1883AE, 0x9ECF55, 0x9256A3, 0x141A58,
    0xEFAAFF, 0x69E604, 0x657FF2, 0xE33309, 0x7C4C1E, 0xFA00E5, 0xF69913, 0x70D5E8,
    0x4E2BC6, 0xC8673D, 0xC4FECB, 0x42B230, 0xDDCD27, 0x5B81DC, 0x57182A, 0xD154D1,
    0x26359F, 0xA07964, 0xACE092, 0x2AAC69, 0xB5D37E, 0x339F85, 0x3F0673, 0xB94A88,
    0x87B4A6, 0x01F85D, 0x0D61AB, 0x8B2D50, 0x145247, 0x921EBC, 0x9E874A, 0x18CBB1,
    0xE37B16, 0x6537ED, 0x69AE1B, 0xEFE2E0, 0x709DF7, 0xF6D10C, 0xFA48FA, 0x7C0401,
    0x42FA2F, 0xC4B6D4, 0xC82F22, 0x4E63D9, 0xD11CCE, 0x575035, 0x5BC9C3, 0xDD8538,
];

/// Calculate RTCM3 CRC-24Q
#[inline(always)]
pub fn rtcm3_crc24q(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    for &byte in data {
        crc = ((crc << 8) ^ CRC24Q_TABLE[((crc >> 16) ^ (byte as u32)) as usize & 0xFF]) & 0xFFFFFF;
    }
    crc
}

/// Fix RTCM3 packet CRC
/// RTCM3 format: 0xD3 <len_hi:6bits> <len_lo:8bits> <message...> <crc:24bits>
#[inline(always)]
pub fn fix_rtcm3_crc(data: &mut [u8]) -> bool {
    // Minimum: preamble(1) + len(2) + crc(3) = 6
    if data.len() < 6 {
        return false;
    }

    // Check preamble
    if data[0] != 0xD3 {
        return false;
    }

    // Get message length (10-bit value in bytes 1-2)
    let len_hi = (data[1] & 0x03) as usize;
    let len_lo = data[2] as usize;
    let msg_len = (len_hi << 8) | len_lo;

    // Total packet: 3 (header) + message + 3 (CRC)
    let expected_len = 3 + msg_len + 3;
    if data.len() < expected_len {
        return false;
    }

    // Calculate CRC over header + message
    let crc_data = &data[0..3 + msg_len];
    let crc = rtcm3_crc24q(crc_data);

    // Write CRC (24-bit, big-endian)
    data[3 + msg_len] = ((crc >> 16) & 0xFF) as u8;
    data[3 + msg_len + 1] = ((crc >> 8) & 0xFF) as u8;
    data[3 + msg_len + 2] = (crc & 0xFF) as u8;

    true
}

/// Fix RTCM3 length field based on actual data, then fix CRC
#[inline(always)]
pub fn fix_rtcm3_length_and_crc(data: &mut [u8]) -> bool {
    if data.len() < 6 {
        return false;
    }

    if data[0] != 0xD3 {
        return false;
    }

    // Calculate message length based on actual data size
    let msg_len = data.len().saturating_sub(6);
    if msg_len > 1023 {
        // RTCM3 max message length is 1023 bytes
        return false;
    }

    // Fix length field (10-bit value)
    data[1] = (data[1] & 0xFC) | ((msg_len >> 8) & 0x03) as u8;
    data[2] = (msg_len & 0xFF) as u8;

    // Now fix CRC
    let crc_data = &data[0..3 + msg_len];
    let crc = rtcm3_crc24q(crc_data);

    data[3 + msg_len] = ((crc >> 16) & 0xFF) as u8;
    data[3 + msg_len + 1] = ((crc >> 8) & 0xFF) as u8;
    data[3 + msg_len + 2] = (crc & 0xFF) as u8;

    true
}

// ============================================================================
// Allystar Checksum (same algorithm as UBX, different sync bytes)
// ============================================================================

/// Fix Allystar length field and Fletcher-16 checksum
/// Allystar format: 0xF1 0xD9 <class> <id> <len_lo> <len_hi> <payload...> <ck_a> <ck_b>
#[inline(always)]
pub fn fix_allystar_length_and_checksum(data: &mut [u8]) -> bool {
    if data.len() < 8 {
        return false;
    }

    if data[0] != 0xF1 || data[1] != 0xD9 {
        return false;
    }

    let payload_len = data.len().saturating_sub(8);
    if payload_len > 0xFFFF {
        return false;
    }

    data[4] = (payload_len & 0xFF) as u8;
    data[5] = ((payload_len >> 8) & 0xFF) as u8;

    let checksum_data = &data[2..6 + payload_len];
    let (ck_a, ck_b) = ubx_checksum(checksum_data);

    data[6 + payload_len] = ck_a;
    data[6 + payload_len + 1] = ck_b;

    true
}

// ============================================================================
// CASIC Checksum
// ============================================================================

/// Calculate CASIC XOR checksum
#[inline(always)]
pub fn casic_checksum(data: &[u8]) -> u8 {
    let mut checksum = 0u8;
    for &byte in data {
        checksum ^= byte;
    }
    checksum
}

/// Fix CASIC packet checksum
/// CASIC format: 0xBA 0xCE <class> <id> <len_lo> <len_hi> <payload...> <ck_a> <ck_b>
#[inline(always)]
pub fn fix_casic_checksum(data: &mut [u8]) -> bool {
    if data.len() < 8 {
        return false;
    }

    if data[0] != 0xBA || data[1] != 0xCE {
        return false;
    }

    // Get payload length (little-endian 16-bit at offset 4)
    let payload_len = u16::from_le_bytes([data[4], data[5]]) as usize;

    let expected_len = 6 + payload_len + 2;
    if data.len() < expected_len {
        return false;
    }

    // Calculate checksum (XOR of all bytes from class to end of payload)
    let checksum_data = &data[2..6 + payload_len];
    let (ck_a, ck_b) = ubx_checksum(checksum_data); // Uses same algorithm as UBX

    data[6 + payload_len] = ck_a;
    data[6 + payload_len + 1] = ck_b;

    true
}

// ============================================================================
// GREIS Checksum
// ============================================================================

/// Calculate GREIS 8-bit checksum
#[inline(always)]
pub fn greis_checksum(data: &[u8]) -> u8 {
    let mut sum: u16 = 0;
    for &byte in data {
        sum = sum.wrapping_add(byte as u16);
    }
    (sum & 0xFF) as u8
}

/// Fix GREIS reply checksum
/// GREIS format varies, but common: <id:2> <payload> <checksum:1>
#[inline(always)]
pub fn fix_greis_checksum(data: &mut [u8]) -> bool {
    if data.len() < 3 {
        return false;
    }

    // Calculate checksum over all but last byte
    let checksum = greis_checksum(&data[..data.len() - 1]);
    data[data.len() - 1] = checksum;

    true
}

// ============================================================================
// SkyTraq Checksum (uses SiRF-like format)
// ============================================================================

/// Fix SkyTraq checksum (same algorithm as SiRF)
#[inline(always)]
pub fn fix_skytraq_checksum(data: &mut [u8]) -> bool {
    fix_sirf_checksum(data)
}

// ============================================================================
// TSIP (no checksum, but needs DLE framing)
// ============================================================================

/// Check if TSIP packet has valid DLE framing
/// TSIP format: 0x10 <id> <data with DLE stuffing> 0x10 0x03
#[inline(always)]
pub fn is_valid_tsip_frame(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    // Check start DLE
    if data[0] != 0x10 {
        return false;
    }

    // Check end sequence
    let len = data.len();
    data[len - 2] == 0x10 && data[len - 1] == 0x03
}

/// Fix TSIP DLE framing
#[inline(always)]
pub fn fix_tsip_framing(data: &mut [u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    // Ensure start DLE
    data[0] = 0x10;

    // Ensure end sequence
    let len = data.len();
    data[len - 2] = 0x10;
    data[len - 1] = 0x03;

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nmea_checksum() {
        let mut data = b"$GPGGA,123456,1234.5678,N,12345.6789,W,1,08,0.9,545.4,M,47.0,M,,*00".to_vec();
        assert!(fix_nmea_checksum(&mut data));
        // Checksum should be recalculated
        assert_ne!(data[data.len() - 2..], *b"00");
    }

    #[test]
    fn test_ubx_checksum() {
        let (ck_a, ck_b) = ubx_checksum(&[0x01, 0x02, 0x00, 0x00]);
        assert_eq!(ck_a, 0x03);
        assert_eq!(ck_b, 0x06);
    }

    #[test]
    fn test_rtcm3_crc() {
        // Simple test - just verify it doesn't panic
        let crc = rtcm3_crc24q(&[0xD3, 0x00, 0x00]);
        assert!(crc < 0x1000000);
    }
}
