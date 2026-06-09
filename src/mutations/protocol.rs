//! Protocol detection and unified mutation pipeline
//!
//! This module provides:
//! 1. Fast protocol detection from sync bytes
//! 2. Protocol-aware mutation dispatch
//! 3. Post-mutation protocol fixing

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;

use super::checksums;
use super::{nmea, ubx, sirf, rtcm3, rtcm2, tsip, casic, greis, allystar, binary_common};

/// GPS protocols supported by GPSD
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Protocol {
    Unknown = 0,
    Nmea = 1,
    Aivdm = 2,
    GarminText = 3,
    Sirf = 4,
    Zodiac = 5,
    Tsip = 6,
    Evermore = 7,
    Italk = 8,
    Garmin = 9,
    Navcom = 10,
    Ubx = 11,
    Superstar2 = 12,
    Oncore = 13,
    Geostar = 14,
    Nmea2000 = 15,
    Greis = 16,
    Skytraq = 17,
    Allystar = 18,
    Casic = 19,
    InertialSense = 20,
    Rtcm2 = 21,
    Rtcm3 = 22,
    Json = 23,
    Spartn = 24,
}

impl Protocol {
    /// Convert from GPSD packet_type integer
    #[inline(always)]
    pub fn from_packet_type(packet_type: i32) -> Self {
        match packet_type {
            1 => Protocol::Nmea,
            2 => Protocol::Aivdm,
            3 => Protocol::GarminText,
            4 => Protocol::Sirf,
            5 => Protocol::Zodiac,
            6 => Protocol::Tsip,
            7 => Protocol::Evermore,
            8 => Protocol::Italk,
            9 => Protocol::Garmin,
            10 => Protocol::Navcom,
            11 => Protocol::Ubx,
            12 => Protocol::Superstar2,
            13 => Protocol::Oncore,
            14 => Protocol::Geostar,
            15 => Protocol::Nmea2000,
            16 => Protocol::Greis,
            17 => Protocol::Skytraq,
            18 => Protocol::Allystar,
            19 => Protocol::Casic,
            20 => Protocol::InertialSense,
            21 => Protocol::Rtcm2,
            22 => Protocol::Rtcm3,
            23 => Protocol::Json,
            24 => Protocol::Spartn,
            _ => Protocol::Unknown,
        }
    }
}

/// Detect protocol from sync bytes
/// This is designed to be very fast - O(1) with a few comparisons
#[inline(always)]
pub fn detect_protocol(data: &[u8]) -> Protocol {
    if data.is_empty() {
        return Protocol::Unknown;
    }

    let b0 = data[0];
    let b1 = if data.len() > 1 { data[1] } else { 0 };

    match b0 {
        // Text protocols
        b'$' => {
            // Could be NMEA, GarminText, or Allystar
            if data.len() >= 3 {
                match &data[1..3] {
                    b"PG" | b"pg" => Protocol::GarminText, // $PGRM...
                    b"PQ" | b"pq" => Protocol::Allystar,   // $PQTM...
                    _ => Protocol::Nmea,
                }
            } else {
                Protocol::Nmea
            }
        }
        b'!' => Protocol::Aivdm, // !AIVDM...
        b'{' => Protocol::Json,

        // Binary protocols
        0xB5 if b1 == 0x62 => Protocol::Ubx,
        0xA0 if b1 == 0xA1 => {
            // Could be SiRF, SkyTraq, or Evermore
            // SkyTraq uses same format, Evermore is slightly different
            Protocol::Sirf
        }
        0xD3 => Protocol::Rtcm3,
        0x10 => Protocol::Tsip,
        0xFF if b1 == 0x81 => Protocol::Zodiac,
        0x81 if b1 == 0xFF => Protocol::Zodiac,
        0xBA if b1 == 0xCE => Protocol::Casic,
        0xF1 if b1 == 0xD9 => {
            // Both Allystar and Superstar2 use 0xF1 0xD9 sync
            // Disambiguate by class byte — Allystar classes are known
            if data.len() > 2 {
                match data[2] {
                    0x01 | 0x02 | 0x05 | 0x06 | 0x0a | 0x0b | 0xf0 | 0xf8 => Protocol::Allystar,
                    _ => Protocol::Superstar2,
                }
            } else {
                Protocol::Superstar2
            }
        }
        0x02 if b1 == 0x7D => Protocol::Navcom,
        0x02 if b1 == 0x34 => Protocol::Oncore,
        0x87 if b1 == 0xB5 => Protocol::Geostar,
        0x73 => Protocol::Spartn, // 's' in ASCII

        // GREIS starts with 2-letter message IDs
        b'R' if b1 == b'E' || b1 == b'C' || b1 == b'N' => Protocol::Greis,
        b'E' if b1 == b'R' || b1 == b'L' => Protocol::Greis,
        b'S' if b1 == b'I' || b1 == b'S' || b1 == b'G' => Protocol::Greis,
        b'G' if b1 == b'T' => Protocol::Greis,
        b'A' if b1 == b'Z' => Protocol::Greis,
        b'T' if b1 == b'O' => Protocol::Greis,
        b'P' if b1 == b'O' || b1 == b'M' => Protocol::Greis,
        b'V' if b1 == b'E' => Protocol::Greis,
        b'D' if b1 == b'P' => Protocol::Greis,

        // iTalk
        b'<' if b1 == b'!' => Protocol::Italk,

        // Garmin binary
        b'@' if b1 == b'@' => Protocol::Oncore, // @@
        0x40 if b1 == 0x40 => Protocol::Garmin, // @@ binary

        // RTCM2 preamble
        0x66 if b1 == 0x66 => Protocol::Rtcm2,

        // NMEA2000 - hard to detect from first bytes
        0x01 | 0x00 | 0x02 | 0x0A => {
            // Could be NMEA2000 CAN frame
            if data.len() >= 8 {
                Protocol::Nmea2000
            } else {
                Protocol::Unknown
            }
        }

        _ => Protocol::Unknown,
    }
}

/// Fix protocol-specific fields after mutation
/// This is the key function that makes mutations valid
#[inline(always)]
pub fn fix_protocol(data: &mut [u8]) {
    let protocol = detect_protocol(data);

    match protocol {
        Protocol::Nmea | Protocol::GarminText => {
            checksums::fix_nmea_checksum(data);
        }
        Protocol::Allystar => {
            // Allystar binary (0xF1 0xD9) uses Fletcher-16; NMEA variant ($PQTM) uses NMEA checksum
            if data.len() >= 2 && data[0] == 0xF1 && data[1] == 0xD9 {
                checksums::fix_allystar_length_and_checksum(data);
            } else {
                checksums::fix_nmea_checksum(data);
            }
        }
        Protocol::Aivdm => {
            // AIVDM uses NMEA checksum
            checksums::fix_nmea_checksum(data);
        }
        Protocol::Ubx => {
            checksums::fix_ubx_length_and_checksum(data);
        }
        Protocol::Sirf | Protocol::Skytraq | Protocol::Evermore => {
            checksums::fix_sirf_checksum(data);
        }
        Protocol::Rtcm3 => {
            checksums::fix_rtcm3_length_and_crc(data);
        }
        Protocol::Casic => {
            checksums::fix_casic_checksum(data);
        }
        Protocol::Tsip => {
            checksums::fix_tsip_framing(data);
        }
        Protocol::Greis => {
            checksums::fix_greis_checksum(data);
        }
        Protocol::Zodiac => {
            binary_common::fix_zodiac(data);
        }
        Protocol::Superstar2 => {
            binary_common::fix_superstar2(data);
        }
        Protocol::Navcom => {
            binary_common::fix_navcom(data);
        }
        Protocol::Oncore => {
            binary_common::fix_oncore(data);
        }
        Protocol::Geostar => {
            binary_common::fix_geostar(data);
        }
        Protocol::Italk => {
            binary_common::fix_italk(data);
        }
        Protocol::Garmin => {
            binary_common::fix_garmin(data);
        }
        Protocol::Json => {
            // JSON doesn't need checksum fixing, but we could ensure valid structure
            // For now, just leave it
        }
        Protocol::Spartn => {
            binary_common::fix_spartn(data);
        }
        Protocol::Nmea2000 => {
            // NMEA2000 CAN frames are complex, just leave them
        }
        Protocol::InertialSense => {
            // Uses UBX-like format
            checksums::fix_ubx_length_and_checksum(data);
        }
        Protocol::Rtcm2 => {
            // RTCM2 uses different parity encoding, complex to fix
        }
        Protocol::Unknown => {
            // Can't fix unknown protocol
        }
    }
}

/// Apply protocol-aware mutation
/// This mutates the protocol-specific parts intelligently
#[inline(always)]
pub fn mutate_protocol_aware<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let protocol = detect_protocol(data);

    match protocol {
        Protocol::Nmea | Protocol::GarminText => {
            nmea::mutate_nmea(state, data);
        }
        Protocol::Allystar => {
            if data.len() >= 2 && data[0] == 0xF1 && data[1] == 0xD9 {
                allystar::mutate_allystar(state, data);
            } else {
                nmea::mutate_nmea(state, data);
            }
        }
        Protocol::Aivdm => {
            nmea::mutate_aivdm(state, data);
        }
        Protocol::Ubx => {
            ubx::mutate_ubx(state, data);
        }
        Protocol::Sirf | Protocol::Skytraq | Protocol::Evermore => {
            sirf::mutate_sirf(state, data);
        }
        Protocol::Rtcm3 => {
            rtcm3::mutate_rtcm3(state, data);
        }
        Protocol::Rtcm2 => {
            rtcm2::mutate_rtcm2(state, data);
        }
        Protocol::Tsip => {
            tsip::mutate_tsip(state, data);
        }
        Protocol::Casic => {
            casic::mutate_casic(state, data);
        }
        Protocol::Greis => {
            greis::mutate_greis(state, data);
        }
        Protocol::Zodiac => {
            binary_common::mutate_zodiac(state, data);
        }
        Protocol::Italk => {
            binary_common::mutate_italk(state, data);
        }
        Protocol::Garmin => {
            binary_common::mutate_garmin(state, data);
        }
        Protocol::Navcom => {
            binary_common::mutate_navcom(state, data);
        }
        Protocol::Superstar2 => {
            binary_common::mutate_superstar2(state, data);
        }
        Protocol::Oncore => {
            binary_common::mutate_oncore(state, data);
        }
        Protocol::Geostar => {
            binary_common::mutate_geostar(state, data);
        }
        Protocol::Nmea2000 => {
            binary_common::mutate_nmea2000(state, data);
        }
        Protocol::InertialSense => {
            binary_common::mutate_inertialsense(state, data);
        }
        Protocol::Spartn => {
            binary_common::mutate_spartn(state, data);
        }
        Protocol::Json => {
            mutate_json(state, data);
        }
        Protocol::Unknown => {
            // For unknown protocols, use generic binary mutation
            binary_common::mutate_generic_binary(state, data);
        }
    }
}

/// Simple JSON mutation (mutate values while keeping structure)
#[inline(always)]
fn mutate_json<S: HasRand>(state: &mut S, data: &mut [u8]) {
    // Find numeric values and mutate them
    let len = data.len();
    if len < 4 {
        return;
    }

    // Look for patterns like "field":123 or "field":12.34
    for i in 0..len.saturating_sub(3) {
        if data[i] == b':' && i + 1 < len {
            // Found a colon, check if next char is a digit or quote
            let next = data[i + 1];
            if next.is_ascii_digit() || next == b'-' {
                // Numeric value - mutate it
                let mut j = i + 1;
                while j < len && (data[j].is_ascii_digit() || data[j] == b'.' || data[j] == b'-' || data[j] == b'e' || data[j] == b'E') {
                    data[j] = if data[j].is_ascii_digit() {
                        b'0' + ((state.rand_mut().next() % 10) as u8)
                    } else {
                        data[j]
                    };
                    j += 1;
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_protocol() {
        assert_eq!(detect_protocol(b"$GPGGA,123"), Protocol::Nmea);
        assert_eq!(detect_protocol(b"$PGRME,1"), Protocol::GarminText);
        assert_eq!(detect_protocol(b"!AIVDM,1"), Protocol::Aivdm);
        assert_eq!(detect_protocol(b"\xB5\x62\x01\x02"), Protocol::Ubx);
        assert_eq!(detect_protocol(b"\xA0\xA1\x00\x01"), Protocol::Sirf);
        assert_eq!(detect_protocol(b"\xD3\x00\x00"), Protocol::Rtcm3);
        assert_eq!(detect_protocol(b"\x10\x41\x00"), Protocol::Tsip);
        assert_eq!(detect_protocol(b"\xBA\xCE\x00"), Protocol::Casic);
        assert_eq!(detect_protocol(b"{\"class\":"), Protocol::Json);
    }

    #[test]
    fn test_protocol_from_packet_type() {
        assert_eq!(Protocol::from_packet_type(1), Protocol::Nmea);
        assert_eq!(Protocol::from_packet_type(11), Protocol::Ubx);
        assert_eq!(Protocol::from_packet_type(22), Protocol::Rtcm3);
        assert_eq!(Protocol::from_packet_type(-1), Protocol::Unknown);
    }
}
