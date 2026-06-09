use libafl::state::HasRand;
use libafl_bolts::rands::Rand;


pub fn corrupt_nmea_checksum<S: HasRand>(state: &mut S, input: &mut [u8]) {
    if let Some(star) = input.iter().position(|&b| b == b'*') {
        if star + 3 <= input.len() {
            input[star + 1] = state.rand_mut().next() as u8;
            input[star + 2] = state.rand_mut().next() as u8;
        }
    }
}

pub fn fix_nmea_checksum(input: &mut [u8]) {
    if let Some(start) = input.iter().position(|&b| b == b'$') {
        if let Some(star) = input[start..].iter().position(|&b| b == b'*') {
            let star_pos = start + star;
            
            // Calculate XOR checksum
            let mut checksum = 0u8;
            for &byte in &input[start + 1..star_pos] {
                checksum ^= byte;
            }
            
            // Convert to hex and write after *
            if star_pos + 3 <= input.len() {
                let hex = format!("{:02X}", checksum);
                input[star_pos + 1] = hex.as_bytes()[0];
                input[star_pos + 2] = hex.as_bytes()[1];
            }
        }
    }
}