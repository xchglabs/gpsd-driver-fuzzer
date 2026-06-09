//! Core byte-level mutations (protocol-agnostic)
//!
//! These mutations operate on raw bytes without knowledge of the underlying protocol.
//! They are designed to be fast and simple.

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;

/// Core mutation types for internal use
#[derive(Copy, Clone, Debug)]
pub enum CoreMutation {
    Addition,
    Subtraction,
    BitFlip,
    ByteFlip,
    SwapBytes,
    BlockSwap,
    ArithmeticSequence,
    Havoc,
}

// ============================================================================
// Arithmetic Mutations
// ============================================================================

/// Add random values to random bytes
#[inline(always)]
pub fn mutate_addition<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len == 0 {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let idx = (state.rand_mut().next() as usize) % len;
        let val = ((state.rand_mut().next() % 254) + 1) as u8;
        data[idx] = data[idx].wrapping_add(val);
    }
}

/// Subtract random values from random bytes
#[inline(always)]
pub fn mutate_subtraction<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len == 0 {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let idx = (state.rand_mut().next() as usize) % len;
        let val = ((state.rand_mut().next() % 254) + 1) as u8;
        data[idx] = data[idx].wrapping_sub(val);
    }
}

// ============================================================================
// Bit-level Mutations
// ============================================================================

/// Flip random bits
#[inline(always)]
pub fn mutate_bit_flip<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len == 0 {
        return;
    }

    let count = ((state.rand_mut().next() % 8) + 1) as usize;
    for _ in 0..count {
        let idx = (state.rand_mut().next() as usize) % len;
        let bit = (state.rand_mut().next() % 8) as u8;
        data[idx] ^= 1 << bit;
    }
}

/// Replace random bytes with random values
#[inline(always)]
pub fn mutate_byte_flip<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len == 0 {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let idx = (state.rand_mut().next() as usize) % len;
        data[idx] = state.rand_mut().next() as u8;
    }
}

// ============================================================================
// Structural Mutations
// ============================================================================

/// Swap random pairs of bytes
#[inline(always)]
pub fn mutate_swap_bytes<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 2 {
        return;
    }

    let count = ((state.rand_mut().next() % 4) + 1) as usize;
    for _ in 0..count {
        let idx1 = (state.rand_mut().next() as usize) % len;
        let idx2 = (state.rand_mut().next() as usize) % len;
        if idx1 != idx2 {
            data.swap(idx1, idx2);
        }
    }
}

/// Swap random blocks of bytes
#[inline(always)]
pub fn mutate_block_swap<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 8 {
        return;
    }

    let block_size = ((state.rand_mut().next() % 8) + 2) as usize;
    if len < block_size * 2 {
        return;
    }

    let max_start = len - block_size;
    let start1 = (state.rand_mut().next() as usize) % max_start;
    let start2 = (state.rand_mut().next() as usize) % max_start;

    // Ensure blocks don't overlap
    if (start1 + block_size <= start2) || (start2 + block_size <= start1) {
        for i in 0..block_size {
            data.swap(start1 + i, start2 + i);
        }
    }
}

/// Create arithmetic sequences that might trigger integer issues
#[inline(always)]
pub fn mutate_arithmetic_sequence<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    let start = (state.rand_mut().next() as usize) % (len - 3);
    let pattern = state.rand_mut().next() % 8;

    match pattern {
        0 => {
            // 0xFFFFFFFF (max u32)
            data[start] = 0xFF;
            data[start + 1] = 0xFF;
            data[start + 2] = 0xFF;
            data[start + 3] = 0xFF;
        }
        1 => {
            // 0x7FFFFFFF (max i32)
            data[start] = 0x7F;
            data[start + 1] = 0xFF;
            data[start + 2] = 0xFF;
            data[start + 3] = 0xFF;
        }
        2 => {
            // 0x80000000 (min i32)
            data[start] = 0x80;
            data[start + 1] = 0x00;
            data[start + 2] = 0x00;
            data[start + 3] = 0x00;
        }
        3 => {
            // 0x00000000 (zero)
            data[start] = 0x00;
            data[start + 1] = 0x00;
            data[start + 2] = 0x00;
            data[start + 3] = 0x00;
        }
        4 => {
            // 0xFFFF (max u16) - little endian
            data[start] = 0xFF;
            data[start + 1] = 0xFF;
        }
        5 => {
            // 0x7FFF (max i16) - little endian
            data[start] = 0xFF;
            data[start + 1] = 0x7F;
        }
        6 => {
            // Large length value
            let big_len = (state.rand_mut().next() % 0x10000) as u16;
            data[start] = (big_len & 0xFF) as u8;
            data[start + 1] = ((big_len >> 8) & 0xFF) as u8;
        }
        _ => {
            // Random 4-byte value
            for i in 0..4 {
                data[start + i] = state.rand_mut().next() as u8;
            }
        }
    }
}

/// AFL-style havoc mutation - apply multiple random mutations
#[inline(always)]
pub fn mutate_havoc<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len == 0 {
        return;
    }

    let iterations = ((state.rand_mut().next() % 8) + 1) as usize;

    for _ in 0..iterations {
        let mutation = state.rand_mut().next() % 6;
        match mutation {
            0 => mutate_addition(state, data),
            1 => mutate_subtraction(state, data),
            2 => mutate_bit_flip(state, data),
            3 => mutate_byte_flip(state, data),
            4 => mutate_swap_bytes(state, data),
            _ => mutate_arithmetic_sequence(state, data),
        }
    }
}

// ============================================================================
// Targeted Mutations
// ============================================================================

/// Corrupt potential length fields in binary protocols
#[inline(always)]
pub fn mutate_length_field<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    // Common positions where length fields appear
    let positions = [2, 3, 4, 5, 6, len / 2, len.saturating_sub(4)];

    let pos = positions[(state.rand_mut().next() as usize) % positions.len()];
    if pos >= len {
        return;
    }

    let mutation = state.rand_mut().next() % 6;
    match mutation {
        0 => data[pos] = 0x00, // Zero
        1 => data[pos] = 0xFF, // Max
        2 => data[pos] = 0x01, // One
        3 => data[pos] = (len as u8).wrapping_add(10), // Larger than actual
        4 => data[pos] = (len as u8).wrapping_sub(10), // Smaller than actual
        _ => data[pos] = state.rand_mut().next() as u8, // Random
    }
}

/// Inject protocol magic bytes at random positions
#[inline(always)]
pub fn mutate_magic_bytes<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    const MAGIC_PATTERNS: &[&[u8]] = &[
        // NMEA
        b"$GP",
        b"$GN",
        b"$GL",
        // UBX
        b"\xB5\x62",
        // SiRF
        b"\xA0\xA1",
        // RTCM3
        b"\xD3",
        // TSIP
        b"\x10",
        // CASIC
        b"\xBA\xCE",
        // Greis
        b"RE",
        // JSON
        b"{\"",
        // AIVDM
        b"!AI",
    ];

    let pattern = MAGIC_PATTERNS[(state.rand_mut().next() as usize) % MAGIC_PATTERNS.len()];
    if pattern.len() > len {
        return;
    }

    let pos = if state.rand_mut().next() % 2 == 0 {
        0 // Start
    } else {
        (state.rand_mut().next() as usize) % (len - pattern.len() + 1)
    };

    data[pos..pos + pattern.len()].copy_from_slice(pattern);
}

/// Mutate around field separators (no heap allocation)
#[inline(always)]
pub fn mutate_field_boundaries<S: HasRand>(state: &mut S, data: &mut [u8]) {
    let len = data.len();
    if len < 4 {
        return;
    }

    // Find separators using stack array
    const MAX_SEPS: usize = 64;
    let mut separators = [0usize; MAX_SEPS];
    let mut sep_count = 0;

    for (i, &b) in data.iter().enumerate() {
        if (b == b',' || b == b'*' || b == b';' || b == 0x00) && sep_count < MAX_SEPS {
            separators[sep_count] = i;
            sep_count += 1;
        }
    }

    if sep_count == 0 {
        // No separators, inject some
        let count = ((state.rand_mut().next() % 3) + 1) as usize;
        for _ in 0..count {
            let pos = (state.rand_mut().next() as usize) % len;
            data[pos] = [b',', b'*', b';', 0x00][(state.rand_mut().next() as usize) % 4];
        }
    } else {
        // Corrupt around existing separator
        let sep_idx = separators[(state.rand_mut().next() as usize) % sep_count];
        let mutation = state.rand_mut().next() % 5;

        match mutation {
            0 if sep_idx > 0 => data[sep_idx - 1] = state.rand_mut().next() as u8,
            1 if sep_idx + 1 < len => data[sep_idx + 1] = state.rand_mut().next() as u8,
            2 => data[sep_idx] = state.rand_mut().next() as u8,
            3 => data[sep_idx] = b' ',
            _ => data[sep_idx] = b'\n',
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libafl_bolts::rands::StdRand;

    #[test]
    fn test_mutations_dont_panic() {
        let mut rng = StdRand::with_seed(12345);
        let mut data = vec![0u8; 100];

        for _ in 0..1000 {
            mutate_addition(&mut rng, &mut data);
            mutate_subtraction(&mut rng, &mut data);
            mutate_bit_flip(&mut rng, &mut data);
            mutate_byte_flip(&mut rng, &mut data);
            mutate_swap_bytes(&mut rng, &mut data);
            mutate_block_swap(&mut rng, &mut data);
            mutate_arithmetic_sequence(&mut rng, &mut data);
            mutate_havoc(&mut rng, &mut data);
        }
    }

    #[test]
    fn test_empty_input() {
        let mut rng = StdRand::with_seed(12345);
        let mut data: [u8; 0] = [];

        // Should not panic
        mutate_addition(&mut rng, &mut data);
        mutate_bit_flip(&mut rng, &mut data);
    }
}
