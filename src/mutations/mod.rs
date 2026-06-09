//! Protocol-aware mutation system for GPS fuzzing
//!
//! This module provides a structured mutation pipeline that:
//! 1. Detects the protocol from sync bytes
//! 2. Applies core byte-level mutations
//! 3. Fixes protocol-specific fields (length, checksum, framing)
//!
//! This approach maintains protocol validity while still fuzzing deeply.

pub mod core;
pub mod protocol;
pub mod checksums;

// Protocol-specific modules
pub mod nmea;
pub mod ubx;
pub mod sirf;
pub mod rtcm3;
pub mod rtcm2;
pub mod tsip;
pub mod casic;
pub mod greis;
pub mod skytraq;
pub mod allystar;
pub mod binary_common;

use libafl::state::HasRand;
use libafl_bolts::rands::Rand;

pub use protocol::Protocol;
pub use core::CoreMutation;

/// All available mutation types for the fuzzer
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum MutationType {
    // Core mutations (protocol-agnostic)
    Addition,
    Subtraction,
    BitFlip,
    ByteFlip,
    SwapBytes,
    BlockSwap,
    ArithmeticSequence,
    Havoc,

    // Protocol-aware mutations
    ProtocolAware,

    // Targeted mutations
    LengthField,
    MagicBytes,
    FieldBoundaries,
}

pub const MUTATION_TYPES: [MutationType; 12] = [
    MutationType::Addition,
    MutationType::Subtraction,
    MutationType::BitFlip,
    MutationType::ByteFlip,
    MutationType::SwapBytes,
    MutationType::BlockSwap,
    MutationType::ArithmeticSequence,
    MutationType::Havoc,
    MutationType::ProtocolAware,
    MutationType::LengthField,
    MutationType::MagicBytes,
    MutationType::FieldBoundaries,
];

/// High-performance mutation pipeline
///
/// Strategy:
/// - 70% of the time: Apply core mutation + fix protocol
/// - 30% of the time: Apply protocol-aware mutation directly
#[inline(always)]
pub fn apply_mutation<S: HasRand>(state: &mut S, data: &mut [u8], mutation: MutationType) {
    if data.is_empty() {
        return;
    }

    match mutation {
        MutationType::Addition => {
            core::mutate_addition(state, data);
            protocol::fix_protocol(data);
        }
        MutationType::Subtraction => {
            core::mutate_subtraction(state, data);
            protocol::fix_protocol(data);
        }
        MutationType::BitFlip => {
            core::mutate_bit_flip(state, data);
            protocol::fix_protocol(data);
        }
        MutationType::ByteFlip => {
            core::mutate_byte_flip(state, data);
            protocol::fix_protocol(data);
        }
        MutationType::SwapBytes => {
            core::mutate_swap_bytes(state, data);
            protocol::fix_protocol(data);
        }
        MutationType::BlockSwap => {
            core::mutate_block_swap(state, data);
            protocol::fix_protocol(data);
        }
        MutationType::ArithmeticSequence => {
            core::mutate_arithmetic_sequence(state, data);
            protocol::fix_protocol(data);
        }
        MutationType::Havoc => {
            core::mutate_havoc(state, data);
            protocol::fix_protocol(data);
        }
        MutationType::ProtocolAware => {
            protocol::mutate_protocol_aware(state, data);
        }
        MutationType::LengthField => {
            core::mutate_length_field(state, data);
            // Don't fix - we want to test length handling
        }
        MutationType::MagicBytes => {
            core::mutate_magic_bytes(state, data);
            // Don't fix - we want to test magic byte handling
        }
        MutationType::FieldBoundaries => {
            core::mutate_field_boundaries(state, data);
            protocol::fix_protocol(data);
        }
    }
}

/// Smart mutation that adapts based on detected protocol
/// This is the recommended entry point for the fuzzer
#[inline(always)]
pub fn smart_mutate<S: HasRand>(state: &mut S, data: &mut [u8]) {
    if data.is_empty() {
        return;
    }

    let choice = state.rand_mut().next() % 100;

    if choice < 60 {
        // 60%: Core mutation + protocol fix
        let core_choice = state.rand_mut().next() % 8;
        match core_choice {
            0 => core::mutate_addition(state, data),
            1 => core::mutate_subtraction(state, data),
            2 => core::mutate_bit_flip(state, data),
            3 => core::mutate_byte_flip(state, data),
            4 => core::mutate_swap_bytes(state, data),
            5 => core::mutate_block_swap(state, data),
            6 => core::mutate_arithmetic_sequence(state, data),
            _ => core::mutate_havoc(state, data),
        }
        protocol::fix_protocol(data);
    } else if choice < 85 {
        // 25%: Protocol-aware mutation
        protocol::mutate_protocol_aware(state, data);
    } else if choice < 95 {
        // 10%: Length field corruption (no fix - test error handling)
        core::mutate_length_field(state, data);
    } else {
        // 5%: Field boundary mutation + fix
        core::mutate_field_boundaries(state, data);
        protocol::fix_protocol(data);
    }
}
