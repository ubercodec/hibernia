//! Regression fixtures for fuzz-discovered decoder crashes. Each test
//! drives a captured malformed bitstream through the public decode loop
//! and requires that decoding terminates without panicking; a graceful
//! `DecoderError` is an acceptable outcome for malformed input.

use crate::api::config::{Codec, DecoderConfig};
use crate::api::packet::EncodedPacket;

use super::support::{default_decoder, drive_through, CountingCallbacks};

/// cascadia#35: a multi-slice picture whose later slices carried a
/// `dec_ref_pic_marking` disagreeing with the first slice tripped a
/// `debug_assert!` in `decode_slice_into_current`. Only the first slice's
/// marking is consulted, so a cross-slice disagreement is malformed and
/// must be rejected gracefully (a `DecoderError`) rather than reaching an
/// assertion. Bitstream-controlled values must never be asserted on.
#[test]
fn cascadia_35_dec_ref_pic_marking_mismatch_does_not_panic() {
    let bytes = include_bytes!("decoder_771.bin").to_vec();
    let callbacks = CountingCallbacks::shared();
    let mut decoder =
        default_decoder(DecoderConfig::new(Codec::H264), callbacks).expect("construct");
    // The fuzzer feeds the whole buffer as one Annex-B packet.
    let _ = drive_through(&mut decoder, [EncodedPacket::from_vec(bytes)]);
}
