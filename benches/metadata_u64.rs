use std::hint::black_box;
use std::time::{Duration, Instant};

use wabrix_api::METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE;
use wabrix_api::{MetadataOffsetU64, MetadataU64Binding, PduCore};

const PDU_COUNT: usize = 256;
const ITERATIONS: usize = 30_000_000;
const SAMPLES: usize = 9;

const _: () = assert!(std::mem::align_of::<PduCore>() >= std::mem::align_of::<u64>());

#[inline(always)]
fn read_aligned_u64(pdu: &PduCore, binding: MetadataU64Binding) -> u64 {
    let offset =
        METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE + usize::from(binding.byte_offset.byte_offset());

    // SAFETY: PduCore is at least u64-aligned, as checked above. A validated
    // u64 binding makes the absolute payload offset aligned and keeps its
    // eight bytes within the payload. Every bit pattern is a valid u64.
    let value = unsafe {
        std::ptr::read(
            (pdu as *const PduCore)
                .cast::<u8>()
                .add(offset)
                .cast::<u64>(),
        )
    };

    u64::from_le(value)
}

#[inline(never)]
fn read_generic(pdus: &[PduCore], binding: MetadataU64Binding) -> u64 {
    let pdus = black_box(pdus);
    let mut checksum = 0u64;
    for i in 0..ITERATIONS {
        let pdu = &pdus[i & (PDU_COUNT - 1)];
        checksum = checksum.wrapping_add(pdu.get_metadata_u64(binding));
    }
    checksum
}

#[inline(never)]
fn read_aligned(pdus: &[PduCore], binding: MetadataU64Binding) -> u64 {
    let pdus = black_box(pdus);
    let mut checksum = 0u64;
    for i in 0..ITERATIONS {
        let pdu = &pdus[i & (PDU_COUNT - 1)];
        checksum = checksum.wrapping_add(read_aligned_u64(pdu, binding));
    }
    checksum
}

fn median_ns_per_read(samples: &mut [Duration]) -> f64 {
    samples.sort_unstable();
    samples[samples.len() / 2].as_secs_f64() * 1e9 / ITERATIONS as f64
}

fn main() {
    assert!(PDU_COUNT.is_power_of_two());

    let binding = MetadataU64Binding {
        byte_offset: MetadataOffsetU64::try_from(4).expect("aligned u64 offset"),
    };
    let pdus: Vec<_> = (0..PDU_COUNT)
        .map(|index| {
            let mut pdu = PduCore::default();
            pdu.set_metadata_u64(binding, (index as u64).wrapping_mul(0x9e37_79b9));
            pdu
        })
        .collect();

    for pdu in &pdus {
        assert_eq!(
            pdu.get_metadata_u64(binding),
            read_aligned_u64(pdu, binding),
        );
    }

    let mut generic_samples = Vec::with_capacity(SAMPLES);
    let mut aligned_samples = Vec::with_capacity(SAMPLES);
    let mut checksum = 0u64;
    for sample in 0..SAMPLES {
        if sample % 2 == 0 {
            let start = Instant::now();
            checksum = checksum.wrapping_add(read_generic(&pdus, binding));
            generic_samples.push(start.elapsed());

            let start = Instant::now();
            checksum = checksum.wrapping_add(read_aligned(&pdus, binding));
            aligned_samples.push(start.elapsed());
        } else {
            let start = Instant::now();
            checksum = checksum.wrapping_add(read_aligned(&pdus, binding));
            aligned_samples.push(start.elapsed());

            let start = Instant::now();
            checksum = checksum.wrapping_add(read_generic(&pdus, binding));
            generic_samples.push(start.elapsed());
        }
    }

    let generic_ns = median_ns_per_read(&mut generic_samples);
    let aligned_ns = median_ns_per_read(&mut aligned_samples);
    let speedup = (generic_ns / aligned_ns - 1.0) * 100.0;

    println!("PduCore u64 metadata read benchmark ({PDU_COUNT} descriptors, {ITERATIONS} reads/sample, {SAMPLES} samples)");
    println!("generic byte conversion: {generic_ns:.3} ns/read");
    println!("PduCore aligned read:    {aligned_ns:.3} ns/read");
    println!("aligned path change:     {speedup:+.2}% throughput");
    println!("checksum:                {}", black_box(checksum));
}
