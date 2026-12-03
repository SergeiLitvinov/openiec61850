//! Reproducible local encode budget measurement; not an upstream comparison or allocation proof.
use openiec61850_ethernet::{
    apdu::{ApduLimits, SampledValuesAsdu, encode_sampled_values_asdus},
    sampled_values::SampleSynchronization,
};
use std::{hint::black_box, time::Instant};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let iterations: u32 = std::env::args().nth(1).map_or(Ok(100_000), |v| v.parse())?;
    if iterations == 0 || iterations > 10_000_000 {
        return Err("iterations must be 1..10000000".into());
    }
    let sample = [0u8; 64];
    let asdu = SampledValuesAsdu {
        stream_id: "benchmark",
        data_set: None,
        sample_count: 0,
        configuration_revision: 1,
        reference_time: None,
        synchronization: SampleSynchronization::Global,
        sample_rate: Some(4000),
        sample: &sample,
        sample_mode: Some(1),
    };
    let asdus = [asdu; 4];
    let mut output = [0u8; 1492];
    let start = Instant::now();
    let mut total = 0usize;
    for _ in 0..iterations {
        total += black_box(encode_sampled_values_asdus(
            black_box(&asdus),
            black_box(&mut output),
            ApduLimits::default(),
        )?);
    }
    println!(
        "iterations={iterations} elapsed_ns={} encoded_bytes={total} asdus_per_frame=4 allocation_measurement=not_performed",
        start.elapsed().as_nanos()
    );
    Ok(())
}
