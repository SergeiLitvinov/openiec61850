//! Original declared raw profiles; these do not claim normative 9-2 layout acceptance.
use super::*;
use crate::multicast::{SampleColumnMapping as M, SampleValueProjection};
use openiec61850_mms::{
    data::BorrowedData,
    ied::scl_values::InputProjectionLimits,
    runner::OwnedData,
    variable_access::type_description::{TypeComponent, TypeDescription as T},
};
fn source() -> openiec61850_scl::engineering::PublisherBinding {
    let (document, _) = input_fixture();
    plan(&document, 1, 0).unwrap().inputs()[0].clone()
}
fn component(name: &str, description: T) -> TypeComponent {
    TypeComponent {
        name: Some(name.as_bytes().to_vec()),
        description,
    }
}
fn assert_published(projection: &SampleValueProjection, rows: &[OwnedData], expected: &[u8]) {
    let mut published = vec![0xff; expected.len()];
    projection.encode(rows, &mut published).unwrap();
    assert_eq!(published, expected);
}

#[test]
fn raw_integer_scaling_requires_exact_results_within_the_mms_width() {
    let layout = SampleLayout::new(&[SampleType::U8, SampleType::I16], 3).unwrap();
    let projection = SampleValueProjection::new(
        &[source()],
        &[T::Boolean, T::Integer(8)],
        &[
            M::Field(0),
            M::ScaledInteger {
                field: 1,
                numerator: 3,
                denominator: core::num::NonZeroU64::new(2).unwrap(),
            },
        ],
        &layout,
        InputProjectionLimits::default(),
    )
    .unwrap();
    assert_eq!(
        projection.decode(&[1, 0xff, 0xfe]).unwrap()[1],
        OwnedData::Integer(-3)
    );
    let mut output = [0x55; 3];
    for bad in [1, 129] {
        assert!(
            projection
                .encode(
                    &[OwnedData::Boolean(true), OwnedData::Integer(bad)],
                    &mut output
                )
                .is_err()
        );
        assert_eq!(output, [0x55; 3]);
    }
    projection
        .encode(
            &[OwnedData::Boolean(true), OwnedData::Integer(-3)],
            &mut output,
        )
        .unwrap();
    assert_eq!(output, [1, 0xff, 0xfe]);
    assert!(projection.decode(&[1, 0, 1]).is_err()); // Fractional.
    assert!(projection.decode(&[1, 0, 100]).is_err()); // Outside signed 8-bit.
}

#[test]
fn raw_24_bit_projection_enforces_signed_and_unsigned_schema_width() {
    let layout = SampleLayout::new(&[SampleType::U8, SampleType::I24, SampleType::U24], 7).unwrap();
    let mapping = [M::Field(0), M::Structure(vec![M::Field(1), M::Field(2)])];
    let sample = [1, 0x80, 0, 0, 0xff, 0xff, 0xff];
    for (signed, unsigned) in [(24, 24), (23, 24), (24, 23)] {
        let schemas = [
            T::Boolean,
            T::Structure(vec![
                component("i", T::Integer(signed)),
                component("u", T::Unsigned(unsigned)),
            ]),
        ];
        let projection = SampleValueProjection::new(
            &[source()],
            &schemas,
            &mapping,
            &layout,
            InputProjectionLimits::default(),
        )
        .unwrap();
        if (signed, unsigned) == (24, 24) {
            assert_eq!(
                projection.decode(&sample).unwrap()[1],
                OwnedData::Structure(vec![
                    OwnedData::Integer(-8_388_608),
                    OwnedData::Unsigned(16_777_215)
                ])
            );
        } else {
            assert!(projection.decode(&sample).is_err());
        }
    }
}

#[test]
fn raw_u64_projection_preserves_high_bit_and_enforces_schema_width() {
    let layout = SampleLayout::new(&[SampleType::U8, SampleType::U64], 9).unwrap();
    let mut sample = [1; 9];
    layout
        .write_field(&mut sample, 1, &u64::MAX.to_be_bytes())
        .unwrap();
    for width in [32, 64] {
        let projection = SampleValueProjection::new(
            &[source()],
            &[T::Boolean, T::Unsigned(width)],
            &[M::Field(0), M::Field(1)],
            &layout,
            InputProjectionLimits::default(),
        )
        .unwrap();
        if width == 64 {
            assert_eq!(
                projection.decode(&sample).unwrap(),
                [OwnedData::Boolean(true), OwnedData::Unsigned(u64::MAX)]
            );
        } else {
            assert!(projection.decode(&sample).is_err());
        }
    }
}

#[test]
fn raw_projection_preserves_nested_reordered_fields_float_quality_and_utc() {
    let schemas = [
        T::Boolean,
        T::Structure(vec![
            component(
                "current",
                T::Array {
                    count: 2,
                    element: alloc::boxed::Box::new(T::Integer(16)),
                },
            ),
            component(
                "float",
                T::FloatingPoint {
                    format_width: 32,
                    exponent_width: 8,
                },
            ),
            component(
                "wide",
                T::FloatingPoint {
                    format_width: 64,
                    exponent_width: 11,
                },
            ),
            component("quality", T::BitString(32)),
            component("time", T::UtcTime),
        ]),
    ];
    let fields = [
        SampleType::I16,
        SampleType::U8,
        SampleType::I16,
        SampleType::F32,
        SampleType::F64,
        SampleType::Quality,
        SampleType::UtcTime,
    ];
    let layout = SampleLayout::new(&fields, 100).unwrap();
    let mappings = [
        M::Field(1),
        M::Structure(vec![
            M::Array(vec![M::Field(2), M::Field(0)]),
            M::Field(3),
            M::Field(4),
            M::Field(5),
            M::Field(6),
        ]),
    ];
    let projection = SampleValueProjection::new(
        &[source()],
        &schemas,
        &mappings,
        &layout,
        InputProjectionLimits::default(),
    )
    .unwrap();
    let mut sample = vec![0; layout.byte_len()];
    let values: Vec<Vec<u8>> = vec![
        (-3i16).to_be_bytes().to_vec(),
        vec![1],
        7i16.to_be_bytes().to_vec(),
        0x7fc0_1234u32.to_be_bytes().to_vec(),
        0xfff8_1234_5678_9abcu64.to_be_bytes().to_vec(),
        0xf012_3456u32.to_be_bytes().to_vec(),
        vec![1, 2, 3, 4, 5, 6, 7, 8],
    ];
    for (index, value) in values.iter().enumerate() {
        layout.write_field(&mut sample, index, value).unwrap();
    }
    let decoded = projection.decode(&sample).unwrap();
    assert_published(&projection, &decoded, &sample);
    assert_eq!(decoded[0], OwnedData::Boolean(true));
    assert_eq!(
        decoded[1],
        OwnedData::Structure(vec![
            OwnedData::Array(vec![OwnedData::Integer(7), OwnedData::Integer(-3)]),
            OwnedData::FloatingPoint(vec![8, 0x7f, 0xc0, 0x12, 0x34]),
            OwnedData::FloatingPoint(vec![11, 0xff, 0xf8, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]),
            OwnedData::BitString {
                unused_bits: 0,
                bytes: vec![0xf0, 0x12, 0x34, 0x56]
            },
            OwnedData::UtcTime(vec![1, 2, 3, 4, 5, 6, 7, 8])
        ])
    );
    assert_eq!(
        projection.project(&sample).unwrap(),
        [OwnedData::Boolean(true)]
    );
    assert_eq!(
        projection.projection().project_owned(&decoded).unwrap(),
        [BorrowedData::Boolean(true)]
    );
    assert!(projection.decode(&sample[..sample.len() - 1]).is_err());
    sample.push(0);
    assert!(projection.decode(&sample).is_err());
    sample.pop();
    layout.write_field(&mut sample, 1, &[2]).unwrap();
    assert!(projection.decode(&sample).is_err());
}
#[test]
fn raw_projection_rejects_wrong_mapping_and_validates_unselected_precision_and_budgets() {
    let layout = SampleLayout::new(&[SampleType::U8, SampleType::I16], 3).unwrap();
    let schemas = [T::Boolean, T::Integer(8)];
    for mappings in [
        vec![M::Field(0), M::Field(0)],
        vec![M::Field(0), M::Field(2)],
        vec![M::Field(0), M::Structure(vec![])],
        vec![M::Field(1), M::Field(0)],
    ] {
        assert!(
            SampleValueProjection::new(
                &[source()],
                &schemas,
                &mappings,
                &layout,
                InputProjectionLimits::default()
            )
            .is_err()
        );
    }
    assert!(
        SampleValueProjection::new(
            &[source()],
            &[T::Boolean],
            &[M::Field(0)],
            &layout,
            InputProjectionLimits::default()
        )
        .is_err()
    );
    let mappings = [M::Field(0), M::Field(1)];
    let projection = SampleValueProjection::new(
        &[source()],
        &schemas,
        &mappings,
        &layout,
        InputProjectionLimits::default(),
    )
    .unwrap();
    assert!(projection.project(&[1, 0, 128]).is_err()); // unselected integer precision
    assert_eq!(
        projection.project(&[1, 0, 127]).unwrap(),
        [OwnedData::Boolean(true)]
    );
    let mut limits = InputProjectionLimits::default();
    limits.data.max_values = 1;
    assert!(SampleValueProjection::new(&[source()], &schemas, &mappings, &layout, limits).is_err());
    let limits = InputProjectionLimits {
        max_value_octets: 1,
        ..InputProjectionLimits::default()
    };
    let projection =
        SampleValueProjection::new(&[source()], &schemas, &mappings, &layout, limits).unwrap();
    assert!(projection.decode(&[0, 0, 0]).is_err());
}
#[test]
fn scl_sv_plan_compiles_full_payload_and_rejects_goose_or_missing_columns() {
    let (document, _) = input_fixture();
    let layout = SampleLayout::new(&[SampleType::U8], 1).unwrap();
    let mappings = [M::Field(0)];
    let schemas = [T::Boolean];
    let sv = plan(&document, 1, 0).unwrap();
    let projection = sv
        .sample_projection(
            &schemas,
            &mappings,
            &layout,
            InputProjectionLimits::default(),
        )
        .unwrap();
    assert_eq!(projection.members(), 1);
    assert_eq!(
        projection.project(&[1]).unwrap(),
        [OwnedData::Boolean(true)]
    );
    assert!(
        sv.sample_projection(
            &schemas[..0],
            &mappings[..0],
            &layout,
            InputProjectionLimits::default()
        )
        .is_err()
    );
    assert!(
        plan(&document, 0, 0)
            .unwrap()
            .sample_projection(
                &schemas,
                &mappings,
                &layout,
                InputProjectionLimits::default()
            )
            .is_err()
    );
}

#[test]
fn raw_projection_caps_selected_copy_amplification() {
    let layout = SampleLayout::new(&[SampleType::U8], 1).unwrap();
    let mut limits = InputProjectionLimits::default();
    limits.data.max_values = 1;
    let projection = SampleValueProjection::new(
        &[source(), source()],
        &[T::Boolean],
        &[M::Field(0)],
        &layout,
        limits,
    )
    .unwrap();
    assert_eq!(projection.decode(&[1]).unwrap(), [OwnedData::Boolean(true)]);
    assert!(projection.project(&[1]).is_err());
}

#[test]
fn admitted_sv_multi_asdu_projection_retries_only_the_refused_sample() {
    fn acquire_boolean(
        count: u16,
        _time: u64,
        _model: &FixedMmsModel,
        bytes: &mut [u8],
    ) -> Result<usize, InjectionFailure> {
        *bytes.first_mut().ok_or(InjectionFailure)? = u8::from(count & 1 != 0);
        Ok(1)
    }
    let (document, mut model) = input_fixture();
    let plan = plan(&document, 1, 0).unwrap();
    let layout = SampleLayout::new(&[SampleType::U8], 1).unwrap();
    let projection = plan
        .sample_projection(
            &[T::Boolean],
            &[M::Field(0)],
            &layout,
            InputProjectionLimits::default(),
        )
        .unwrap();
    let index = document
        .controls
        .iter()
        .position(|control| control.kind == ControlBlockKind::SampledValue)
        .unwrap();
    let mut publisher = SclSampledValuesPublisher::from_scl(
        &mut model,
        &document,
        index,
        SampledValuesPublisherConfig::default(),
        0,
    )
    .unwrap();
    publisher.set_enabled(&mut model, true).unwrap();
    assert!(
        publisher
            .next_frame(&model, SOURCE, 0, acquire_boolean)
            .unwrap()
            .is_none()
    );
    let frame = publisher
        .next_frame(&model, SOURCE, 250_000, acquire_boolean)
        .unwrap()
        .unwrap();
    let mut receiver = EthernetRuntime::new(Port::default(), 1, 1522, 0).unwrap();
    plan.attach_sample(
        &mut receiver,
        Some(7),
        Some(SOURCE),
        true,
        layout,
        SampledValuesSubscriberConfig::default(),
    )
    .unwrap();
    let mut values = Vec::new();
    let mut attempted = Vec::new();
    receiver
        .replay(&frame, Some(7), 0, |_, delivery| {
            let Delivery::Sample(asdu, _) = delivery else {
                panic!("SV delivery");
            };
            attempted.push(asdu.sample_count);
            let projected = projection.project(asdu.sample).unwrap();
            if asdu.sample_count == 1 {
                assert_eq!(projected, [OwnedData::Boolean(true)]);
                return false;
            }
            values.extend(projected);
            true
        })
        .unwrap();
    assert_eq!(attempted, [0, 1]);
    assert_eq!(values, [OwnedData::Boolean(false)]);
    receiver
        .replay(&frame, Some(7), 1, |_, delivery| {
            let Delivery::Sample(asdu, _) = delivery else {
                panic!("SV retry");
            };
            assert_eq!(asdu.sample_count, 1);
            values.extend(projection.project(asdu.sample).unwrap());
            true
        })
        .unwrap();
    assert_eq!(
        values,
        [OwnedData::Boolean(false), OwnedData::Boolean(true)]
    );
    receiver
        .replay(&frame, Some(7), 2, |_, _| panic!("duplicate SV"))
        .unwrap();
    assert_eq!(receiver.statistics().delivered, 2);
    assert_eq!(receiver.statistics().backpressure, 1);
}

#[test]
fn explicit_quality13_words_cover_every_base_value_without_silent_extension_loss() {
    use openiec61850_mms::iec_values::IecQuality;
    let layout = SampleLayout::new(&[SampleType::U8, SampleType::Quality], 5).unwrap();
    for msb in [true, false] {
        let projection = SampleValueProjection::new(
            &[source()],
            &[T::Boolean, T::BitString(13)],
            &[
                M::Field(0),
                if msb {
                    M::Quality13Msb(1)
                } else {
                    M::Quality13Positions(1)
                },
            ],
            &layout,
            InputProjectionLimits::default(),
        )
        .unwrap();
        for flags in 0_u32..8192 {
            let mut wire = 0_u16;
            for position in 0..13 {
                if flags & (1 << position) != 0 {
                    wire |= 0x8000 >> position;
                }
            }
            let word = if msb { u32::from(wire) << 16 } else { flags };
            let mut sample = vec![1];
            sample.extend_from_slice(&word.to_be_bytes());
            let rows = projection.decode(&sample).unwrap();
            let q = IecQuality::from_data(rows[1].borrow_data(), 13).unwrap();
            assert_eq!(q.position_flags(), flags);
            assert_eq!(q.raw_octets(), wire.to_be_bytes());
            assert_published(&projection, &rows, &sample);
        }
        for (unused_bits, last) in [(3, 1), (4, 0)] {
            let mut published = [0xaa; 5];
            let rows = [
                OwnedData::Boolean(true),
                OwnedData::BitString {
                    unused_bits,
                    bytes: vec![0, last],
                },
            ];
            assert!(projection.encode(&rows, &mut published).is_err());
            assert_eq!(published, [0xaa; 5]);
        }
        for bit in 0..32 {
            if (msb && bit < 19) || (!msb && bit >= 13) {
                let mut sample = vec![1];
                sample.extend_from_slice(&(1_u32 << bit).to_be_bytes());
                assert!(projection.decode(&sample).is_err());
            }
        }
    }
    assert!(
        SampleValueProjection::new(
            &[source()],
            &[T::Boolean, T::BitString(13)],
            &[M::Field(0), M::Field(1)],
            &layout,
            InputProjectionLimits::default()
        )
        .is_err()
    );
    for schema in [T::BitString(32), T::Integer(32)] {
        assert!(
            SampleValueProjection::new(
                &[source()],
                &[T::Boolean, schema],
                &[M::Field(0), M::Quality13Msb(1)],
                &layout,
                InputProjectionLimits::default()
            )
            .is_err()
        );
    }
}

#[test]
fn stm32_quality_test_bit_requires_the_explicit_positions_policy() {
    use openiec61850_mms::iec_values::IecQuality;

    // Keep the fixture's Boolean input ahead of the STM32 lab channel at smpCnt=0.
    let mut sample = [1, 0xff, 0xff, 0xff, 0xce, 0, 0, 8, 0];
    if let Ok(hex) = std::env::var("OPENIEC61850_STM32_SV_SAMPLE_HEX") {
        assert_eq!(hex.len(), 64, "expected the 32-byte captured SV sample");
        let captured: Vec<_> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|octet| u8::from_str_radix(core::str::from_utf8(octet).unwrap(), 16).unwrap())
            .collect();
        sample[1..].copy_from_slice(&captured[..8]);
        assert_eq!(&sample[1..5], &(-50_i32).to_be_bytes());
        println!("Quality projection is using captured STM32 sample octets");
    }
    let layout =
        SampleLayout::new(&[SampleType::U8, SampleType::I32, SampleType::Quality], 9).unwrap();
    let limits = InputProjectionLimits::default();
    let raw = SampleValueProjection::new(
        &[source()],
        &[T::Boolean, T::Integer(32), T::BitString(32)],
        &[M::Field(0), M::Field(1), M::Field(2)],
        &layout,
        limits,
    )
    .unwrap();
    assert_eq!(
        raw.decode(&sample).unwrap()[2],
        OwnedData::BitString {
            unused_bits: 0,
            bytes: vec![0, 0, 8, 0],
        }
    );

    let positions = SampleValueProjection::new(
        &[source()],
        &[T::Boolean, T::Integer(32), T::BitString(13)],
        &[M::Field(0), M::Field(1), M::Quality13Positions(2)],
        &layout,
        limits,
    )
    .unwrap();
    let values = positions.decode(&sample).unwrap();
    let quality = IecQuality::from_data(values[2].borrow_data(), 13).unwrap();
    assert_eq!(quality.position_flags(), 0x800);
    assert_eq!(quality.raw_octets(), [0, 0x10]);

    let msb = SampleValueProjection::new(
        &[source()],
        &[T::Boolean, T::Integer(32), T::BitString(13)],
        &[M::Field(0), M::Field(1), M::Quality13Msb(2)],
        &layout,
        limits,
    )
    .unwrap();
    assert!(msb.decode(&sample).is_err());
    let mut msb_sample = sample;
    msb_sample[5..].copy_from_slice(&[0, 0x10, 0, 0]);
    assert_eq!(msb.decode(&msb_sample).unwrap(), values);
    assert!(positions.decode(&msb_sample).is_err());
}

#[cfg(not(feature = "std"))]
use std::println;

#[test]
fn publisher_without_selections_checks_schema_and_raw_width_before_writing() {
    let layout = SampleLayout::new(&[SampleType::U8, SampleType::I16], 3).unwrap();
    let schemas = [T::Integer(8), T::Unsigned(16)];
    let map = [M::Field(1), M::Field(0)];
    let limits = InputProjectionLimits::default();
    assert!(SampleValueProjection::new(&[], &schemas, &map, &layout, limits).is_err());
    assert!(SampleValueProjection::for_publisher(&[], &[], &layout, limits).is_err());
    let publisher = SampleValueProjection::for_publisher(&schemas, &map, &layout, limits).unwrap();
    assert_eq!(publisher.projection().inputs(), 0);
    assert!(publisher.projection().admission().is_none());
    let mut bytes = [0xab; 3];
    for (signed, unsigned) in [(128, 1), (1, 256)] {
        let values = [OwnedData::Integer(signed), OwnedData::Unsigned(unsigned)];
        assert!(publisher.encode(&values, &mut bytes).is_err());
        assert_eq!(bytes, [0xab; 3]);
    }
    let values = [OwnedData::Integer(-128), OwnedData::Unsigned(255)];
    assert!(publisher.encode(&values[..1], &mut bytes).is_err());
    assert!(publisher.encode(&values, &mut bytes[..2]).is_err());
    assert_eq!(bytes, [0xab; 3]);
    publisher.encode(&values, &mut bytes).unwrap();
    assert_eq!(bytes, [255, 255, 128]);
    assert_eq!(publisher.decode(&bytes).unwrap(), values);
    assert_eq!(publisher.project(&bytes).unwrap(), Vec::<OwnedData>::new());
}
