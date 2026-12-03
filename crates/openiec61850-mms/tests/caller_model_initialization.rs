//! Startup checks run with no default features as well as in the workspace pass.
use openiec61850_mms::{data::BorrowedData, server::*, variable_access::ObjectName};
const SEEDS: [CallerMmsVariableSeed<'static>; 2] = [
    CallerMmsVariableSeed {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"a",
        },
        encoded_value: &[0x83, 1, 0],
        encoded_type: &[0x83, 0],
        writable: false,
    },
    CallerMmsVariableSeed {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"b",
        },
        encoded_value: &[0x83, 1, 0xff],
        encoded_type: &[0x83, 0],
        writable: true,
    },
];
#[test]
fn partitioned_values_share_one_transaction_and_one_budget() {
    let committed = [CallerMmsValueSeed {
        encoded_value: SEEDS[0].encoded_value,
        encoded_type: SEEDS[0].encoded_type,
    }];
    let working = [CallerMmsValueSeed {
        encoded_value: SEEDS[1].encoded_value,
        encoded_type: SEEDS[1].encoded_type,
    }];
    for mode in 0..4 {
        let mut bytes = [[0x77; 16]; 2];
        let [first, last] = bytes.each_mut();
        let mut limits = CallerMmsInitializationLimits::default();
        let mut final_set = working;
        match mode {
            0 => final_set[0].encoded_type = &[0x85, 1, 8],
            1 => limits.maximum_encoded_bytes = 9, // each set fits separately, combined 10 refuses
            2 => limits.model.max_variables = 1,
            _ => {}
        }
        let last = if mode == 3 {
            &mut last[..2]
        } else {
            last.as_mut_slice()
        };
        let failure =
            initialize_caller_value_sets(&[&committed, &[], &final_set], [first, last], limits)
                .unwrap_err();
        let (buffers, _) = failure.into_parts();
        assert!(buffers.into_iter().all(|b| b.iter().all(|v| *v == 0x77)));
        assert_eq!(bytes, [[0x77; 16]; 2]);
    }
    let mut bytes = [[0xa5; 16]; 2];
    let values = initialize_caller_value_sets(
        &[&[], &committed, &working, &[]],
        bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    assert_eq!(values[0].value().unwrap(), BorrowedData::Boolean(false));
    assert_eq!(values[1].value().unwrap(), BorrowedData::Boolean(true));
    for value in values {
        let (buffer, length) = value.into_storage();
        assert!(buffer[length..].iter().all(|v| *v == 0xa5));
    }
    let empty = initialize_caller_value_sets::<0>(
        &[&[], &[]],
        [],
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    assert!(empty.is_empty());
}
#[test]
fn initialize_original_rows_and_preserve_tails() {
    let mut bytes = [[0xa5; 16]; 2];
    let mut rows = initialize_caller_model(
        &SEEDS,
        bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    assert_eq!(model.len(), 2);
    for (i, seed) in SEEDS.iter().enumerate() {
        assert_eq!(
            model.get(seed.name).unwrap().value().unwrap(),
            BorrowedData::Boolean(i != 0)
        );
        assert_eq!(model.writable(seed.name), Some(i != 0));
    }
    for row in rows {
        let (_, value, _) = row.into_parts();
        let (bytes, length) = value.into_storage();
        assert_eq!(length, 3);
        assert!(bytes[length..].iter().all(|b| *b == 0xa5));
    }
}
#[test]
fn late_refusal_recovers_every_untouched_buffer() {
    for mode in 0..9 {
        let mut seeds = SEEDS;
        let mut limits = CallerMmsInitializationLimits::default();
        match mode {
            0 => seeds[1].name = seeds[0].name,
            1 => seeds[1].encoded_type = &[0x85, 1, 8],
            2 => seeds[1].encoded_value = &[0x83, 2, 0],
            3 => seeds[1].name = ObjectName::VmdSpecific(b"\xff"),
            4 => limits.maximum_encoded_bytes = 1,
            5 => limits.model.max_variables = 1,
            6 => limits.data.max_values = 0,
            7 => limits.types.max_depth = 0,
            _ => {}
        }
        let mut first = [0x77; 16];
        let mut second = [0x88; 16];
        let second_buffer = if mode == 8 {
            &mut second[..2]
        } else {
            &mut second[..]
        };
        let failure =
            initialize_caller_model(&seeds, [&mut first, second_buffer], limits).unwrap_err();
        let (buffers, _) = failure.into_parts();
        assert!(buffers[0].iter().all(|b| *b == 0x77));
        assert!(buffers[1].iter().all(|b| *b == 0x88));
        assert_eq!(first, [0x77; 16]);
        assert_eq!(second, [0x88; 16]);
    }
}
#[test]
fn exact_cardinality_and_zero_rows() {
    let mut bytes = [0x5a; 16];
    assert!(
        initialize_caller_model(
            &SEEDS,
            [bytes.as_mut_slice()],
            CallerMmsInitializationLimits::default()
        )
        .is_err()
    );
    assert_eq!(bytes, [0x5a; 16]);
    let mut rows =
        initialize_caller_model(&[], [], CallerMmsInitializationLimits::default()).unwrap();
    assert!(
        CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default())
            .unwrap()
            .is_empty()
    );
}
