//! Shared owned/caller IEC grammar, atomic mapping and existing MMS request integration.
use openiec61850_mms::{data::*, data_reference::*, variable_access::*};

#[test]
fn data_mapping_is_atomic_and_preserves_exact_input_domain() {
    let fc = "MX".parse().unwrap();
    for (source, expected) in [
        ("LD0/MMXU1.A.phsA.cVal.mag.f", "MMXU1$MX$A$phsA$cVal$mag$f"),
        ("_LD/_LN._DO.d1", "_LN$MX$_DO$d1"),
    ] {
        assert_eq!(
            CallerDataReference::required_item_bytes(source, 128),
            Ok(expected.len())
        );
        for size in 0..=expected.len() + 2 {
            let mut storage = [0xa5; 128];
            let result = CallerDataReference::parse_into(source, fc, 128, &mut storage[..size]);
            if size < expected.len() {
                assert_eq!(
                    result,
                    Err(ReferenceSliceError::BufferTooSmall {
                        required: expected.len(),
                        available: size
                    })
                );
            } else {
                let mapped = result.unwrap();
                assert_eq!(mapped.item(), expected);
                assert_eq!(mapped.domain().as_ptr(), source.as_ptr());
                #[cfg(feature = "alloc")]
                assert_eq!(
                    mapped.object_name(),
                    DataReference::parse(source, fc, 128).unwrap().object_name()
                );
            }
            if size < expected.len() {
                assert_eq!(storage, [0xa5; 128]);
            } else {
                assert!(storage[expected.len()..].iter().all(|b| *b == 0xa5));
            }
        }
    }
    for source in [
        "",
        "LD",
        "/LN.DO",
        "LD/.DO",
        "LD/LN",
        "LD/LN.",
        "LD/LN..DA",
        "LD/LN.DO.",
        "LD/LN.DO/DA",
        "LD/LN$CF$DO",
        "LD/LN.DO(0)",
        "LD/LN.DO[0]",
        "LD/LN.DO DA",
        "LD/LN.Имя",
        "1LD/LN.DO",
        "LD/LN.1DO",
    ] {
        let mut storage = [0xa5; 128];
        let error = CallerDataReference::parse_into(source, fc, 256, &mut storage).unwrap_err();
        assert_eq!(
            CallerDataReference::required_item_bytes(source, 256),
            Err(ReferenceError::InvalidSyntax)
        );
        assert_eq!(
            error,
            ReferenceSliceError::Reference(ReferenceError::InvalidSyntax),
            "{source}"
        );
        #[cfg(feature = "alloc")]
        assert_eq!(
            DataReference::parse(source, fc, 256),
            Err(ReferenceError::InvalidSyntax)
        );
        assert_eq!(storage, [0xa5; 128]);
    }
    for limit in [0, 7] {
        assert_eq!(
            CallerDataReference::required_item_bytes("LD/LN.DO", limit),
            Err(ReferenceError::IdentifierTooLong)
        );
        let mut storage = [0xa5; 128];
        assert_eq!(
            CallerDataReference::parse_into("LD/LN.DO", fc, limit, &mut storage),
            Err(ReferenceSliceError::Reference(
                ReferenceError::IdentifierTooLong
            ))
        );
        assert_eq!(storage, [0xa5; 128]);
    }
    for fc in [
        "ST", "MX", "CO", "SP", "SG", "SE", "SV", "CF", "DC", "EX", "SR", "BL", "OR",
    ] {
        let mut item = [0; 8];
        let mapped =
            CallerDataReference::parse_into("LD/LN.DO", fc.parse().unwrap(), 8, &mut item).unwrap();
        assert_eq!(&mapped.item()[3..5], fc);
    }
}

#[test]
fn data_set_scopes_share_owned_grammar_and_preflight_storage() {
    for (source, expected, domain) in [
        ("LD0/LLN0.events", "LLN0$events", Some("LD0")),
        ("@association_ds", "association_ds", None),
    ] {
        for size in 0..=expected.len() + 1 {
            let mut item = [0xa5; 128];
            match CallerDataSetReference::parse_into(source, expected.len(), &mut item[..size]) {
                Ok(mapped) => {
                    assert_eq!(mapped.item(), expected);
                    assert_eq!(mapped.domain(), domain);
                    #[cfg(feature = "alloc")]
                    assert_eq!(
                        mapped.object_name(),
                        openiec61850_mms::ied::DataSetReference::parse(source)
                            .unwrap()
                            .object_name()
                    );
                }
                Err(error) => assert_eq!(
                    error,
                    ReferenceSliceError::BufferTooSmall {
                        required: expected.len(),
                        available: size
                    }
                ),
            }
            if size < expected.len() {
                assert_eq!(item, [0xa5; 128]);
            } else {
                assert!(item[expected.len()..].iter().all(|b| *b == 0xa5));
            }
        }
        let mut item = [0xa5; 128];
        assert_eq!(
            CallerDataSetReference::parse_into(source, expected.len() - 1, &mut item),
            Err(ReferenceSliceError::Reference(
                ReferenceError::IdentifierTooLong
            ))
        );
        assert_eq!(item, [0xa5; 128]);
    }
    for source in [
        "",
        "@",
        "@@foo",
        "@a.b",
        "@Имя",
        "LD/LN",
        "LD/LN.",
        "LD/LN.a.b",
        "LD/LN.a/b",
        "/LN.ds",
        "LD/1LN.ds",
    ] {
        let mut item = [0xa5; 128];
        assert_eq!(
            CallerDataSetReference::parse_into(source, 256, &mut item),
            Err(ReferenceSliceError::Reference(
                ReferenceError::InvalidSyntax
            )),
            "{source}"
        );
        #[cfg(feature = "alloc")]
        assert_eq!(
            openiec61850_mms::ied::DataSetReference::parse(source),
            Err(ReferenceError::InvalidSyntax)
        );
        assert_eq!(item, [0xa5; 128]);
    }
}

#[test]
fn mapped_names_feed_existing_read_write_and_named_list_codecs() {
    let mut item = [0; 64];
    let mapped =
        CallerDataReference::parse_into("LD0/LLN0.Mod.stVal", "ST".parse().unwrap(), 64, &mut item)
            .unwrap();
    let names = [mapped.object_name()];
    let access = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let mut wire = [0; 256];
    let request = BorrowedReadRequest {
        specification_with_result: true,
        variables: access,
    };
    let length = encode_read_request_into(127, request, &mut wire).unwrap();
    assert_eq!(
        decode_read_request_borrowed(&wire[..length]).unwrap(),
        (127, request)
    );
    let values = [BorrowedData::Integer(1)];
    let write = BorrowedWriteRequest {
        variables: access,
        values: BorrowedDataValues::from_slice(&values),
    };
    let length = encode_write_request_into(128, write, &mut wire).unwrap();
    assert_eq!(
        decode_write_request_borrowed(&wire[..length]).unwrap(),
        (128, write)
    );
    for source in ["LD0/LLN0.events", "@events"] {
        let mut ds_item = [0; 64];
        let ds = CallerDataSetReference::parse_into(source, 64, &mut ds_item).unwrap();
        let request = BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::VariableListName(ds.object_name()),
        };
        let length = encode_read_request_into(u32::MAX, request, &mut wire).unwrap();
        assert_eq!(
            decode_read_request_borrowed(&wire[..length]).unwrap(),
            (u32::MAX, request)
        );
    }
}
