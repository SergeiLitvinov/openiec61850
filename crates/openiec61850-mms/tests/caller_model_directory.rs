//! Protected model name/domain discovery with shared page quotas and caller-owned scans.
use openiec61850_mms::{
    data::DataLimits,
    server::*,
    services::*,
    variable_access::{ObjectName, type_description::TypeLimits},
};
const NAMES: [ObjectName<'static>; 6] = [
    ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"z",
    },
    ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"a",
    },
    ObjectName::DomainSpecific {
        domain_id: b"LD1",
        item_id: b"hidden",
    },
    ObjectName::DomainSpecific {
        domain_id: b"LD2",
        item_id: b"x",
    },
    ObjectName::VmdSpecific(b"top"),
    ObjectName::AssociationSpecific(b"session"),
];
#[derive(Default)]
struct Policy {
    permit: bool,
    calls: usize,
    candidates: usize,
}
impl CallerMmsModelDirectoryPolicy for Policy {
    fn authorize_model_directory(&mut self, request: CallerMmsModelDirectoryRequest<'_>) -> bool {
        assert_eq!(request.association, 7);
        self.calls += 1;
        self.permit
    }
    fn authorize_model_directory_candidate(
        &mut self,
        request: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        assert_eq!(request.variable, NAMES[request.model_index]);
        self.candidates += 1;
        !matches!(request.model_index, 0 | 2)
    }
}
fn request(class: ObjectClass, scope: ObjectScope<'_>) -> CallerMmsModelDirectoryRequest<'_> {
    CallerMmsModelDirectoryRequest {
        invoke_id: 129,
        association: 7,
        query: GetNameListRequest {
            object_class: class,
            object_scope: scope,
            continue_after: None,
        },
    }
}
fn fixture(test: impl FnOnce(&CallerMmsModel<'_, '_, '_, '_>)) {
    let mut bytes = [[0x85, 1, 1, 0x55]; 6];
    let mut index = 0;
    let mut rows = bytes.each_mut().map(|bytes| {
        let row = CallerMmsVariable::new(
            NAMES[index],
            CallerMmsValue::attach(bytes, 3, None, DataLimits::default(), TypeLimits::default())
                .unwrap(),
            true,
        );
        index += 1;
        row
    });
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&model);
}
#[test]
fn domains_deduplicate_after_permission_and_full_scan_retains_exact_markers() {
    fixture(|model| {
        let mut policy = Policy {
            permit: true,
            ..Policy::default()
        };
        let mut workspace = [usize::MAX; 6];
        let limits = CallerMmsDirectoryLimits {
            page: NameListLimits {
                max_identifiers: 1,
                ..NameListLimits::default()
            },
            ..CallerMmsDirectoryLimits::default()
        };
        let mut slots = [CallerNameListSlot::EMPTY; 2];
        let mut names = [0x55; 8];
        let mut scan = CallerNameListScan::new(
            ObjectClass::Domain,
            ObjectScope::VmdSpecific,
            CallerNameListScanLimits {
                max_identifiers: 2,
                max_name_bytes: 8,
                ..CallerNameListScanLimits::default()
            },
            50,
            &mut slots,
            &mut names,
        )
        .unwrap();
        for id in [127, u32::MAX] {
            let mut output = [0x66; 128];
            let n = model
                .encode_directory_response_authorized_into(
                    CallerMmsModelDirectoryRequest {
                        invoke_id: id,
                        query: scan.request(1).unwrap(),
                        association: 7,
                    },
                    limits,
                    &mut policy,
                    &mut workspace,
                    &mut output,
                )
                .unwrap();
            assert!(output[n..].iter().all(|byte| *byte == 0x66));
            scan.accept_response(id, 1, &output[..n]).unwrap();
        }
        assert_eq!(scan.state(), CallerNameListScanState::Complete);
        assert_eq!(scan.identifier(0).unwrap(), b"LD0");
        assert_eq!(scan.identifier(1).unwrap(), b"LD2");
    });
}
#[test]
fn variable_scopes_never_disclose_hidden_names_or_synthesize_other_scopes() {
    fixture(|model| {
        let mut policy = Policy {
            permit: true,
            ..Policy::default()
        };
        let mut workspace = [usize::MAX; 6];
        let mut output = [0x66; 128];
        for (scope, name) in [
            (ObjectScope::DomainSpecific(b"LD0"), b"a".as_slice()),
            (ObjectScope::VmdSpecific, b"top"),
            (ObjectScope::AssociationSpecific, b"session"),
        ] {
            let n = model
                .encode_directory_response_authorized_into(
                    request(ObjectClass::NamedVariable, scope),
                    CallerMmsDirectoryLimits::default(),
                    &mut policy,
                    &mut workspace,
                    &mut output,
                )
                .unwrap();
            let (_, page) = decode_get_name_list_response_borrowed_with_limits(
                &output[..n],
                NameListLimits::default(),
            )
            .unwrap();
            assert_eq!(page.identifiers.len(), 1);
            assert_eq!(page.identifiers.iter().next(), Some(name));
            assert!(!page.more_follows);
        }
        for domain in [b"LD1".as_slice(), b"missing"] {
            let n = model
                .encode_directory_response_authorized_into(
                    request(
                        ObjectClass::NamedVariable,
                        ObjectScope::DomainSpecific(domain),
                    ),
                    CallerMmsDirectoryLimits::default(),
                    &mut policy,
                    &mut workspace,
                    &mut output,
                )
                .unwrap();
            let (_, page) = decode_get_name_list_response_borrowed_with_limits(
                &output[..n],
                NameListLimits::default(),
            )
            .unwrap();
            assert!(page.identifiers.is_empty());
            assert!(!page.more_follows);
        }
    });
}
#[test]
fn unsupported_denied_and_resource_failures_preserve_model_and_output() {
    fixture(|model| {
        let mut policy = Policy::default();
        let mut workspace = [usize::MAX; 6];
        let mut output = [0x66; 128];
        let limits = CallerMmsDirectoryLimits::default();
        let r = request(ObjectClass::Domain, ObjectScope::VmdSpecific);
        assert!(matches!(
            model.encode_directory_response_authorized_into(
                r,
                limits,
                &mut policy,
                &mut [],
                &mut output
            ),
            Err(CallerMmsModelDirectoryError::Workspace { required: 6 })
        ));
        assert!(
            model
                .encode_directory_response_authorized_into(
                    r,
                    limits,
                    &mut policy,
                    &mut workspace,
                    &mut output[..1]
                )
                .is_err()
        );
        let mut unsupported = r;
        unsupported.query.object_scope = ObjectScope::DomainSpecific(b"LD0");
        assert_eq!(
            model.encode_directory_response_authorized_into(
                unsupported,
                limits,
                &mut policy,
                &mut workspace,
                &mut output
            ),
            Err(CallerMmsModelDirectoryError::UnsupportedQuery)
        );
        assert_eq!(policy.calls, 0);
        assert_eq!(
            model.encode_directory_response_authorized_into(
                r,
                limits,
                &mut policy,
                &mut workspace,
                &mut output
            ),
            Err(CallerMmsModelDirectoryError::AccessDenied)
        );
        assert_eq!(policy.candidates, 0);
        assert_eq!(output, [0x66; 128]);
        policy.permit = true;
        let tight = CallerMmsDirectoryLimits {
            max_response_bytes: 12,
            ..limits
        };
        assert!(
            model
                .encode_directory_response_authorized_into(
                    r,
                    tight,
                    &mut policy,
                    &mut workspace,
                    &mut output
                )
                .is_err()
        );
        assert_eq!(output, [0x66; 128]);
        assert_eq!(model.len(), 6);
        assert_eq!(model.name_at(0), Some(NAMES[0]));
    });
}

#[test]
fn permitted_duplicate_domains_share_one_name_and_comparison_budget_is_explicit() {
    struct Permit;
    impl CallerMmsModelDirectoryPolicy for Permit {
        fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
            true
        }
        fn authorize_model_directory_candidate(
            &mut self,
            _: CallerMmsModelDirectoryCandidate<'_>,
        ) -> bool {
            true
        }
    }
    fixture(|model| {
        let mut workspace = [usize::MAX; 6];
        let mut output = [0x66; 128];
        let mut policy = Permit;
        let r = request(ObjectClass::Domain, ObjectScope::VmdSpecific);
        let tight = CallerMmsDirectoryLimits {
            max_name_comparisons: 1,
            ..CallerMmsDirectoryLimits::default()
        };
        assert!(matches!(
            model.encode_directory_response_authorized_into(
                r,
                tight,
                &mut policy,
                &mut workspace,
                &mut output
            ),
            Err(CallerMmsModelDirectoryError::Service(
                ServiceError::ResourceLimitExceeded {
                    resource: "caller directory comparisons",
                    limit: 1
                }
            ))
        ));
        assert_eq!(output, [0x66; 128]);
        let n = model
            .encode_directory_response_authorized_into(
                r,
                CallerMmsDirectoryLimits::default(),
                &mut policy,
                &mut workspace,
                &mut output,
            )
            .unwrap();
        let (_, page) = decode_get_name_list_response_borrowed_with_limits(
            &output[..n],
            NameListLimits::default(),
        )
        .unwrap();
        assert_eq!(page.identifiers.len(), 3);
        let mut names = page.identifiers.iter();
        assert_eq!(names.next(), Some(b"LD0".as_slice()));
        assert_eq!(names.next(), Some(b"LD1".as_slice()));
        assert_eq!(names.next(), Some(b"LD2".as_slice()));
        assert!(!page.more_follows);
    });
}

struct ExtraPolicy;
impl CallerMmsModelDirectoryPolicy for ExtraPolicy {
    fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
        true
    }
    fn authorize_model_directory_candidate(
        &mut self,
        c: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        c.model_index != 0 && c.model_index != 2
    }
}
#[test]
fn additional_names_merge_with_original_rows_visibility_precedes_dedup_and_pages_share_cursor() {
    fixture(|model| {
        let extras = [
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"b",
            },
            NAMES[0],
            ObjectName::DomainSpecific {
                domain_id: b"LD3",
                item_id: b"lg",
            },
        ];
        let limits = CallerMmsDirectoryLimits {
            page: NameListLimits {
                max_identifiers: 1,
                ..NameListLimits::default()
            },
            ..CallerMmsDirectoryLimits::default()
        };
        let mut scratch = [usize::MAX; 9];
        let mut output = [0xa5; 128];
        let mut observed = Vec::new();
        for marker in [None, Some(b"a".as_slice()), Some(b"b".as_slice())] {
            let mut req = request(
                ObjectClass::NamedVariable,
                ObjectScope::DomainSpecific(b"LD0"),
            );
            req.query.continue_after = marker;
            let n = model
                .encode_directory_with_names_authorized_into(
                    req,
                    limits,
                    &mut ExtraPolicy,
                    &mut scratch,
                    &extras,
                    &mut output,
                )
                .unwrap();
            let (_, page) = decode_get_name_list_response_borrowed(&output[..n]).unwrap();
            observed.push((
                page.identifiers.iter().next().unwrap().to_vec(),
                page.more_follows,
            ));
        }
        assert_eq!(
            observed,
            [
                (b"a".to_vec(), true),
                (b"b".to_vec(), true),
                (b"z".to_vec(), false)
            ]
        );
        let limits = CallerMmsDirectoryLimits::default();
        let n = model
            .encode_directory_with_names_authorized_into(
                request(ObjectClass::Domain, ObjectScope::VmdSpecific),
                limits,
                &mut ExtraPolicy,
                &mut scratch,
                &extras,
                &mut output,
            )
            .unwrap();
        let (_, page) = decode_get_name_list_response_borrowed(&output[..n]).unwrap();
        assert_eq!(
            page.identifiers.iter().collect::<Vec<_>>(),
            [b"LD0", b"LD2", b"LD3"]
        );
        output.fill(0xa5);
        assert!(
            model
                .encode_directory_with_names_authorized_into(
                    request(ObjectClass::Domain, ObjectScope::VmdSpecific),
                    limits,
                    &mut ExtraPolicy,
                    &mut scratch[..8],
                    &extras,
                    &mut output
                )
                .is_err()
        );
        assert_eq!(output, [0xa5; 128]);
    });
}
