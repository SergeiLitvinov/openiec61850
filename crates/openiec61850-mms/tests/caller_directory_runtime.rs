//! Directory/Create/Delete/Read/Write on one retained protected runtime and scratch pool.
use core::cell::Cell;
use openiec61850_mms::{
    data::*,
    runner::BorrowedMmsRequest,
    server::*,
    services::*,
    variable_access::{
        type_description::{self, BorrowedType, BorrowedTypeDescription, TypeLimits},
        *,
    },
};
struct Policy<'a> {
    directory: &'a Cell<bool>,
}
impl CallerMmsAccessPolicy for Policy<'_> {
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for Policy<'_> {
    fn authorize_define(&mut self, _: CallerNamedListDefineAccess<'_>) -> bool {
        true
    }
    fn authorize_attributes(&mut self, _: CallerNamedListAttributesAccess<'_>) -> bool {
        true
    }
    fn authorize_delete(&mut self, _: CallerNamedListDeleteAccess<'_>) -> bool {
        true
    }
    fn authorize_delete_match(&mut self, _: CallerNamedListDeleteMatch<'_>) -> bool {
        true
    }
}
impl CallerNamedListDirectoryPolicy for Policy<'_> {
    fn authorize_directory(&mut self, r: CallerNamedListDirectoryRequest<'_>) -> bool {
        assert_eq!(r.association, 7);
        self.directory.get()
    }
    fn authorize_directory_entry(&mut self, r: CallerNamedListDirectoryEntryAccess<'_>) -> bool {
        assert_eq!(r.list.owner, Some(7));
        true
    }
}
impl CallerMmsModelDirectoryPolicy for Policy<'_> {
    fn authorize_variable_attributes(&mut self, r: CallerMmsVariableAttributesAccess<'_>) -> bool {
        assert_eq!(r.request.association, 7);
        assert!(!r.attributes.deletable);
        self.directory.get()
    }
    fn authorize_model_directory(&mut self, r: CallerMmsModelDirectoryRequest<'_>) -> bool {
        assert_eq!(r.association, 7);
        self.directory.get()
    }
    fn authorize_model_directory_candidate(
        &mut self,
        _: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        true
    }
}
fn request(value: BorrowedMmsRequest<'_>) -> BorrowedServerRequest<'_> {
    BorrowedServerRequest {
        invoke_id: 129,
        value,
    }
}
fn query() -> GetNameListRequest<'static> {
    GetNameListRequest {
        object_class: ObjectClass::NamedVariableList,
        object_scope: ObjectScope::AssociationSpecific,
        continue_after: None,
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one runtime alternates mutations, discovery and value services while retaining identical caller scratch"
)]
fn interleaved_management_directory_and_value_services_reuse_one_runtime() {
    let directory = Cell::new(true);
    let mut policy = Policy {
        directory: &directory,
    };
    let schema = BorrowedTypeDescription::Integer(32);
    let mut value_bytes = [0x85, 1, 1, 0x55];
    let name = ObjectName::VmdSpecific(b"value");
    let mut rows = [CallerMmsVariable::new(
        name,
        CallerMmsValue::attach(
            &mut value_bytes,
            3,
            Some(BorrowedType::from_node(&schema)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap(),
        true,
    )];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut definition_bytes = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut definition_bytes)];
    let mut lists =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let mut candidate = [0x55; 32];
    let mut write_scratch = [CallerMmsWriteBuffer::new(&mut candidate)];
    let mut write_results = [WriteResult::Failure(3)];
    let mut services = CallerMmsLocalDataServices::new(
        &mut model,
        &mut lists,
        7,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut write_scratch,
            write_results: &mut write_results,
        },
        CallerMmsDataServiceLimits::default(),
    )
    .unwrap();
    let mut workspace = [usize::MAX; 1];
    {
        let mut runtime =
            services.with_discovery(&mut workspace, CallerMmsDirectoryLimits::default());
        let names = [name];
        let mut output = [0x66; 256];
        for list_name in [b"first".as_slice(), b"replacement"] {
            let definition = BorrowedNamedVariableList {
                name: ObjectName::AssociationSpecific(list_name),
                variables: BorrowedVariables::from_names(&names),
            };
            let create = request(BorrowedMmsRequest::DefineNamedVariableList(definition));
            assert!(runtime.handle_service(create, &mut output[..1]).is_err());
            assert_eq!(output, [0x66; 256]);
            let n = runtime
                .handle_service(
                    request(BorrowedMmsRequest::GetNameList(query())),
                    &mut output,
                )
                .unwrap();
            assert!(
                decode_get_name_list_response_borrowed_with_limits(
                    &output[..n],
                    NameListLimits::default()
                )
                .unwrap()
                .1
                .identifiers
                .is_empty()
            );
            runtime.handle_service(create, &mut output).unwrap();
            let mut variables = query();
            variables.object_class = ObjectClass::NamedVariable;
            variables.object_scope = ObjectScope::VmdSpecific;
            let n = runtime
                .handle_service(
                    request(BorrowedMmsRequest::GetNameList(variables)),
                    &mut output,
                )
                .unwrap();
            let (_, page) = decode_get_name_list_response_borrowed_with_limits(
                &output[..n],
                NameListLimits::default(),
            )
            .unwrap();
            assert_eq!(page.identifiers.iter().next(), Some(b"value".as_slice()));

            let mut wire = [0; 128];
            let len = encode_get_name_list_request_into(129, query(), &mut wire).unwrap();
            let n = runtime
                .adapter()
                .handle_pdu(&wire[..len], &mut output)
                .unwrap();
            let (_, page) = decode_get_name_list_response_borrowed_with_limits(
                &output[..n],
                NameListLimits::default(),
            )
            .unwrap();
            assert_eq!(page.identifiers.iter().next(), Some(list_name));
            assert!(!page.more_follows);
            let n = runtime
                .handle_service(
                    request(BorrowedMmsRequest::GetNamedVariableListAttributes(
                        definition.name,
                    )),
                    &mut output,
                )
                .unwrap();
            assert_eq!(
                decode_get_named_variable_list_attributes_response_borrowed(
                    &output[..n],
                    VariableAccessLimits::default()
                )
                .unwrap()
                .1
                .variables
                .len(),
                1
            );
            let mut metadata_wire = [0; 128];
            let length = type_description::encode_request_into(
                129,
                name,
                TypeLimits::default(),
                &mut metadata_wire,
            )
            .unwrap();
            let n = runtime
                .adapter()
                .handle_pdu(&metadata_wire[..length], &mut output)
                .unwrap();
            let (_, attributes) =
                type_description::decode_response_borrowed(&output[..n], TypeLimits::default())
                    .unwrap();
            assert_eq!(attributes.description.node(), schema);
            assert!(!attributes.deletable);
            directory.set(false);
            output.fill(0x66);
            assert!(matches!(
                runtime.handle_service(
                    request(BorrowedMmsRequest::GetNameList(query())),
                    &mut output
                ),
                Err(CallerMmsDirectoryDataServiceError::Directory(
                    CallerNamedListDirectoryError::AccessDenied
                ))
            ));
            assert_eq!(output, [0x66; 256]);
            assert!(matches!(
                runtime.handle_service(
                    request(BorrowedMmsRequest::GetVariableAccessAttributes {
                        name,
                        limits: TypeLimits::default()
                    }),
                    &mut output
                ),
                Err(CallerMmsDirectoryDataServiceError::VariableAttributes(
                    CallerMmsVariableAttributesError::AccessDenied
                ))
            ));
            assert_eq!(output, [0x66; 256]);
            let data = [BorrowedData::Integer(42)];
            let n = runtime
                .handle_service(
                    request(BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::VariableListName(definition.name),
                        values: BorrowedDataValues::from_slice(&data),
                    })),
                    &mut output,
                )
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..n])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Success)
            );
            let n = runtime
                .handle_service(
                    request(BorrowedMmsRequest::Read(BorrowedReadRequest {
                        specification_with_result: false,
                        variables: BorrowedVariableAccess::VariableListName(definition.name),
                    })),
                    &mut output,
                )
                .unwrap();
            assert_eq!(
                decode_read_response_borrowed(&output[..n])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(BorrowedAccessResult::Success(data[0]))
            );
            directory.set(true);
            let list_names = [definition.name];
            let delete = request(BorrowedMmsRequest::DeleteNamedVariableList(
                BorrowedDeleteNamedVariableListRequest {
                    scope: DeleteScope::Specific,
                    names: BorrowedObjectNames::from_slice(&list_names),
                    domain: None,
                },
            ));
            let n = runtime.handle_service(delete, &mut output).unwrap();
            assert_eq!(
                decode_delete_named_variable_list_response(&output[..n])
                    .unwrap()
                    .1
                    .number_deleted,
                1
            );
            let n = runtime
                .handle_service(
                    request(BorrowedMmsRequest::GetNameList(query())),
                    &mut output,
                )
                .unwrap();
            assert!(
                decode_get_name_list_response_borrowed_with_limits(
                    &output[..n],
                    NameListLimits::default()
                )
                .unwrap()
                .1
                .identifiers
                .is_empty()
            );
            output.fill(0x66);
        }
    }
    assert!(services.named_lists().is_empty());
    assert_eq!(workspace.len(), 1);
}
