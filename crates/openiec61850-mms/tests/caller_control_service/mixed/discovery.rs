//! Connection-preserving discovery/CO/data composition and original-owner teardown.
use super::*;
struct Permit;
impl ControlGroupAttributesPolicy for Permit {}
impl CallerMmsAccessPolicy for Permit {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for Permit {}
impl CallerNamedListDirectoryPolicy for Permit {}
impl CallerMmsModelDirectoryPolicy for Permit {
    fn authorize_variable_attributes(&mut self, _: CallerMmsVariableAttributesAccess<'_>) -> bool {
        true
    }
}
fn serve(
    services: &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Permit>,
    group: &mut CallerMmsControlGroup<'_, '_, '_>,
    request: BorrowedMmsRequest<'_>,
    owner: CallerMmsReportAssociation,
    handler: &mut impl CallerControlGroupHandler<Error = u16>,
    out: &mut [u8],
) -> Result<usize, CallerMmsControlDirectoryError> {
    let mut policy = GroupPolicy {
        denied: None,
        calls: 0,
    };
    let mut ctl = [0; 256];
    let mut dispatch = ControlDispatch {
        association: owner,
        now: 0,
        max_response_bytes: 1024,
        policy: &mut policy,
        handler,
        value: &mut ctl,
        candidates: &mut [],
    };
    let mut outcomes = [WriteResult::Success; 4];
    let mut bytes = [[0; 256]; 4];
    let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut errors = [const { None }; 4];
    let mut reply = [0; 1024];
    let mut workspace = CallerMmsControlDataWorkspace {
        outcomes: &mut outcomes,
        values: &mut values,
        errors: &mut errors,
        reply: &mut reply,
    };
    services
        .with_control_discovery(
            &mut [0; 16],
            CallerMmsDirectoryLimits::default(),
            group,
            &mut dispatch,
            &mut workspace,
            &mut |_: ControlGroupFailure<'_>| 3,
        )
        .handle_service(
            BorrowedServerRequest {
                invoke_id: 19,
                value: request,
            },
            out,
        )
}

#[test]
fn discovery_and_data_share_retained_control_and_original_disconnect() {
    with_services(
        [ControlModel::SelectBeforeOperate, ControlModel::Direct],
        &[],
        &mut Permit,
        |services, group| {
            let calls = Cell::new(0);
            let mut handler = |target: ObjectName<'_>, operation: CallerControlOperation<'_>| {
                assert_eq!(target, OPER);
                assert_eq!(operation.value, BorrowedData::Boolean(true));
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut out = [0; 1024];
            // Discovery uses the original retained type, without selecting or actuating.
            let size = serve(
                services,
                group,
                BorrowedMmsRequest::GetVariableAccessAttributes {
                    name: OPER,
                    limits: TypeLimits::default(),
                },
                OWNER,
                &mut handler,
                &mut out,
            )
            .unwrap();
            assert!(size > 0);
            assert_eq!(calls.get(), 0);
            let names = [OPER];
            let mut encoded = [0; 256];
            let size = command(&mut encoded, true, 8, 0, 0);
            let command = [decode_data_borrowed(&encoded[..size]).unwrap()];
            let operate = write(
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names)),
                &command,
            );
            let select_names = [SBO];
            let select = read(BorrowedVariableAccess::ListOfVariables(
                BorrowedVariables::from_names(&select_names),
            ));
            // Drain the refusal diagnostic before sending the next control request.
            let size = serve(services, group, operate, OWNER, &mut handler, &mut out).unwrap();
            assert_eq!(
                decode_write_response_borrowed(&out[..size])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Failure(3))
            );
            assert_eq!(calls.get(), 0);
            let refused = group.information_next(OWNER, 1).unwrap().token;
            group.acknowledge_information(refused).unwrap();
            serve(services, group, select, OWNER, &mut handler, &mut out).unwrap();
            // A foreign teardown cannot clear the original selection.
            group.disconnect(OTHER);
            assert!(matches!(
                serve(services, group, operate, OTHER, &mut handler, &mut out),
                Err(CallerMmsControlDirectoryError::Control(
                    ControlServiceError::Association
                ))
            ));
            let size = serve(services, group, operate, OWNER, &mut handler, &mut out).unwrap();
            assert_eq!(
                decode_write_response_borrowed(&out[..size])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Success)
            );
            assert_eq!(calls.get(), 1);
            // Retain a fresh selection, then retire its exact connection.
            serve(services, group, select, OWNER, &mut handler, &mut out).unwrap();
            group.disconnect(OWNER);
            let size = serve(services, group, operate, OWNER, &mut handler, &mut out).unwrap();
            assert_eq!(
                decode_write_response_borrowed(&out[..size])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Failure(3))
            );
            assert_eq!(calls.get(), 1);
            // Ordinary-only Write is delegated to the original atomic data service.
            let ordinary = [A, READ_ONLY];
            let values = [BorrowedData::Integer(8), BorrowedData::Integer(9)];
            assert!(matches!(
                serve(
                    services,
                    group,
                    write(
                        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                            &ordinary
                        )),
                        &values
                    ),
                    OWNER,
                    &mut handler,
                    &mut out
                ),
                Err(CallerMmsControlDirectoryError::Directory(
                    CallerMmsDirectoryDataServiceError::Data(_)
                ))
            ));
        },
    );
}
