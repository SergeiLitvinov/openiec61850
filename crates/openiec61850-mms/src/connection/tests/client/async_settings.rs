//! Wire-level compound SGCB ownership, quotas and recovery.
use super::async_compound::{drive, send};
use super::*;
use crate::{
    caller_ied::settings::{
        CallerSettingEngineeringBinding, CallerSettingEngineeringEvidence,
        CallerSettingEngineeringGuard, CallerSettingGroupPhase,
    },
    data_reference::{DataReference, FunctionalConstraint},
    ied::{IedClient, asynchronous::SettingGroupEditConfig, settings::SettingGroupReference},
    variable_access::type_description::{self, TypeDescription, TypeLimits, VariableAttributes},
};
use std::cell::Cell;
mod selected;

struct Lease(Cell<bool>);
impl CallerSettingEngineeringGuard for Lease {
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence> {
        self.0.get().then_some(CallerSettingEngineeringEvidence {
            association_epoch: 1,
            model_version: 7,
        })
    }
}

#[test]
fn async_settings_unpolled_and_pending_startup_drop_have_distinct_receipts() {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    let (mms, _server, _stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let lease = Lease(Cell::new(true));
    let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
    let config =
        || SettingGroupEditConfig::new(SettingGroupReference::parse("LD/LLN0.SGCB").unwrap(), 2, 1);
    let mut receipt = None;
    {
        let mut adapter = client.asynchronous(&mut wake);
        drop(adapter.setting_group_edit(config(), binding, &mut receipt, context()));
    }
    assert!(receipt.is_none());
    assert_eq!(client.state(), MmsClientState::Ready);
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future =
            Box::pin(adapter.setting_group_edit(config(), binding, &mut receipt, context()));
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
        drop(future);
    }
    let state = receipt.unwrap();
    assert_eq!(state.phase, CallerSettingGroupPhase::Failed);
    assert_eq!(state.pending, None);
    assert!(!state.selection_possible);
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert!(wake.disarms > 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Ordered SGCB peer and refusal/recovery matrix"
)]
fn async_settings_edit_reads_stages_confirms_releases_and_retains_uncertainty() {
    for case in 0..5 {
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let lease = Lease(Cell::new(true));
        let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
        let mut receipt = None;
        let value = DataReference::parse(
            "LD/GGIO1.value",
            "SE".parse::<FunctionalConstraint>().unwrap(),
            129,
        )
        .unwrap();
        let sg = DataReference::parse(
            "LD/GGIO1.value",
            "SG".parse::<FunctionalConstraint>().unwrap(),
            129,
        )
        .unwrap();
        let other = DataReference::parse(
            "OTHER/GGIO1.value",
            "SE".parse::<FunctionalConstraint>().unwrap(),
            129,
        )
        .unwrap();
        let (mut selected, mut stages, mut confirmations, mut metadata) = (0, 0, 0, 0);
        let result = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                async {
                    let mut edit = adapter
                        .setting_group_edit(
                            SettingGroupEditConfig::new(
                                SettingGroupReference::parse("LD/LLN0.SGCB").unwrap(),
                                2,
                                1,
                            ),
                            binding,
                            &mut receipt,
                            context(),
                        )
                        .await?;
                    assert!(edit.stage(&sg, Data::Boolean(true)).await.is_err());
                    assert!(edit.stage(&other, Data::Boolean(true)).await.is_err());
                    assert!(edit.stage(&value, Data::Unsigned(3)).await.is_err());
                    assert_eq!(edit.recovery().writes_admitted, 0);
                    assert_eq!(edit.read(&sg).await?, OwnedData::Boolean(false));
                    edit.stage(&value, Data::Boolean(true)).await?;
                    if case == 2 {
                        return Ok(edit.recovery());
                    }
                    if case == 3 {
                        lease.0.set(false);
                    }
                    if case == 0 || case == 1 {
                        assert!(edit.stage(&value, Data::Boolean(false)).await.is_err());
                        assert_eq!(edit.recovery().writes_admitted, 1);
                    }
                    edit.confirm().await?;
                    if case != 1 {
                        edit.release(context()).await?;
                    }
                    Ok(edit.recovery())
                },
                &mut server,
                |server, request| {
                    if let Ok((id, _)) =
                        type_description::decode_request(&request, TypeLimits::default())
                    {
                        metadata += 1;
                        let mut out = Vec::new();
                        type_description::encode_response(
                            id,
                            &VariableAttributes {
                                deletable: false,
                                description: TypeDescription::Boolean,
                            },
                            TypeLimits::default(),
                            &mut out,
                        )
                        .unwrap();
                        send(server, &out);
                    } else if let Ok((id, request)) = decode_read_request(&request) {
                        let VariableAccess::ListOfVariables(names) = request.variables else {
                            panic!("named values");
                        };
                        let values = if names.len() == 1 {
                            vec![AccessResult::Success(Data::Boolean(false))]
                        } else {
                            vec![
                                AccessResult::Success(Data::Unsigned(2)),
                                AccessResult::Success(Data::Unsigned(1)),
                                AccessResult::Success(Data::Unsigned(selected)),
                                AccessResult::Success(Data::Boolean(false)),
                                AccessResult::Success(Data::UtcTime(&[0; 8])),
                            ]
                        };
                        send(server, &read_response(id, values));
                    } else {
                        let (id, request) = decode_write_request(&request).unwrap();
                        let VariableAccess::ListOfVariables(names) = request.variables else {
                            panic!("named values");
                        };
                        let ObjectName::DomainSpecific { domain_id, item_id } = names[0] else {
                            panic!("domain");
                        };
                        assert_eq!(domain_id, b"LD");
                        if item_id.ends_with(b"$EditSG") {
                            let Data::Unsigned(group) = request.values[0] else {
                                panic!("group");
                            };
                            selected = group;
                        } else if item_id.ends_with(b"$CnfEdit") {
                            confirmations += 1;
                            if case == 1 {
                                selected = 0;
                            }
                        } else {
                            assert_eq!(item_id, b"GGIO1$SE$value");
                            assert_eq!(request.values, [Data::Boolean(true)]);
                            stages += 1;
                        }
                        let mut out = Vec::new();
                        encode_write_response(
                            id,
                            &[if case == 4 && stages == 1 {
                                WriteResult::Failure(3)
                            } else {
                                WriteResult::Success
                            }],
                            &mut out,
                        );
                        send(server, &out);
                    }
                },
            )
        };
        assert_eq!((stages, metadata), (1, 3));
        let recovery = receipt.unwrap();
        assert_eq!(recovery.writes_admitted, 1);
        assert_eq!(recovery.pending, None);
        if case <= 1 {
            assert_eq!(result.unwrap().phase, CallerSettingGroupPhase::Complete);
            assert_eq!(recovery.phase, CallerSettingGroupPhase::Complete);
            assert!(recovery.confirmed);
            assert_eq!(confirmations, 1);
            assert_eq!(client.state(), MmsClientState::Ready);
        } else {
            assert_eq!(recovery.phase, CallerSettingGroupPhase::Failed);
            assert!(recovery.selection_possible && recovery.staged_possible);
            assert_eq!(confirmations, 0);
            assert_eq!(client.state(), MmsClientState::Disconnected);
            if case == 4 {
                assert!(matches!(
                    result,
                    Err(crate::ied::blocking::IedError::Access(3))
                ));
            }
            if case == 3 {
                assert!(result.is_err());
            }
        }
    }
}
