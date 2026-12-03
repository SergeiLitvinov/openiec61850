//! Independent whole-array, index/range and structure-component edits with retained roots.
use super::*;
use openiec61850_mms::variable_access::type_description::BorrowedTypeDescription;

fn integers(values: &[i64]) -> OwnedData {
    OwnedData::Array(values.iter().copied().map(OwnedData::Integer).collect())
}
#[allow(
    clippy::too_many_lines,
    reason = "One retained six-root selected staging/commit-or-discard peer transaction"
)]
pub(super) fn exercise(address: SocketAddr, context: OperationContext<'_>, mode: &str) {
    let all_refused = mode == "aggregate-all-denied";
    let mut client = connect(address, context);
    let mut wake = TickWake::default();
    let lease = FixtureLease;
    let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
    let sgcb = SettingGroupReference::parse("PeerLD0/LLN0.SGCB").unwrap();
    let committed_vector = reference("PeerLD0/LLN0.Vector.setVal", "SG");
    let editing_vector = reference("PeerLD0/LLN0.Vector.setVal", "SE");
    let committed_profile = reference("PeerLD0/LLN0.Profile.setVal", "SG");
    let editing_profile = reference("PeerLD0/LLN0.Profile.setVal", "SE");
    let committed_scalar = reference("PeerLD0/LLN0.Setting.setVal", "SG");
    let editing_scalar = reference("PeerLD0/LLN0.Setting.setVal", "SE");
    let whole = DataSelection::new(editing_vector.clone());
    let middle = whole.clone().index(1).unwrap();
    let range = whole.clone().range(0, 2).unwrap();
    let all = whole.clone().all().unwrap();
    let enabled = DataSelection::new(editing_profile.clone())
        .component("enabled")
        .unwrap();
    let mut receipt = None;
    {
        let mut adapter = client.asynchronous(&mut wake);
        finish(async {
            let mut config = SettingGroupEditConfig::new(sgcb.clone(), 1, 5);
            config.reservation_status = true;
            let mut edit = adapter
                .setting_group_edit(config, binding, &mut receipt, context)
                .await?;
            {
                let mut snapshot = edit
                    .metadata_snapshot(
                        &[
                            committed_scalar.clone(),
                            editing_scalar,
                            committed_vector.clone(),
                            editing_vector.clone(),
                            committed_profile.clone(),
                            editing_profile.clone(),
                        ],
                        SettingMetadataSnapshotLimits {
                            max_entries: 6,
                            max_retained_bytes: 1024,
                        },
                        7,
                    )
                    .await?;
                assert_eq!(snapshot.len(), 6);
                assert_eq!(snapshot.generation(), 7);
                let BorrowedTypeDescription::Array { count, element } =
                    snapshot.schema(&editing_vector)?.node()
                else {
                    panic!("array root");
                };
                assert_eq!(count, 3);
                assert_eq!(element.node(), BorrowedTypeDescription::Integer(32));
                assert_eq!(
                    snapshot.read(&DataSelection::new(committed_scalar)).await?,
                    OwnedData::Integer(22)
                );
                assert_eq!(
                    snapshot
                        .read(&DataSelection::new(committed_vector.clone()))
                        .await?,
                    integers(&[21, 22, 23])
                );
                assert_eq!(snapshot.read(&whole).await?, integers(&[11, 12, 13]));
                assert!(
                    snapshot
                        .stage(&whole.clone().index(3).unwrap(), Data::Integer(99))
                        .await
                        .is_err()
                );
                assert!(snapshot.stage(&middle, Data::Unsigned(77)).await.is_err());
                snapshot
                    .stage(
                        &whole,
                        Data::Array(vec![
                            Data::Integer(31),
                            Data::Integer(32),
                            Data::Integer(33),
                        ]),
                    )
                    .await?;
                snapshot.stage(&middle, Data::Integer(77)).await?;
                snapshot
                    .stage(
                        &range,
                        Data::Array(vec![Data::Integer(66), Data::Integer(77)]),
                    )
                    .await?;
                assert_eq!(snapshot.read(&middle).await?, OwnedData::Integer(77));
                assert_eq!(snapshot.read(&range).await?, integers(&[66, 77]));
                if all_refused {
                    assert!(
                        matches!(snapshot.read(&all).await, Err(IedError::Access(10))),
                        "Pinned peer's observed all-elements refusal must remain exact"
                    );
                    return Ok(());
                }
                assert_eq!(snapshot.read(&whole).await?, integers(&[66, 77, 33]));
                snapshot
                    .stage(
                        &DataSelection::new(editing_profile),
                        Data::Structure(vec![Data::Integer(8), Data::Boolean(true)]),
                    )
                    .await?;
                snapshot.stage(&enabled, Data::Boolean(false)).await?;
                assert_eq!(snapshot.read(&enabled).await?, OwnedData::Boolean(false));
                // Private SE changes must not change the currently active SG values.
                assert_eq!(
                    snapshot
                        .read(&DataSelection::new(committed_vector.clone()))
                        .await?,
                    integers(&[21, 22, 23])
                );
                assert_eq!(
                    snapshot
                        .read(&DataSelection::new(committed_profile.clone()))
                        .await?,
                    OwnedData::Structure(vec![OwnedData::Integer(9), OwnedData::Boolean(true)])
                );
            }
            assert_eq!(edit.recovery().writes_admitted, 5);
            if mode == "aggregate-confirm" {
                edit.confirm().await?;
            }
            if edit.recovery().phase != CallerSettingGroupPhase::Complete {
                edit.release(context).await?;
            }
            Ok::<_, IedError<<StdTcpStream as ByteStream>::Error>>(())
        })
        .unwrap();
    }
    if all_refused {
        client = connect(address, context);
    }
    {
        let mut adapter = client.asynchronous(&mut wake);
        let status = finish(adapter.read_setting_group(&sgcb, true, context)).unwrap();
        assert_eq!((status.active_group, status.edit_group), (2, 0));
        finish(adapter.command_setting_group(&sgcb, SettingGroupCommand::Activate(1), context))
            .unwrap();
        let expected = if mode == "aggregate-confirm" {
            &[66, 77, 33]
        } else {
            &[11, 12, 13]
        };
        assert_eq!(
            finish(adapter.read_value(&committed_vector, context)).unwrap(),
            integers(expected)
        );
        assert_eq!(
            finish(adapter.read_value(&committed_profile, context)).unwrap(),
            OwnedData::Structure(vec![
                OwnedData::Integer(if mode == "aggregate-confirm" { 8 } else { 5 }),
                OwnedData::Boolean(false)
            ])
        );
        finish(adapter.close(context)).unwrap();
    }
    let state = receipt.unwrap();
    assert_eq!(
        state.phase,
        if all_refused {
            CallerSettingGroupPhase::Failed
        } else {
            CallerSettingGroupPhase::Complete
        }
    );
    assert_eq!(state.confirmed, mode == "aggregate-confirm");
    assert_eq!(state.writes_admitted, if all_refused { 3 } else { 5 });
    if all_refused {
        assert!(state.selection_possible && state.staged_possible);
    }
    println!(
        "OWNED SGCB {mode}: six retained roots, selected index/range/component, commit/discard or exact all-elements refusal passed"
    );
}
