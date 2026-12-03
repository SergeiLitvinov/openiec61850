//! Exhaustion must refuse the whole reset before any child results are discarded.
use super::super::*;
use super::*;
use crate::services::{CallerNameListScanLimits, CallerNameListSlot};

#[test]
fn generation_exhaustion_preserves_all_batch_children_and_deadlines() {
    let mut name_slots = [[CallerNameListSlot::EMPTY; 1]; 2];
    let mut name_bytes = [[0x55; 8]; 2];
    let mut schema_bytes = [[0x66; 64]; 2];
    let [data0, data1] = &mut schema_bytes;
    let mut schemas0 = [CallerMmsSchemaSlot::new(data0)];
    let mut schemas1 = [CallerMmsSchemaSlot::new(data1)];
    let [slots0, slots1] = &mut name_slots;
    let [bytes0, bytes1] = &mut name_bytes;
    let mut plans = [
        plan(b"LD0", slots0, bytes0, &mut schemas0),
        plan(b"LD1", slots1, bytes1, &mut schemas1),
    ];
    plans[1].generation = u64::MAX;
    {
        let mut batch =
            CallerMmsDiscoveryBatch::new(&mut plans, 50, CallerMmsDiscoveryBatchLimits::default())
                .unwrap();
        // A terminal error can leave an arbitrary prefix of children already completed.
        batch.state = CallerMmsDiscoveryState::Cancelled;
        for child in batch.plans.iter_mut() {
            child.metadata.state = CallerMmsDiscoveryState::Complete;
            child.metadata.count = 1;
            child.metadata.slots[0].length = 3;
        }
        assert!(batch.restart(1, 100).is_err());
        assert_eq!(batch.deadline_ms(), 50);
        assert_eq!(batch.generation(), 1);
        assert_eq!(batch.state(), CallerMmsDiscoveryState::Cancelled);
        for child in batch.plans.iter() {
            assert_eq!(child.scan.deadline_ms(), 50);
            assert_eq!(child.metadata.state, CallerMmsDiscoveryState::Complete);
            assert_eq!(child.metadata.count, 1);
            assert_eq!(child.metadata.slots[0].length, 3);
        }
        batch.plans[1].generation = 1;
        batch.generation = u64::MAX;
        assert!(batch.restart(1, 100).is_err());
        assert_eq!(batch.plans[0].metadata.slots[0].length, 3);
        assert_eq!(batch.plans[0].generation(), 1);
        batch.generation = 1;
        batch.restart(1, 100).unwrap();
        assert_eq!(batch.generation(), 2);
        for child in batch.plans.iter() {
            assert_eq!(child.generation(), 2);
            assert_eq!(child.scan.deadline_ms(), 100);
            assert_eq!(child.metadata.slots[0].length, 0);
        }
    }
    plans[0].metadata.state = CallerMmsDiscoveryState::Complete;
    plans[0].generation = u64::MAX;
    assert!(plans[0].restart(1, 200).is_err());
    assert_eq!(plans[0].scan.deadline_ms(), 100);
    assert_eq!(plans[0].state(), CallerMmsDiscoveryState::Complete);
}

fn plan<'q, 'm, 's, 'b>(
    domain: &'q [u8],
    slots: &'m mut [CallerNameListSlot],
    bytes: &'m mut [u8],
    schemas: &'s mut [CallerMmsSchemaSlot<'b>],
) -> CallerMmsDiscoveryPlan<'q, 'm, 's, 'b> {
    CallerMmsDiscoveryPlan::new(
        CallerNameListScan::new(
            ObjectClass::NamedVariable,
            ObjectScope::DomainSpecific(domain),
            CallerNameListScanLimits {
                max_identifiers: 1,
                max_name_bytes: 8,
                ..Default::default()
            },
            50,
            slots,
            bytes,
        )
        .unwrap(),
        schemas,
        CallerMmsDiscoveryLimits {
            max_attribute_bytes: 64,
            ..Default::default()
        },
    )
    .unwrap()
}
