use openiec61850_r_session::{GroupKeyProvider, ScheduledTrafficKey};
use openiec61850_scl::{
    engineering::{EngineeringDocument, EngineeringLimits, RoutedRole},
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
pub(crate) const SCL: &str = include_str!("routed.scd");
pub(crate) fn document(xml: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Scd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}

#[test]
fn scl_group_batch_withdrawal() {
    let graph = document(SCL);
    let floors = graph
        .routed_group_floors::<2>(
            "subscriber",
            RoutedRole::Subscriber,
            Default::default(),
            |_| Some(1),
        )
        .unwrap();
    let [(a, _), (b, _)] = floors;
    let mut unknown = b;
    unknown.publisher = "other";
    let mut keys = GroupKeyProvider::new(floors).unwrap();
    let key = |delay| ScheduledTrafficKey::new(delay, 0, delay, 100).unwrap();
    for id in [&a, &b] {
        keys.install(id, 2, key(0), Some(key(1))).unwrap();
    }
    assert!(keys.withdraw_batch(&[]).is_err());
    assert!(
        keys.withdraw_batch(&[(&a, 3), (&b, 4), (&unknown, 5)])
            .is_err()
    );
    for last in [(&a, 4), (&b, 2), (&unknown, 4)] {
        assert!(keys.withdraw_batch(&[(&a, 3), last]).is_err());
        assert_eq!(keys.revisions(), &[(a, 2), (b, 2)]);
        for id in [&a, &b] {
            assert_eq!(keys.key_at(id, 0), Some(&0));
            assert_eq!(keys.key_at(id, 1000), Some(&1));
        }
    }
    let batch = [(&b, 4), (&a, 3)];
    keys.withdraw_batch(&batch).unwrap();
    assert_eq!(keys.revisions(), &[(a, 3), (b, 4)]);
    for id in [&a, &b] {
        assert!(keys.key_at(id, 0).is_none());
        assert!(keys.key_at(id, 1000).is_none());
    }
    let mut restored = GroupKeyProvider::new(*keys.revisions()).unwrap();
    assert!(restored.withdraw_batch(&batch).is_err());
    for (id, revision) in batch {
        assert!(restored.install(id, revision, key(0), None).is_err());
        restored.install(id, revision + 1, key(0), None).unwrap();
    }
    restored.withdraw_batch(&[(&a, 5)]).unwrap();
    assert!(restored.key_at(&a, 0).is_none());
    assert_eq!(restored.key_at(&b, 0), Some(&0));
}

#[test]
fn scl_group_policy_refusals() {
    let limits = Default::default();
    let graph = document(SCL);
    let resolve = |ied, role| graph.routed_group_floors::<2>(ied, role, limits, |_| Some(0));
    assert!(resolve("publisher", RoutedRole::Subscriber).is_err());
    assert!(resolve("subscriber", RoutedRole::Publisher).is_err());
    assert!(
        graph
            .routed_group_floors::<1>("subscriber", RoutedRole::Subscriber, limits, |_| Some(0))
            .is_err()
    );
    assert!(
        graph
            .routed_group_floors::<2>("subscriber", RoutedRole::Subscriber, limits, |_| None)
            .is_err()
    );
    for xml in [
        SCL.replace("239.192.0.1", "192.0.2.1"),
        SCL.replace(">subscriber</IEDName>", ">missing</IEDName>"),
        SCL.replace("srcCBName=\"sv\"", "srcCBName=\"absent\""),
        SCL.replace(
            "smvID=\"stream\"/>",
            "smvID=\"stream\"><IEDName>publisher</IEDName></SampledValueControl>",
        ),
    ] {
        assert!(document(&xml).routed_groups(limits).is_err());
    }
    let l2 = document(&SCL.replace(
        "<P type=\"IP\">239.192.0.1</P>",
        "<P type=\"APPID\">1001</P>",
    ));
    assert!(l2.routed_groups(limits).unwrap().is_empty());
}
