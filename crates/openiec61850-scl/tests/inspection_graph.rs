//! Authored negative graph corpus; no normative/vendor acceptance claim.
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, EngineeringWork,
        inspection::{InspectionDocument, InspectionGraphLimits, InspectionLinkState as S},
    },
    type_model::{TypeInspectionLimits, TypeInspectionProfile, TypeModelLimits},
    version::{CompatibilityPolicy, SclEdition},
};
const SOURCE: &str = include_str!("fixtures/v1/inspection_links.scd");
fn limits() -> InspectionGraphLimits {
    InspectionGraphLimits {
        types: TypeInspectionLimits {
            types: TypeModelLimits::default(),
            max_diagnostics: 128,
            max_work: 1_000_000,
        },
        max_nodes: 4096,
        max_retained_bytes: 4 * 1024 * 1024,
    }
}
fn load(input: &str) -> InspectionDocument {
    InspectionDocument::parse_with_work(
        input.as_bytes(),
        Some(CompatibilityPolicy::Exact(SclEdition::Edition2_1)),
        TypeInspectionProfile::SclNamespace,
        limits(),
        &mut EngineeringWork::new(32_000_000, &mut || false),
    )
    .unwrap()
}
fn ids<'a>(
    graph: &'a InspectionDocument,
    name: &str,
) -> Vec<openiec61850_scl::engineering::inspection::InspectionNodeId<'a>> {
    (0..graph.node_count())
        .filter_map(|index| graph.node_id(index))
        .filter(|id| {
            let node = graph.node(*id).unwrap();
            node.name == name && !node.opaque
        })
        .collect()
}
#[test]
fn semantic_failures_keep_original_nodes_and_typed_forward_reverse_links() {
    assert!(
        EngineeringDocument::parse(
            SOURCE.as_bytes(),
            openiec61850_scl::model::DocumentKind::Scd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            EngineeringLimits::default()
        )
        .is_err()
    );
    let graph = load(SOURCE);
    assert_eq!(graph.original(), SOURCE);
    assert!(graph.diagnostic_count() >= 5);
    let lnodes = ids(&graph, "LNode");
    let expected = [
        S::Resolved,
        S::Missing,
        S::Missing,
        S::Unavailable,
        S::Unbound,
    ];
    assert_eq!(lnodes.len(), expected.len());
    for (id, expected) in lnodes.iter().zip(expected) {
        let page = graph
            .source_links_with_work(
                *id,
                0,
                1,
                &mut EngineeringWork::new(1_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(page.state, expected);
        assert_eq!(graph.qualified_name(*id).unwrap(), "s:LNode");
        if expected == S::Resolved {
            assert_eq!(page.total, 1);
            let target = page.logical_node.unwrap();
            assert_eq!(page.candidates, [target]);
            let reverse = graph
                .source_references_with_work(
                    target,
                    0,
                    8,
                    &mut EngineeringWork::new(1_000_000, &mut || false),
                )
                .unwrap();
            assert_eq!(reverse.total, 2);
            assert_eq!(reverse.references[0].declaration, *id);
            assert_eq!(
                graph.node(reverse.references[1].declaration).unwrap().name,
                "FCDA"
            );
            assert!(
                reverse
                    .references
                    .iter()
                    .all(|row| row.state == S::Resolved)
            );
        } else {
            assert_eq!(page.total, 0);
            assert!(page.logical_node.is_none());
        }
    }
    for index in 0..graph.node_count() {
        let id = graph.node_id(index).unwrap();
        let node = graph.node(id).unwrap();
        assert!(SOURCE[node.span.start..node.span.end].starts_with('<'));
        if node.opaque {
            assert_eq!(
                graph
                    .source_links_with_work(
                        id,
                        0,
                        1,
                        &mut EngineeringWork::new(1_000_000, &mut || false)
                    )
                    .unwrap()
                    .state,
                S::Unsupported
            );
        }
    }
    let bay = ids(&graph, "Bay")[0];
    let span = graph.node(bay).unwrap().span;
    assert!(SOURCE[span.start..span.end].contains("Ток ⚡"));
    for index in 0..graph.diagnostic_count() {
        let row = graph.diagnostic(index).unwrap();
        assert!(SOURCE.is_char_boundary(row.source.start));
        assert!(SOURCE.is_char_boundary(row.source.end));
        if let Some(node) = row.node {
            graph.node(node).unwrap();
        }
    }
}
#[test]
fn duplicates_are_not_hidden_by_pages_and_reverse_links_keep_ambiguity() {
    for source in [
        SOURCE.replace("</s:Server>", "<s:LDevice inst=\"LD1\"/></s:Server>"),
        SOURCE.replace("</s:IED>", "<s:AccessPoint name=\"AP1\"/></s:IED>"),
        SOURCE.replace(
            "</s:LN0>",
            "</s:LN0><s:LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"/>",
        ),
        SOURCE.replace("</s:IED>", "</s:IED><s:IED name=\"A\"/>"),
    ] {
        let graph = load(&source);
        let declaration = ids(&graph, "LNode")[0];
        let all = graph
            .source_links_with_work(
                declaration,
                0,
                4,
                &mut EngineeringWork::new(1_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(all.state, S::Ambiguous);
        assert!(all.logical_node.is_none());
        assert!(all.total >= 1);
        for (offset, expected) in all.candidates.iter().enumerate() {
            let page = graph
                .source_links_with_work(
                    declaration,
                    offset,
                    1,
                    &mut EngineeringWork::new(1_000_000, &mut || false),
                )
                .unwrap();
            assert_eq!(page.state, S::Ambiguous);
            assert_eq!(page.candidates, [*expected]);
            let back = graph
                .source_references_with_work(
                    *expected,
                    0,
                    8,
                    &mut EngineeringWork::new(1_000_000, &mut || false),
                )
                .unwrap();
            assert!(
                back.references
                    .iter()
                    .any(|row| row.declaration == declaration && row.state == S::Ambiguous)
            );
        }
        let count = graph
            .source_links_with_work(
                declaration,
                usize::MAX,
                0,
                &mut EngineeringWork::new(1_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(count.total, all.total);
        assert_eq!(count.state, S::Ambiguous);
        assert_eq!(count.candidates, [] as [_; 0]);
    }
}
#[test]
fn legacy_namespace_does_not_invent_edition_and_foreign_keys_are_rejected() {
    let source = SOURCE
        .replace("xmlns:s=\"http://www.iec.ch/61850/2003/SCL\"", "")
        .replace("<s:", "<")
        .replace("</s:", "</");
    let graph = InspectionDocument::parse_with_work(
        source.as_bytes(),
        None,
        TypeInspectionProfile::LegacyNoNamespace,
        limits(),
        &mut EngineeringWork::new(32_000_000, &mut || false),
    )
    .unwrap();
    assert_eq!(graph.evidence().edition, None);
    let original = load(SOURCE);
    let foreign = original.node_id(0).unwrap();
    assert_eq!(graph.node(foreign).unwrap_err().code, "SCL_ARGUMENT");
    assert_eq!(
        graph
            .source_links_with_work(
                foreign,
                0,
                1,
                &mut EngineeringWork::new(1_000_000, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_ARGUMENT"
    );
    assert_eq!(graph.original(), source);
    assert!(
        InspectionDocument::parse_with_work(
            source.as_bytes(),
            Some(CompatibilityPolicy::Exact(SclEdition::Edition2_1)),
            TypeInspectionProfile::LegacyNoNamespace,
            limits(),
            &mut EngineeringWork::new(32_000_000, &mut || false)
        )
        .is_err()
    );
}
#[test]
fn construction_obeys_exact_cumulative_work_and_retained_payload_limits() {
    let policy = Some(CompatibilityPolicy::Exact(SclEdition::Edition2_1));
    let profile = TypeInspectionProfile::SclNamespace;
    let mut never = || false;
    let mut work = EngineeringWork::new(usize::MAX, &mut never);
    let graph = InspectionDocument::parse_with_work(
        SOURCE.as_bytes(),
        policy,
        profile,
        limits(),
        &mut work,
    )
    .unwrap();
    let used = work.used();
    assert_eq!(
        InspectionDocument::parse_with_work(
            SOURCE.as_bytes(),
            policy,
            profile,
            limits(),
            &mut EngineeringWork::new(used - 1, &mut || false)
        )
        .unwrap_err()
        .code,
        "SCL_LIMIT"
    );
    assert_eq!(
        InspectionDocument::parse_with_work(
            SOURCE.as_bytes(),
            policy,
            profile,
            limits(),
            &mut EngineeringWork::new(used, &mut || false)
        )
        .unwrap()
        .original(),
        SOURCE
    );
    let mut exact = limits();
    exact.max_retained_bytes = graph.retained_bytes();
    InspectionDocument::parse_with_work(
        SOURCE.as_bytes(),
        policy,
        profile,
        exact,
        &mut EngineeringWork::new(usize::MAX, &mut || false),
    )
    .unwrap();
    exact.max_retained_bytes -= 1;
    assert_eq!(
        InspectionDocument::parse_with_work(
            SOURCE.as_bytes(),
            policy,
            profile,
            exact,
            &mut EngineeringWork::new(usize::MAX, &mut || false)
        )
        .unwrap_err()
        .code,
        "SCL_LIMIT"
    );
}
#[test]
fn construction_cancellation_crosses_every_parse_pass() {
    let policy = Some(CompatibilityPolicy::Exact(SclEdition::Edition2_1));
    let profile = TypeInspectionProfile::SclNamespace;
    let source = "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\"><Header id=\"bounded\"/></SCL>";
    let mut calls = 0;
    let mut counter = || {
        calls += 1;
        false
    };
    InspectionDocument::parse_with_work(
        source.as_bytes(),
        policy,
        profile,
        limits(),
        &mut EngineeringWork::new(usize::MAX, &mut counter),
    )
    .unwrap();
    for stop in 0..calls {
        let mut count = 0;
        let mut cancelled = || {
            let result = count == stop;
            count += 1;
            result
        };
        assert!(
            InspectionDocument::parse_with_work(
                source.as_bytes(),
                policy,
                profile,
                limits(),
                &mut EngineeringWork::new(usize::MAX, &mut cancelled)
            )
            .unwrap_err()
            .is_cancelled()
        );
    }
}
#[test]
fn forward_and_reverse_refuse_at_every_cooperative_checkpoint() {
    let graph = load(SOURCE);
    let declaration = ids(&graph, "LNode")[0];
    let target = graph
        .source_links_with_work(
            declaration,
            0,
            0,
            &mut EngineeringWork::new(usize::MAX, &mut || false),
        )
        .unwrap()
        .logical_node
        .unwrap();
    for reverse in [false, true] {
        let mut calls = 0;
        let mut count = || {
            calls += 1;
            false
        };
        let mut work = EngineeringWork::new(usize::MAX, &mut count);
        if reverse {
            graph
                .source_references_with_work(target, 0, 2, &mut work)
                .unwrap();
        } else {
            graph
                .source_links_with_work(declaration, 0, 2, &mut work)
                .unwrap();
        }
        for stop in 0..calls {
            let mut count = 0;
            let mut cancelled = || {
                let hit = count == stop;
                count += 1;
                hit
            };
            let mut work = EngineeringWork::new(usize::MAX, &mut cancelled);
            let failure = if reverse {
                graph
                    .source_references_with_work(target, 0, 2, &mut work)
                    .unwrap_err()
            } else {
                graph
                    .source_links_with_work(declaration, 0, 2, &mut work)
                    .unwrap_err()
            };
            assert!(failure.is_cancelled());
        }
    }
}
#[test]
fn edition_evidence_is_explicit_and_malformed_xml_never_publishes_a_graph() {
    for (fingerprint, edition) in [
        ("", SclEdition::Edition1),
        ("version=\"2007\" revision=\"B\"", SclEdition::Edition2_0),
        (
            "version=\"2007\" revision=\"B\" release=\"4\"",
            SclEdition::Edition2_1,
        ),
        (
            "version=\"2007\" revision=\"C\" release=\"5\"",
            SclEdition::Edition2_2,
        ),
    ] {
        let source = SOURCE.replace("version=\"2007\" revision=\"B\" release=\"4\"", fingerprint);
        let document = InspectionDocument::parse_with_work(
            source.as_bytes(),
            Some(CompatibilityPolicy::Exact(edition)),
            TypeInspectionProfile::SclNamespace,
            limits(),
            &mut EngineeringWork::new(32_000_000, &mut || false),
        )
        .unwrap();
        assert_eq!(document.evidence().edition, Some(edition));
        assert_eq!(document.original(), source);
    }
    for source in [
        SOURCE.replace("</s:SCL>", "</s:IED>"),
        SOURCE.replace("<s:Header", "<z:Header"),
        SOURCE.replace("version=\"2007\"", "version=\"unknown\""),
    ] {
        assert!(
            InspectionDocument::parse_with_work(
                source.as_bytes(),
                Some(CompatibilityPolicy::Exact(SclEdition::Edition2_1)),
                TypeInspectionProfile::SclNamespace,
                limits(),
                &mut EngineeringWork::new(32_000_000, &mut || false)
            )
            .is_err()
        );
    }
}
