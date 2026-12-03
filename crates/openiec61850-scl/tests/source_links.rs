//! Original source IDs, AP/IED isolation and operation-level refusal.
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, EngineeringWork, SourceLogicalNodeState,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
const SOURCE: &str = include_str!("fixtures/v1/source_links.scd");
#[test]
fn duplicate_fcda_source_span_does_not_resolve_first_member() {
    let mut graph = parse(SOURCE);
    let (node, element) = graph.elements("FCDA").next().unwrap();
    let span = element.span;
    let set = graph
        .data_sets
        .iter_mut()
        .find(|set| set.members.iter().any(|member| member.span == span))
        .unwrap();
    let duplicate = set
        .members
        .iter()
        .find(|member| member.span == span)
        .unwrap()
        .clone();
    set.members.push(duplicate);
    let result = query(&graph, node);
    assert_eq!(result.state, SourceLogicalNodeState::Ambiguous);
    assert_eq!(result.logical_node, None);
}
#[test]
fn candidate_pages_preserve_all_matches_and_access_point_ambiguity() {
    let source = SOURCE.replace(
        "iedName=\"A\" ldInst=\"LD1\" lnClass=\"LLN0\"",
        "iedName=\"None\" lnClass=\"LLN0\"",
    );
    let repeated =
        "<LDevice inst=\"LD1\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"/></LDevice>";
    for (input, total) in [
        (source.clone(), 1),
        (source.replacen(repeated, &repeated.repeat(3), 1), 3),
        (source.replace("name=\"AP2\"", "name=\"AP1\""), 1),
    ] {
        let graph = parse(&input);
        let node = graph.elements("FCDA").next().unwrap().0;
        let mut all = Vec::new();
        for offset in 0..=total + 1 {
            let page = graph
                .source_logical_node_candidates_with_work(
                    node,
                    offset,
                    1,
                    &mut EngineeringWork::new(1_000_000, &mut || false),
                )
                .unwrap();
            assert_eq!(page.link, query(&graph, node));
            assert_eq!(page.total, total);
            assert_eq!(page.candidates.len(), usize::from(offset < total));
            all.extend(page.candidates);
        }
        assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
        for id in all {
            let owner = graph.owner(id).unwrap();
            assert_eq!(
                (&*owner.ied, &*owner.access_point, &*owner.logical_device),
                ("A", "AP1", "LD1")
            );
            assert!(
                input[graph.nodes[id].span.start..graph.nodes[id].span.end].starts_with("<LN0")
            );
        }
        let count = graph
            .source_logical_node_candidates_with_work(
                node,
                usize::MAX,
                0,
                &mut EngineeringWork::new(1_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(count.total, total);
        assert_eq!(count.candidates, [] as [usize; 0]);
    }
}

#[test]
fn candidate_pages_charge_retention_and_refuse_at_every_checkpoint() {
    let graph = parse(SOURCE);
    let node = graph.elements("FCDA").next().unwrap().0;
    let mut calls = 0;
    let mut counter = || {
        calls += 1;
        false
    };
    let mut work = EngineeringWork::new(usize::MAX, &mut counter);
    let expected = graph
        .source_logical_node_candidates_with_work(node, 0, 1, &mut work)
        .unwrap();
    let used = work.used();
    for stop in 0..calls {
        let mut seen = 0;
        let mut cancelled = || {
            let hit = seen == stop;
            seen += 1;
            hit
        };
        assert!(
            graph
                .source_logical_node_candidates_with_work(
                    node,
                    0,
                    1,
                    &mut EngineeringWork::new(usize::MAX, &mut cancelled),
                )
                .unwrap_err()
                .is_cancelled()
        );
    }
    assert_eq!(
        graph
            .source_logical_node_candidates_with_work(
                node,
                0,
                1,
                &mut EngineeringWork::new(used - 1, &mut || false),
            )
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    assert_eq!(
        graph
            .source_logical_node_candidates_with_work(
                node,
                0,
                1,
                &mut EngineeringWork::new(used, &mut || false),
            )
            .unwrap(),
        expected
    );
    let mut never = || false;
    let mut count_work = EngineeringWork::new(usize::MAX, &mut never);
    graph
        .source_logical_node_candidates_with_work(node, 0, 0, &mut count_work)
        .unwrap();
    assert_eq!(used - count_work.used(), core::mem::size_of::<usize>());
    for (id, _) in graph
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| node.opaque || node.name == "LNode")
    {
        let page = graph
            .source_logical_node_candidates_with_work(
                id,
                0,
                2,
                &mut EngineeringWork::new(1_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(page.link, query(&graph, id));
        if page.link.state != SourceLogicalNodeState::Resolved {
            assert_eq!(page.total, 0);
        }
    }
}
fn parse(source: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn query(
    graph: &EngineeringDocument,
    node: usize,
) -> openiec61850_scl::engineering::SourceLogicalNodeLink {
    graph
        .source_logical_node_with_work(node, &mut EngineeringWork::new(1_000_000, &mut || false))
        .unwrap()
}
#[test]
fn links_original_nodes_without_domain_inference_or_path_admission() {
    let graph = parse(SOURCE);
    let lnodes: Vec<_> = graph.elements("LNode").map(|(id, _)| id).collect();
    let fcdas: Vec<_> = graph.elements("FCDA").map(|(id, _)| id).collect();
    let linked = query(&graph, lnodes[0]);
    assert_eq!(linked.state, SourceLogicalNodeState::Resolved);
    let source = linked.logical_node.unwrap();
    let owner = graph.owner(source).unwrap();
    assert_eq!(
        (&*owner.ied, &*owner.access_point, &*owner.logical_device),
        ("A", "AP1", "LD1")
    );
    assert!(owner.logical_device_name.is_none());
    assert_eq!(graph.nodes[source].name, "LN0");
    assert!(
        SOURCE[graph.nodes[source].opening.start..graph.nodes[source].opening.end]
            .contains("lnType=\"ln0\"")
    );
    assert_eq!(query(&graph, fcdas[0]).logical_node, Some(source));
    assert_eq!(
        query(&graph, lnodes[1]).state,
        SourceLogicalNodeState::Unbound
    );
    assert_eq!(
        query(&graph, fcdas[1]).state,
        SourceLogicalNodeState::Missing
    );
    let local = query(&graph, fcdas[2]).logical_node.unwrap();
    assert_eq!(graph.owner(local).unwrap().logical_device, "LD0");
    assert_eq!(graph.owner(local).unwrap().access_point, "AP1");
    for (id, node) in graph.nodes.iter().enumerate() {
        if node.opaque || node.name == "LNodeType" {
            assert_eq!(query(&graph, id).state, SourceLogicalNodeState::Unsupported);
        }
    }
    // Terminal ix=0 on a scalar is a path error, but does not invalidate an existing LN link.
    assert_eq!(
        query(&graph, fcdas[2]).state,
        SourceLogicalNodeState::Resolved
    );
    assert_eq!(graph.original(), SOURCE.as_bytes());
}
#[test]
fn no_cross_access_point_fallback_and_no_duplicate_first_match() {
    let without_lnode = SOURCE.replace(
        "iedName=\"A\" ldInst=\"LD1\" lnClass=\"LLN0\"",
        "iedName=\"None\" lnClass=\"LLN0\"",
    );
    let removed = without_lnode
        .replacen(
            "<LDevice inst=\"LD1\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"/></LDevice>",
            "",
            1,
        )
        .replace(
            "<AccessPoint name=\"AP2\"><Server><LDevice inst=\"LD0\">",
            "<AccessPoint name=\"AP2\"><Server><LDevice inst=\"LD1\">",
        );
    let graph = parse(&removed);
    let fcda = graph.elements("FCDA").next().unwrap().0;
    assert_eq!(query(&graph, fcda).state, SourceLogicalNodeState::Missing);
    // Two AP1 declarations must remain ambiguous even when only one contains the target LD.
    let graph = parse(&without_lnode.replace("name=\"AP2\"", "name=\"AP1\""));
    let fcda = graph.elements("FCDA").next().unwrap().0;
    assert_eq!(query(&graph, fcda).state, SourceLogicalNodeState::Ambiguous);
    let repeated =
        "<LDevice inst=\"LD1\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"/></LDevice>";
    let graph = parse(&without_lnode.replacen(repeated, &format!("{repeated}{repeated}"), 1));
    let fcda = graph.elements("FCDA").next().unwrap().0;
    let result = query(&graph, fcda);
    assert_eq!(result.state, SourceLogicalNodeState::Ambiguous);
    assert_eq!(result.logical_node, None);
}
#[test]
fn cancellation_at_every_checkpoint_and_exact_shared_work_budget() {
    let graph = parse(SOURCE);
    for node in graph
        .elements("LNode")
        .chain(graph.elements("FCDA"))
        .map(|(id, _)| id)
    {
        let mut calls = 0;
        let mut counter = || {
            calls += 1;
            false
        };
        let mut work = EngineeringWork::new(usize::MAX, &mut counter);
        let expected = graph
            .source_logical_node_with_work(node, &mut work)
            .unwrap();
        let used = work.used();
        for stop in 0..calls {
            let mut seen = 0;
            let mut cancelled = || {
                let hit = seen == stop;
                seen += 1;
                hit
            };
            let mut work = EngineeringWork::new(usize::MAX, &mut cancelled);
            assert!(
                graph
                    .source_logical_node_with_work(node, &mut work)
                    .unwrap_err()
                    .is_cancelled()
            );
            assert_eq!(seen, stop + 1);
        }
        let mut never = || false;
        let mut work = EngineeringWork::new(used - 1, &mut never);
        assert_eq!(
            graph
                .source_logical_node_with_work(node, &mut work)
                .unwrap_err()
                .code,
            "SCL_LIMIT"
        );
        let mut work = EngineeringWork::new(used, &mut never);
        assert_eq!(
            graph
                .source_logical_node_with_work(node, &mut work)
                .unwrap(),
            expected
        );
    }
    assert_eq!(
        graph
            .source_logical_node_with_work(
                graph.nodes.len(),
                &mut EngineeringWork::new(1, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_ARGUMENT"
    );
}
