//! Filtered source topology checked against actual MMS schemas and DataSet selections.
use super::source_path::{create_graph, empty, inspection, operation};
use super::*;
use crate::OpenIec61850SclFcdaProjectionNode as Node;
use openiec61850_scl::engineering::EngineeringWork;
const SOURCE: &str =
    include_str!("../../../../openiec61850-scl/tests/fixtures/v1/source_fc_projection.scd");
fn project(
    graph: *mut OpenIec61850SclEngineering,
    member: usize,
    work: &mut EngineeringWork<'_>,
) -> (
    OpenIec61850SclFcdaPathResult,
    Vec<OpenIec61850SclFcdaPathStep>,
    Vec<Node>,
) {
    let document = &unsafe { view(graph).unwrap() }.document;
    let node = entry(graph, 4, 0, member);
    let source = document.source_logical_node_with_work(node, work).unwrap();
    crate::scl_types::engineering_projection(
        document,
        empty(node, source.logical_node.unwrap()),
        inspection(),
        &[],
        work,
        true,
    )
    .unwrap()
}
#[test]
fn edition_two_two_projects_extension_constraints_separately() {
    for fc in ["X", "XZ"] {
        let source = SOURCE
            .replace(
                "revision=\"B\" release=\"4\"",
                "revision=\"C\" release=\"5\"",
            )
            .replace("fc=\"MX\"", &format!("fc=\"{fc}\""));
        let edition = crate::OPENIEC61850_SCL_EDITION_2_2;
        let graph = super::source_path::create_graph_for_edition(&source, edition);
        let document = &unsafe { view(graph).unwrap() }.document;
        let node = entry(graph, 4, 0, 1);
        let mut cancelled = || false;
        let mut work = EngineeringWork::new(1_000_000, &mut cancelled);
        let ln = document
            .source_logical_node_with_work(node, &mut work)
            .unwrap()
            .logical_node
            .unwrap();
        let mut config = inspection();
        config.types.core.edition = edition;
        let (result, _, rows) = crate::scl_types::engineering_projection(
            document,
            empty(node, ln),
            config,
            &[],
            &mut work,
            true,
        )
        .unwrap();
        assert_eq!(result.diagnostic, 0);
        let leaves: Vec<_> = rows
            .iter()
            .filter(|n| n.kind == 7)
            .map(|n| &document.nodes[n.declaration])
            .collect();
        assert_eq!(leaves.len(), 4);
        assert!(leaves.iter().all(|n| n.attribute("fc") == Some(fc)));
        unsafe { openiec61850_scl_engineering_destroy(graph) };
    }
}

#[test]
fn invalid_edition_one_constraint_cannot_be_pruned_from_a_whole_object_projection() {
    let source = SOURCE
        .replace(" version=\"2007\" revision=\"B\" release=\"4\"", "")
        .replace("bType=\"FLOAT32\" fc=\"MX\"", "bType=\"FLOAT32\" fc=\"SR\"");
    let edition = crate::OPENIEC61850_SCL_EDITION_1;
    let graph = super::source_path::create_graph_for_edition(&source, edition);
    let document = &unsafe { view(graph).unwrap() }.document;
    let node = entry(graph, 4, 0, 0);
    let mut cancelled = || false;
    let mut work = EngineeringWork::new(1_000_000, &mut cancelled);
    let ln = document
        .source_logical_node_with_work(node, &mut work)
        .unwrap()
        .logical_node
        .unwrap();
    let mut config = inspection();
    config.types.core.edition = edition;
    let (result, _, rows) = crate::scl_types::engineering_projection(
        document,
        empty(node, ln),
        config,
        &[],
        &mut work,
        true,
    )
    .unwrap();
    unsafe { openiec61850_scl_engineering_destroy(graph) };
    assert_eq!(result.diagnostic, 9);
    assert_eq!(
        rows,
        [] as [crate::scl_engineering::source_path::OpenIec61850SclFcdaProjectionNode; 0]
    );
}
#[test]
fn whole_fc_topology_prunes_other_constraints_and_retains_array_shapes_and_parent_order() {
    let graph = create_graph(SOURCE);
    let document = &unsafe { view(graph).unwrap() }.document;
    for (member, expected) in [
        (
            0,
            vec![
                "Mod",
                "stFirst",
                "nested",
                "indicated",
                "deeper",
                "flag",
                "status",
                "b",
                "n",
                "stLast",
            ],
        ),
        (
            1,
            vec![
                "Mod",
                "magnitude",
                "nested",
                "measured",
                "deeper",
                "scalar",
                "mxOnly",
                "measuredOnly",
            ],
        ),
        (2, vec!["nested", "indicated", "deeper", "flag"]),
        (3, vec!["status", "b", "n"]),
    ] {
        let (result, steps, nodes) = project(
            graph,
            member,
            &mut EngineeringWork::new(1_000_000, &mut || false),
        );
        assert_eq!(result.diagnostic, 0);
        assert_eq!(result.terminal, nodes[0].declaration);
        assert_eq!(steps.last().unwrap().declaration, nodes[0].declaration);
        assert_eq!(
            nodes
                .iter()
                .map(|n| document.nodes[n.declaration].attribute("name").unwrap())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(nodes[0].parent, usize::MAX);
        for (index, node) in nodes.iter().enumerate().skip(1) {
            assert!(node.parent < index);
        }
        for node in &nodes {
            assert_eq!(
                document.nodes[node.declaration].parent,
                Some(node.owner_type)
            );
            if node.kind >= 7 {
                assert_eq!(document.nodes[node.fc_source].name, "DA");
            } else {
                assert_eq!(node.fc_source, usize::MAX);
            }
        }
        if member == 0 {
            assert_eq!((nodes[2].count, nodes[6].count, nodes[7].count), (2, 3, 4));
            assert_eq!(nodes[7].fc_source, nodes[6].declaration);
            assert_eq!(result.fc_source, usize::MAX);
        } else if member >= 2 {
            assert_eq!(
                (nodes[0].count, nodes[0].index, nodes[0].has_index),
                if member == 2 { (2, 1, 1) } else { (3, 2, 1) }
            );
        }
    }
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
}

fn check_schema(
    graph: &EngineeringDocument,
    nodes: &[Node],
    index: usize,
    kind: &openiec61850_mms::variable_access::type_description::TypeDescription,
) {
    use openiec61850_mms::variable_access::type_description::TypeDescription as T;
    let node = &nodes[index];
    let kind = if node.count > 0 && node.has_index == 0 {
        let T::Array { count, element } = kind else {
            panic!("missing array at {index}")
        };
        assert_eq!(*count, node.count);
        element.as_ref()
    } else {
        kind
    };
    let children: Vec<_> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.parent == index)
        .map(|(id, _)| id)
        .collect();
    if !children.is_empty() {
        let T::Structure(fields) = kind else {
            panic!("missing structure at {index}")
        };
        assert_eq!(fields.len(), children.len());
        for (child, field) in children.iter().zip(fields) {
            assert_eq!(
                field.name.as_deref(),
                graph.nodes[nodes[*child].declaration]
                    .attribute("name")
                    .map(str::as_bytes)
            );
            check_schema(graph, nodes, *child, &field.description);
        }
    }
}
#[test]
fn source_projection_matches_live_mms_types_and_dataset_values_without_fc_leakage() {
    use openiec61850_mms::{
        data::Data,
        server::ConfirmedPduHandler,
        variable_access::{
            AccessResult, ObjectName, VariableSpecification,
            type_description::{self as codec, TypeDescription as T, TypeLimits},
        },
    };
    use openiec61850_server::{
        report_control::AssociationId,
        scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_engineering},
    };
    let graph = create_graph(SOURCE);
    let document = &unsafe { view(graph).unwrap() }.document;
    let mut model = fixed_model_from_engineering(
        document,
        SclServerSelection {
            ied_name: "A",
            access_point_name: "AP",
        },
        b"test",
        b"fc",
        b"1",
        SclBuildLimits::default(),
    )
    .unwrap();
    let entries = model
        .data_sets_mut()
        .resolve(AssociationId(1), "ALD0/LLN0$events")
        .unwrap()
        .clone();
    for (member, (reference, selection)) in entries.members_with_access().enumerate() {
        let (domain, item) = reference.split_once('/').unwrap();
        let name = ObjectName::DomainSpecific {
            domain_id: domain.as_bytes(),
            item_id: item.as_bytes(),
        };
        let mut request = Vec::new();
        codec::encode_request(1, name, TypeLimits::default(), &mut request).unwrap();
        let response = model.handle_pdu(&request).unwrap();
        let (_, attributes) = codec::decode_response(&response, TypeLimits::default()).unwrap();
        let (_, _, nodes) = project(
            graph,
            member,
            &mut EngineeringWork::new(1_000_000, &mut || false),
        );
        // Metadata addresses the base array; the DataSet's AlternateAccess selects its element.
        let kind = if nodes[0].has_index == 1 {
            let T::Array { element, .. } = &attributes.description else {
                panic!()
            };
            element.as_ref()
        } else {
            &attributes.description
        };
        check_schema(document, &nodes, 0, kind);
        let value = model.read_local(&VariableSpecification {
            name,
            alternate_access: selection,
        });
        let AccessResult::Success(Data::Structure(values)) = value else {
            panic!("member {member}: {value:?}")
        };
        assert_eq!(
            values.len(),
            if member == 0 {
                4
            } else if member == 1 {
                3
            } else {
                2
            }
        );
        if member == 0 {
            assert_eq!(values[0], Data::Boolean(true));
            assert_eq!(values[3], Data::Integer(7));
        }
    }
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
}

#[test]
fn fc_projection_is_selective_but_never_guesses_unknown_omitted_or_recursive_members() {
    for (source, member, expected) in [
        (
            SOURCE.replace(
                "bType=\"FLOAT32\" fc=\"MX\"",
                "bType=\"unknown-basic-type\" fc=\"MX\"",
            ),
            0,
            0,
        ),
        (
            SOURCE.replace(
                "bType=\"FLOAT32\" fc=\"MX\"",
                "bType=\"unknown-basic-type\" fc=\"MX\"",
            ),
            1,
            10,
        ),
        (SOURCE.replace("fc=\"MX\"", "fc=\"invalid\""), 0, 9),
        (SOURCE.replacen("bType=\"FLOAT32\"", "", 1), 0, 10),
        (SOURCE.replace("type=\"leaf\"", "type=\"nested\""), 0, 8),
        (SOURCE.replace("type=\"onlyMx\"", "type=\"missing\""), 0, 6),
        (SOURCE.replacen("fc=\"ST\"/>", "fc=\"CO\"/>", 1), 0, 9),
    ] {
        let graph = create_graph(&source);
        let (result, steps, nodes) = project(
            graph,
            member,
            &mut EngineeringWork::new(1_000_000, &mut || false),
        );
        assert_eq!(result.diagnostic, expected, "{source}");
        if expected != 0 {
            assert_eq!(nodes, []);
            assert_eq!(steps, []);
            assert_eq!(result.terminal, usize::MAX);
        }
        unsafe {
            openiec61850_scl_engineering_destroy(graph);
        }
    }
    let source = SOURCE.replace(
        "<SDO name=\"mxOnly\"",
        "<SDO name=\"copy\" type=\"leaf\"/><SDO name=\"mxOnly\"",
    );
    let graph = create_graph(&source);
    let document = &unsafe { view(graph).unwrap() }.document;
    let (_, _, nodes) = project(
        graph,
        0,
        &mut EngineeringWork::new(1_000_000, &mut || false),
    );
    let flags: Vec<_> = nodes
        .iter()
        .filter(|n| document.nodes[n.declaration].attribute("name") == Some("flag"))
        .collect();
    assert_eq!(flags.len(), 2);
    assert_eq!(flags[0].declaration, flags[1].declaration);
    assert_ne!(flags[0].parent, flags[1].parent);
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn filtered_tree_cancellation_and_exact_quota_cover_validation_collection_and_copy() {
    let graph = create_graph(SOURCE);
    let document = &unsafe { view(graph).unwrap() }.document;
    let node = entry(graph, 4, 0, 0);
    let source = document
        .source_logical_node_with_work(node, &mut EngineeringWork::new(1_000_000, &mut || false))
        .unwrap();
    let initial = empty(node, source.logical_node.unwrap());
    let mut calls = 0;
    let mut counter = || {
        calls += 1;
        false
    };
    let mut work = EngineeringWork::new(usize::MAX, &mut counter);
    crate::scl_types::engineering_projection(document, initial, inspection(), &[], &mut work, true)
        .unwrap();
    let used = work.used();
    for stop in 0..calls {
        let mut seen = 0;
        let mut cancelled = || {
            let hit = seen == stop;
            seen += 1;
            hit
        };
        let error = crate::scl_types::engineering_projection(
            document,
            initial,
            inspection(),
            &[],
            &mut EngineeringWork::new(usize::MAX, &mut cancelled),
            true,
        )
        .unwrap_err();
        assert!(error.is_cancelled(), "{stop}: {error}");
        assert_eq!(seen, stop + 1);
    }
    assert_eq!(
        crate::scl_types::engineering_projection(
            document,
            initial,
            inspection(),
            &[],
            &mut EngineeringWork::new(used - 1, &mut || false),
            true
        )
        .unwrap_err()
        .code,
        "SCL_LIMIT"
    );
    assert_eq!(
        crate::scl_types::engineering_projection(
            document,
            initial,
            inspection(),
            &[],
            &mut EngineeringWork::new(used, &mut || false),
            true
        )
        .unwrap()
        .0
        .diagnostic,
        0
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one copied-output pair preserves sentinels across all operation refusals"
)]
fn native_projection_capacity_alias_and_global_failures_preserve_both_arrays() {
    let graph = create_graph(SOURCE);
    let node = entry(graph, 4, 0, 0);
    let sentinel = Node {
        declaration: 77,
        parent: 88,
        owner_type: 99,
        referenced_type: 77,
        fc_source: 88,
        kind: 99,
        count: 77,
        index: 88,
        has_index: 99,
    };
    let step = OpenIec61850SclFcdaPathStep {
        declaration: 77,
        owner_type: 88,
        referenced_type: 99,
        kind: 77,
        count: 88,
        index: 99,
        has_index: 77,
    };
    let mut steps = [step; 3];
    let mut nodes = [sentinel; 11];
    let mut required = 99;
    let mut tree_required = 99;
    let mut result = empty(77, 88);
    let mut info = OpenIec61850SclEngineeringInfo::default();
    let mut output = OpenIec61850SclFcdaProjectionOutput {
        steps: steps.as_mut_ptr(),
        capacity: 3,
        required: &raw mut required,
        nodes: nodes.as_mut_ptr(),
        node_capacity: 0,
        nodes_required: &raw mut tree_required,
        result: &raw mut result,
        info: &raw mut info,
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_fcda_projection(
                graph,
                node,
                inspection(),
                operation(),
                ptr::null(),
                0,
                output,
            )
        },
        SMALL
    );
    assert_eq!((required, tree_required), (1, 10));
    assert_eq!(nodes, [sentinel; 11]);
    assert_eq!(steps, [step; 3]);
    assert_eq!(result, empty(77, 88));
    output.node_capacity = 11;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_fcda_projection(
                graph,
                node,
                inspection(),
                operation(),
                ptr::null(),
                0,
                output,
            )
        },
        0
    );
    assert_eq!((required, tree_required), (1, 10));
    assert_eq!(nodes[10], sentinel);
    assert_eq!(steps[1], step);
    assert_eq!(result.diagnostic, 0);
    let saved_nodes = nodes;
    let saved_steps = steps;
    let saved_result = result;
    required = 99;
    tree_required = 99;
    let mut short = operation();
    short.max_work_units = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_fcda_projection(
                graph,
                node,
                inspection(),
                short,
                ptr::null(),
                0,
                output,
            )
        },
        LIMIT
    );
    assert_eq!(info.diagnostic, 7);
    assert_eq!((required, tree_required), (99, 99));
    assert_eq!(result, saved_result);
    assert_eq!(nodes, saved_nodes);
    assert_eq!(steps, saved_steps);
    let before = info;
    let mut alias = output;
    alias.nodes = output.steps.cast();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_fcda_projection(
                graph,
                node,
                inspection(),
                operation(),
                ptr::null(),
                0,
                alias,
            )
        },
        ARGUMENT
    );
    assert_eq!(info, before);
    assert_eq!(nodes, saved_nodes);
    assert_eq!(steps, saved_steps);
    alias = output;
    alias.nodes_required = output.required;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_fcda_projection(
                graph,
                node,
                inspection(),
                operation(),
                ptr::null(),
                0,
                alias,
            )
        },
        ARGUMENT
    );
    assert_eq!(info, before);
    assert_eq!((required, tree_required), (99, 99));
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_request(token) },
        0
    );
    let mut cancelled = operation();
    cancelled.cancellation = token;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_fcda_projection(
                graph,
                node,
                inspection(),
                cancelled,
                ptr::null(),
                0,
                output,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(info.diagnostic, 8);
    assert_eq!((required, tree_required), (99, 99));
    assert_eq!(nodes, saved_nodes);
    assert_eq!(steps, saved_steps);
    assert_eq!(result, saved_result);
    unsafe {
        crate::openiec61850_cancellation_destroy(token);
        openiec61850_scl_engineering_destroy(graph);
    }
}
