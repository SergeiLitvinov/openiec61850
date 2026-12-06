//! Original-node traces and operation/copy boundaries, independent of runtime hierarchy IDs.
use super::*;
use crate::{OpenIec61850SclInspectionConfig, OpenIec61850SclTypesConfig};
use openiec61850_scl::engineering::EngineeringWork;
const SOURCE: &str =
    include_str!("../../../../openiec61850-scl/tests/fixtures/v1/source_paths.scd");
pub(super) fn create_graph(source: &str) -> *mut OpenIec61850SclEngineering {
    create_graph_for_edition(source, crate::OPENIEC61850_SCL_EDITION_2_1)
}
pub(super) fn create_graph_for_edition(
    source: &str,
    edition: u8,
) -> *mut OpenIec61850SclEngineering {
    let mut config = config();
    config.core.edition = edition;
    config.document_kind = 3;
    let mut graph = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config,
                bytes(source.as_bytes()),
                &raw mut graph,
                &raw mut info,
            )
        },
        0,
        "{info:?}"
    );
    graph
}
pub(super) fn inspection() -> OpenIec61850SclInspectionConfig {
    OpenIec61850SclInspectionConfig {
        types: OpenIec61850SclTypesConfig {
            core: config().core,
            document_kind: 3,
            max_array_count: 1000,
            max_types_per_kind: 128,
            max_members: 1024,
            max_initial_values: 1024,
        },
        max_diagnostics: 128,
        max_work: 1_000_000,
    }
}
pub(super) fn operation() -> OpenIec61850SclEngineeringOperation {
    OpenIec61850SclEngineeringOperation {
        cancellation: ptr::null(),
        max_work_units: 1_000_000,
        timeout_ms: 0,
    }
}
pub(super) fn empty(declaration: usize, logical_node: usize) -> OpenIec61850SclFcdaPathResult {
    OpenIec61850SclFcdaPathResult {
        declaration,
        logical_node,
        logical_node_type: usize::MAX,
        terminal: usize::MAX,
        fc_source: usize::MAX,
        failed_component: usize::MAX,
        source_state: 0,
        diagnostic: 12,
    }
}
fn choices() -> [OpenIec61850SclFcdaArraySelection; 2] {
    [
        OpenIec61850SclFcdaArraySelection {
            component: 1,
            index: 1,
        },
        OpenIec61850SclFcdaArraySelection {
            component: 2,
            index: 2,
        },
    ]
}
fn query(
    graph: *mut OpenIec61850SclEngineering,
    member: usize,
    choices: &[OpenIec61850SclFcdaArraySelection],
) -> (
    OpenIec61850SclFcdaPathResult,
    Vec<OpenIec61850SclFcdaPathStep>,
) {
    let document = &unsafe { view(graph).unwrap() }.document;
    let node = entry(graph, 4, 0, member);
    let mut never = || false;
    let mut work = EngineeringWork::new(1_000_000, &mut never);
    let link = document
        .source_logical_node_with_work(node, &mut work)
        .unwrap();
    crate::scl_types::engineering_path(
        document,
        empty(node, link.logical_node.unwrap()),
        inspection(),
        choices,
        &mut work,
    )
    .unwrap()
}
#[test]
fn fcda_reuses_prepared_types_only_under_the_same_limits() {
    let handle = create_graph(SOURCE);
    let graph = unsafe { view(handle).unwrap() };
    let node = entry(handle, 4, 0, 0);
    let link = graph
        .document
        .source_logical_node_with_work(node, &mut EngineeringWork::new(usize::MAX, &mut || false))
        .unwrap();
    let initial = empty(node, link.logical_node.unwrap());
    let query = |config, limit, cancel_at| {
        let mut callbacks = 0;
        let mut stop = || {
            callbacks += 1;
            callbacks == cancel_at
        };
        let mut work = EngineeringWork::new(limit, &mut stop);
        let output = crate::scl_types::engineering_projection_cached(
            &graph.document,
            initial,
            config,
            &choices(),
            &mut work,
            true,
            Some(&graph.fcda_types),
        );
        (output, work.used(), callbacks)
    };
    let config = inspection();
    let (cold, work, cold_callbacks) = query(config, usize::MAX, 0);
    let cold = cold.unwrap();
    assert_eq!(cold.0.diagnostic, 0);
    let (warm, warm_work, warm_callbacks) = query(config, work, 0);
    assert_eq!(warm.unwrap(), cold);
    assert_eq!(warm_work, work);
    assert!(warm_callbacks < cold_callbacks);
    assert_eq!(query(config, work - 1, 0).0.unwrap_err().code, "SCL_LIMIT");
    assert_eq!(
        query(config, work, warm_callbacks).0.unwrap_err().code,
        "SCL_CANCELLED"
    );
    let mut different = config;
    different.max_work = 1;
    assert_eq!(
        query(different, usize::MAX, 0).0.unwrap_err().code,
        "SCL_LIMIT"
    );
    assert_eq!(query(config, work, 0).0.unwrap(), cold);
    unsafe { openiec61850_scl_engineering_destroy(handle) };
}

#[test]
fn fcda_traces_keep_original_sources_inherited_fc_and_all_array_dimensions() {
    let graph = create_graph(SOURCE);
    let (result, steps) = query(graph, 0, &choices());
    assert_eq!(result.diagnostic, 0);
    assert_eq!(steps.len(), 4);
    assert_eq!(
        steps.iter().map(|s| s.kind).collect::<Vec<_>>(),
        [5, 6, 7, 8]
    );
    assert_eq!(
        steps
            .iter()
            .map(|s| (s.count, s.index, s.has_index))
            .collect::<Vec<_>>(),
        [(0, 0, 0), (2, 1, 1), (3, 2, 1), (4, 1, 1)]
    );
    assert_eq!(result.terminal, steps[3].declaration);
    assert_eq!(result.fc_source, steps[2].declaration);
    let document = &unsafe { view(graph).unwrap() }.document;
    assert_eq!(
        document.nodes[result.logical_node_type].attribute("id"),
        Some("ln0")
    );
    for (step, name) in steps.iter().zip(["Mod", "items", "samples", "value"]) {
        let node = &document.nodes[step.declaration];
        assert_eq!(node.attribute("name"), Some(name));
        assert!(SOURCE[node.opening.start..node.opening.end].contains(name));
        assert_eq!(node.parent, Some(step.owner_type));
        if step.referenced_type != usize::MAX {
            assert!(!document.nodes[step.referenced_type].opaque);
        }
    }
    assert_eq!(query(graph, 1, &[]).0.diagnostic, 0); // malformed unrelated template is isolated
    let (whole, steps) = query(graph, 6, &choices());
    assert_eq!(whole.diagnostic, 0);
    assert_eq!((steps[3].count, steps[3].has_index), (4, 0));
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn fcda_semantic_failures_never_publish_a_partial_trace() {
    let graph = create_graph(SOURCE);
    for (member, selections, expected, component) in [
        (0, Vec::new(), 4, 1),
        (3, Vec::new(), 9, 1),
        (4, Vec::new(), 1, 1),
        (5, choices().to_vec(), 14, 2),
        (
            0,
            vec![OpenIec61850SclFcdaArraySelection {
                component: 1,
                index: 2,
            }],
            3,
            1,
        ),
        (
            0,
            vec![OpenIec61850SclFcdaArraySelection {
                component: 0,
                index: 0,
            }],
            2,
            0,
        ),
        (
            0,
            vec![OpenIec61850SclFcdaArraySelection {
                component: 3,
                index: 0,
            }],
            15,
            3,
        ),
        (0, vec![choices()[0], choices()[0]], 15, 1),
    ] {
        let (result, steps) = query(graph, member, &selections);
        assert_eq!(result.diagnostic, expected, "member {member}");
        assert_eq!(result.failed_component, component, "member {member}");
        assert_eq!(steps, []);
        assert_eq!(result.terminal, usize::MAX);
        assert_eq!(result.fc_source, usize::MAX);
    }
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn fcda_root_and_referenced_type_ambiguity_missing_and_cycles_are_explicit() {
    for (source, expected) in [
        (
            SOURCE.replace(
                "<Private type=\"authored\">",
                "<LNodeType id=\"ln0\"/><Private type=\"authored\">",
            ),
            7,
        ),
        (SOURCE.replace("lnType=\"ln0\"", "lnType=\"missing\""), 6),
        (
            SOURCE.replace(
                "<LNodeType id=\"ln0\" lnClass=\"LLN0\">",
                "<LNodeType id=\"ln0\">",
            ),
            10,
        ),
        (SOURCE.replace("type=\"sample\"", "type=\"root\""), 8),
        (
            SOURCE.replace(
                "<DAType id=\"values\">",
                "<DAType id=\"values\"/><DAType id=\"values\">",
            ),
            7,
        ),
        (SOURCE.replace("type=\"values\"", "type=\"absent\""), 6),
    ] {
        let graph = create_graph(&source);
        let (result, steps) = query(graph, 0, &choices());
        assert_eq!(result.diagnostic, expected, "{source}");
        assert_eq!(steps, []);
        unsafe {
            openiec61850_scl_engineering_destroy(graph);
        }
    }
}
#[test]
fn fcda_cancellation_covers_every_parser_resolver_and_copy_checkpoint() {
    let graph = create_graph(SOURCE);
    let document = &unsafe { view(graph).unwrap() }.document;
    let node = entry(graph, 4, 0, 0);
    let link = document
        .source_logical_node_with_work(node, &mut EngineeringWork::new(1_000_000, &mut || false))
        .unwrap();
    let initial = empty(node, link.logical_node.unwrap());
    let mut calls = 0;
    let mut counter = || {
        calls += 1;
        false
    };
    let mut work = EngineeringWork::new(usize::MAX, &mut counter);
    crate::scl_types::engineering_path(document, initial, inspection(), &choices(), &mut work)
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
            crate::scl_types::engineering_path(
                document,
                initial,
                inspection(),
                &choices(),
                &mut work
            )
            .unwrap_err()
            .is_cancelled(),
            "checkpoint {stop}"
        );
        assert_eq!(seen, stop + 1);
    }
    for limit in [0, used / 2, used - 1] {
        assert_eq!(
            crate::scl_types::engineering_path(
                document,
                initial,
                inspection(),
                &choices(),
                &mut EngineeringWork::new(limit, &mut || false)
            )
            .unwrap_err()
            .code,
            "SCL_LIMIT"
        );
    }
    assert_eq!(
        crate::scl_types::engineering_path(
            document,
            initial,
            inspection(),
            &choices(),
            &mut EngineeringWork::new(used, &mut || false)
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

const STEP: OpenIec61850SclFcdaPathStep = OpenIec61850SclFcdaPathStep {
    declaration: 77,
    owner_type: 88,
    referenced_type: 99,
    kind: 77,
    count: 88,
    index: 99,
    has_index: 77,
};
struct Copied {
    steps: [OpenIec61850SclFcdaPathStep; 5],
    required: usize,
    result: OpenIec61850SclFcdaPathResult,
    info: OpenIec61850SclEngineeringInfo,
}
impl Copied {
    fn new() -> Self {
        Self {
            steps: [STEP; 5],
            required: 99,
            result: empty(77, 88),
            info: OpenIec61850SclEngineeringInfo::default(),
        }
    }
    fn call(
        &mut self,
        graph: *mut OpenIec61850SclEngineering,
        node: usize,
        config: OpenIec61850SclInspectionConfig,
        control: OpenIec61850SclEngineeringOperation,
        choices: &[OpenIec61850SclFcdaArraySelection],
        capacity: usize,
    ) -> i32 {
        unsafe {
            openiec61850_scl_engineering_fcda_path(
                graph,
                node,
                config,
                control,
                choices.as_ptr(),
                choices.len(),
                if capacity == 0 {
                    ptr::null_mut()
                } else {
                    self.steps.as_mut_ptr()
                },
                capacity,
                &raw mut self.required,
                &raw mut self.result,
                &raw mut self.info,
            )
        }
    }
    fn unchanged(&self) {
        assert_eq!(self.steps, [STEP; 5]);
        assert_eq!(self.required, 99);
        assert_eq!(self.result, empty(77, 88));
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live graph retains the same sentinels across copied-output refusals"
)]
fn fcda_native_copy_queries_semantic_results_and_global_refusals_are_atomic() {
    let graph = create_graph(SOURCE);
    let node = entry(graph, 4, 0, 0);
    let mut copied = Copied::new();
    assert_eq!(
        copied.call(graph, node, inspection(), operation(), &choices(), 0),
        SMALL
    );
    assert_eq!(copied.required, 4);
    assert_eq!(copied.result, empty(77, 88));
    assert_eq!(copied.steps, [STEP; 5]);
    assert_eq!(
        copied.call(graph, node, inspection(), operation(), &choices(), 5),
        0
    );
    assert_eq!(copied.required, 4);
    assert_eq!(copied.result.diagnostic, 0);
    assert_eq!(copied.steps[4], STEP);
    let mut copied = Copied::new();
    let mut short = operation();
    short.max_work_units = 1;
    assert_eq!(
        copied.call(graph, node, inspection(), short, &choices(), 5),
        LIMIT
    );
    copied.unchanged();
    assert_eq!(copied.info.diagnostic, 7);
    let mut too_small = inspection();
    too_small.max_work = 1;
    assert_eq!(
        copied.call(graph, node, too_small, operation(), &choices(), 5),
        LIMIT
    );
    copied.unchanged();
    assert_eq!(copied.info.diagnostic, 7);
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
        copied.call(graph, node, inspection(), cancelled, &choices(), 5),
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    copied.unchanged();
    assert_eq!(copied.info.diagnostic, 8);
    let before = copied.info;
    let mut foreign = inspection();
    foreign.types.document_kind = 2;
    assert_eq!(
        copied.call(graph, node, foreign, operation(), &choices(), 5),
        ARGUMENT
    );
    copied.unchanged();
    assert_eq!(copied.info, before);
    assert_eq!(
        copied.call(graph, usize::MAX, inspection(), operation(), &choices(), 5),
        ARGUMENT
    );
    copied.unchanged();
    assert_eq!(copied.info, before);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_fcda_path(
                graph,
                node,
                inspection(),
                operation(),
                ptr::null(),
                0,
                (&raw mut copied.result).cast(),
                1,
                &raw mut copied.required,
                &raw mut copied.result,
                &raw mut copied.info,
            )
        },
        ARGUMENT
    );
    copied.unchanged();
    assert_eq!(copied.info, before);
    assert_eq!(
        copied.call(
            graph,
            entry(graph, 4, 0, 7),
            inspection(),
            operation(),
            &[],
            5
        ),
        0
    );
    assert_eq!(
        (
            copied.result.source_state,
            copied.result.diagnostic,
            copied.required
        ),
        (2, 13, 0)
    );
    assert_eq!(copied.steps, [STEP; 5]);
    assert_eq!(
        copied.call(
            graph,
            entry(graph, 4, 0, 4),
            inspection(),
            operation(),
            &[],
            5
        ),
        0
    );
    assert_eq!(
        (
            copied.result.source_state,
            copied.result.diagnostic,
            copied.required
        ),
        (0, 1, 0)
    );
    assert_eq!(copied.steps, [STEP; 5]);
    unsafe {
        crate::openiec61850_cancellation_destroy(token);
        openiec61850_scl_engineering_destroy(graph);
    }
}

#[test]
fn compact_fcda_and_missing_source_levels() {
    for (replacement, state, diagnostic) in [
        (r#"doName="Mod.leaf""#, 0, 0),
        (r#"doName="Mod.absent""#, 0, 1),
        (r#"ldInst="absent" doName="Mod.leaf""#, 2, 13),
        (r#"lnInst="99" doName="Mod.leaf""#, 2, 12),
    ] {
        let xml = SOURCE.replacen(r#"doName="Mod" daName="leaf""#, replacement, 1);
        let graph = create_graph(&xml);
        let mut copied = Copied::new();
        assert_eq!(
            copied.call(
                graph,
                entry(graph, 4, 0, 1),
                inspection(),
                operation(),
                &[],
                5
            ),
            0
        );
        let result = copied.result;
        assert_eq!(
            (result.source_state, result.diagnostic),
            (state, diagnostic)
        );
        assert_eq!(copied.required, if diagnostic == 0 { 2 } else { 0 });
        unsafe {
            openiec61850_scl_engineering_destroy(graph);
        }
    }
}

#[test]
#[ignore = "requires an external IEC61850bean sample01.icd"]
fn bean_fcda_diagnostics() {
    let xml = std::fs::read_to_string(std::env::var("OPENIEC61850_BEAN_SAMPLE").unwrap()).unwrap();
    for (from, to, expected) in [
        ("", "", [0, 0, 0, 0]),
        ("ldInst=\"lDevice1\"", "ldInst=\"missing\"", [13, 0, 0, 0]),
        ("lnInst=\"1\"", "lnInst=\"99\"", [12, 0, 0, 0]),
        ("doName=\"TotW\"", "doName=\"Absent\"", [1, 0, 0, 0]),
        ("cVal.mag.f", "cVal.mag.absent", [0, 1, 0, 0]),
    ] {
        let start = xml.find("<FCDA").unwrap();
        let source = xml[..start].to_owned() + &xml[start..].replacen(from, to, 1);
        let graph = create_graph_for_edition(&source, crate::OPENIEC61850_SCL_EDITION_1);
        let mut cfg = inspection();
        cfg.types.core.edition = crate::OPENIEC61850_SCL_EDITION_1;
        let doc = &unsafe { view(graph).unwrap() }.document;
        let mut results = Vec::new();
        for (id, node) in doc.nodes.iter().enumerate() {
            if node.name == "FCDA" {
                let mut copied = Copied::new();
                assert_eq!(copied.call(graph, id, cfg, operation(), &[], 5), 0);
                results.push(copied.result.diagnostic);
            }
        }
        assert_eq!(results, expected);
        unsafe {
            openiec61850_scl_engineering_destroy(graph);
        }
    }
}
