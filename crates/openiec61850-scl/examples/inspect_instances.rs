//! Explicit engineering inspection of original instances/defaults; no runtime/physical admission.
use openiec61850_scl::{
    engineering::{
        EngineeringWork,
        inspection::{
            InspectionDocument, InspectionGraphLimits, InspectionTypeLimits,
            InstanceValueSelection, ObjRefProfile, ObjRefRequest,
        },
    },
    type_model::{TypeInspectionLimits, TypeInspectionProfile, TypeModelLimits, TypeProfile},
    version::{CompatibilityPolicy, SclEdition},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: inspect_instances <edition-2.1 SCL file> [exact ObjRef ...]")?;
    let references: Vec<_> = std::env::args().skip(2).collect();
    let source = std::fs::read(path)?;
    let mut never = || false;
    let mut work = EngineeringWork::new(64_000_000, &mut never);
    let document = InspectionDocument::parse_with_work(
        &source,
        Some(CompatibilityPolicy::Exact(SclEdition::Edition2_1)),
        TypeInspectionProfile::SclNamespace,
        InspectionGraphLimits {
            types: TypeInspectionLimits {
                types: TypeModelLimits::default(),
                max_diagnostics: 256,
                max_work: 4_000_000,
            },
            max_nodes: 16384,
            max_retained_bytes: 8 * 1024 * 1024,
        },
        &mut work,
    )?;
    let prepared = document.prepare_types_with_work(
        InspectionTypeLimits {
            types: document.type_inspection_limits(),
            declarations: TypeProfile::Supported,
            max_retained_bytes: 8 * 1024 * 1024,
            max_query_records: 65536,
            max_query_bytes: 8 * 1024 * 1024,
        },
        &mut work,
    )?;
    for index in 0..document.node_count() {
        let id = document.node_id(index).ok_or("original node")?;
        let node = document.node(id)?;
        if node.opaque || node.name != "FCDA" {
            continue;
        }
        let page = prepared.view().fcda_instances_with_work(
            id,
            &[],
            InstanceValueSelection {
                setting_group: None,
                allow_template_defaults: true,
            },
            0,
            65536,
            &mut work,
        )?;
        println!(
            "FCDA {index}: source={:?} path={} branches={}",
            page.source_state, page.path_diagnostic, page.total
        );
        for row in page.rows {
            println!(
                "  declaration={} instance={:?} value={:?} lexical={:?}",
                row.declaration.index(),
                row.state,
                row.value_origin,
                row.value.as_ref().map(|value| value.lexical.as_str())
            );
        }
    }
    let requests: Vec<_> = references
        .iter()
        .map(|lexical| ObjRefRequest {
            lexical,
            access_point: None,
        })
        .collect();
    for (lexical, result) in references
        .iter()
        .zip(prepared.view().resolve_objrefs_with_work(
            ObjRefProfile::DeclaredDataV1,
            &requests,
            &mut work,
        )?)
    {
        println!(
            "ObjRef {lexical:?}: {:?}/{:?}, candidates={}",
            result.state,
            result.reason,
            result.targets.len()
        );
    }
    Ok(())
}
