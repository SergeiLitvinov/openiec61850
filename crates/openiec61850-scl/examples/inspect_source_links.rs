//! Read-only original source links; no runtime or normative admission.
use openiec61850_scl::{
    engineering::{
        EngineeringWork,
        inspection::{InspectionDocument, InspectionGraphLimits},
    },
    type_model::{TypeInspectionLimits, TypeInspectionProfile, TypeModelLimits},
    version::{CompatibilityPolicy, SclEdition},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: inspect_source_links <SCL file> [legacy]")?;
    let legacy = std::env::args()
        .nth(2)
        .is_some_and(|value| value == "legacy");
    let source = std::fs::read(path)?;
    let mut never = || false;
    let mut work = EngineeringWork::new(32_000_000, &mut never);
    let profile = if legacy {
        TypeInspectionProfile::LegacyNoNamespace
    } else {
        TypeInspectionProfile::SclNamespace
    };
    let document = InspectionDocument::parse_with_work(
        &source,
        (!legacy).then_some(CompatibilityPolicy::Exact(SclEdition::Edition2_1)),
        profile,
        InspectionGraphLimits {
            types: TypeInspectionLimits {
                types: TypeModelLimits::default(),
                max_diagnostics: 256,
                max_work: 1_000_000,
            },
            max_nodes: 16384,
            max_retained_bytes: 8 * 1024 * 1024,
        },
        &mut work,
    )?;
    println!(
        "Unverified source: {:?}, nodes={}, diagnostics={}",
        document.evidence().edition,
        document.node_count(),
        document.diagnostic_count()
    );
    for index in 0..document.node_count() {
        let id = document.node_id(index).ok_or("original node")?;
        let node = document.node(id)?;
        if !node.opaque && matches!(node.name.as_str(), "LNode" | "FCDA") {
            let page = document.source_links_with_work(id, 0, 8, &mut work)?;
            let candidates: Vec<_> = page.candidates.iter().map(|id| id.index()).collect();
            println!(
                "node {index} {}..{} {:?} {:?} total={} candidates={candidates:?}",
                node.opening.start, node.opening.end, page.state, page.reason, page.total
            );
        }
    }
    Ok(())
}
