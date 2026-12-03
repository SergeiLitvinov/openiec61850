//! Offline SCL-to-caller startup generator; target artifact uses MMS without default features.
use openiec61850_scl::{
    generator::GeneratorLimits,
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::{
    fixed_model::CallerIedPlanLimits,
    scl_model::{
        SclBuildLimits, SclCallerIedPlanRequest, SclServerSelection, caller_ied_plan_from_document,
    },
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let [input, kind, edition, ied, ap, output] = arguments.as_slice() else {
        return Err(
            "usage: caller_ied_codegen INPUT {icd|cid|scd|sed|iid} {2.0|2.1|2.2} IED AP OUTPUT.rs"
                .into(),
        );
    };
    let kind = match kind.as_str() {
        "icd" => DocumentKind::Icd,
        "cid" => DocumentKind::Cid,
        "scd" => DocumentKind::Scd,
        "sed" => DocumentKind::Sed,
        "iid" => DocumentKind::Iid,
        _ => return Err("unknown SCL kind".into()),
    };
    let edition = match edition.as_str() {
        "2.0" => SclEdition::Edition2_0,
        "2.1" => SclEdition::Edition2_1,
        "2.2" => SclEdition::Edition2_2,
        _ => return Err("unknown SCL edition".into()),
    };
    // Bounded read also handles files growing between metadata and open.
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(std::fs::File::open(input)?, 16 * 1024 * 1024 + 1),
        &mut bytes,
    )?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("example input exceeds 16 MiB".into());
    }
    let plan = caller_ied_plan_from_document(
        &bytes,
        SclCallerIedPlanRequest {
            kind,
            policy: CompatibilityPolicy::Exact(edition),
            selection: SclServerSelection {
                ied_name: ied,
                access_point_name: ap,
            },
            vendor: b"openiec61850",
            model: b"caller-ied",
            revision: b"1",
            build_limits: SclBuildLimits::default(),
            plan_limits: CallerIedPlanLimits::default(),
        },
        |_| false,
    )?;
    let source = plan.generate_rust_source(GeneratorLimits::default())?;
    std::fs::write(output, source)?;
    println!(
        "process rows: {}; controls: {}; static datasets: {}; reports: {}; logs: {}; journals: {}; setting groups: {}; remaining setup: {:?}",
        plan.seeds().len(),
        plan.controls().len(),
        plan.data_sets().len(),
        plan.report_count(),
        plan.log_count(),
        plan.journal_count(),
        plan.setting_group_count(),
        plan.remaining_services()
    );
    Ok(())
}
