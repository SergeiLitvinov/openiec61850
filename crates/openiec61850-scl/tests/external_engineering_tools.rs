//! Reimport Rust-edited external SCD/IID models using two independent public readers.
#![cfg(feature = "std")]

use openiec61850_scl::{
    engineering::EngineeringDocument,
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn pinned(path: &Path, hash: &str) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        hash,
        "{}",
        path.display()
    );
    bytes
}

fn run(command: &mut Command) -> String {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{command:?}: {} {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
#[ignore = "requires pinned upstream, Java and the pinned go-iec61850 sclparse CLI"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn edited_external_report_bindings_reimport_in_both_tools() {
    let root = PathBuf::from(env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let root = root.parent().unwrap();
    let jar = root.join("tools/model_generator/genmodel.jar");
    pinned(
        &jar,
        "84c0cd7cdec876c174b0f89e830eab94b611206163f87e30bf82b18d19c9e14b",
    );
    let scratch = env::temp_dir().join(format!("openiec-r26-exchange-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    for (path, hash, kind, edition, owner, instances) in [
        (
            "tools/model_generator/simpleIO_direct_control_goose.scd",
            "b92f5e701d694cc6839c9f796c24c011d62b7c7e9aada6e13e474af391428194",
            DocumentKind::Scd,
            SclEdition::Edition1,
            "simpleIO",
            1,
        ),
        (
            "demos/beaglebone/beagle_demo.iid",
            "e19f304f73d0b7540c449d60a035a6162f9494f0ab714c155d30cea3a07e503e",
            DocumentKind::Iid,
            SclEdition::Edition2_0,
            "beagle",
            5,
        ),
    ] {
        let bytes = pinned(&root.join(path), hash);
        let policy = CompatibilityPolicy::Exact(edition);
        let mut xml = String::from_utf8(bytes).unwrap();
        if kind == DocumentKind::Iid {
            let refusal = Command::new(env!("CARGO_BIN_EXE_scl-tool"))
                .args(["validate", "--edition", "2.0", "--kind", "iid", "--input"])
                .arg(root.join(path))
                .output()
                .unwrap();
            assert!(!refusal.status.success() && refusal.stdout.is_empty());
            let diagnostic = String::from_utf8_lossy(&refusal.stderr);
            assert!(
                diagnostic.contains("bytes 3108..3112") && diagnostic.contains("FSCH"),
                "{diagnostic}"
            );
            let declaration = r#"<LNodeType id="FSCC" lnClass="FSCH">"#;
            assert_eq!(xml.matches(declaration).count(), 1);
            xml = xml.replace(declaration, r#"<LNodeType id="FSCC" lnClass="FSCC">"#);
        }
        let doc =
            EngineeringDocument::parse(xml.as_bytes(), kind, policy, Default::default()).unwrap();
        let (index, node) = doc
            .elements("ReportControl")
            .find(|(_, n)| n.attribute("name") == Some("EventsRCB"))
            .unwrap();
        let old_id = node.attribute("rptID").unwrap();
        let report = &xml[node.span.start..node.span.end];
        let edit = report
            .replace(&format!(r#"rptID="{old_id}""#), r#"rptID="ExchangeEvents""#)
            .replace(r#"confRev="1""#, r#"confRev="2""#);
        let changed = doc
            .replace_elements(&[(index, edit.into_bytes())], policy, Default::default())
            .unwrap();
        let file = scratch.join(Path::new(path).file_name().unwrap());
        fs::write(&file, changed.original()).unwrap();
        run(Command::new(env!("CARGO_BIN_EXE_scl-tool"))
            .args([
                "validate",
                "--edition",
                if kind == DocumentKind::Iid {
                    "2.0"
                } else {
                    "1"
                },
                "--input",
            ])
            .arg(&file));
        let output = run(Command::new(env::var_os("OPENIEC61850_SCLPARSE").unwrap())
            .arg("list-reports")
            .arg(&file));
        let rows: Vec<_> = output
            .lines()
            .skip(1)
            .map(|row| row.split_whitespace().collect::<Vec<_>>())
            .collect();
        let mut expected = vec![vec![
            owner,
            "accessPoint1",
            "GenericIO",
            "LLN0",
            "EventsRCB",
            "ExchangeEvents",
            "Events",
            "N",
            "2",
        ]];
        if kind == DocumentKind::Scd {
            expected.push(vec![
                owner,
                "accessPoint1",
                "GenericIO",
                "LLN0",
                "AnalogValuesRCB",
                "AnalogValues",
                "AnalogValues",
                "N",
                "1",
            ]);
        }
        assert_eq!(rows, expected);
        run(Command::new(env::var_os("OPENIEC61850_JAVA").unwrap())
            .current_dir(&scratch)
            .arg("-jar")
            .arg(&jar)
            .arg(&file)
            .args(["-out", owner]));
        let model = fs::read_to_string(scratch.join(format!("{owner}.c"))).unwrap();
        let reports: Vec<_> = model
            .lines()
            .filter(|line| line.starts_with("ReportControlBlock ") && line.contains(" = "))
            .collect();
        assert_eq!(
            reports.len(),
            instances + usize::from(kind == DocumentKind::Scd)
        );
        for n in 1..=instances {
            assert!(reports.iter().any(|r| r.contains(&format!(r#"&iedModel_GenericIO_LLN0, "EventsRCB{n:02}", "ExchangeEvents", false, "Events", 2,"#))), "{owner} report {n}");
        }
        if kind == DocumentKind::Scd {
            assert!(reports.iter().any(|r| {
                r.contains(r#""AnalogValuesRCB01", "AnalogValues", false, "AnalogValues", 1,"#)
            }));
        }
    }
    fs::remove_dir_all(scratch).unwrap();
}
