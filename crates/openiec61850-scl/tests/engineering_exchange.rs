//! Project-authored SCT/ICT exchange. The fixture explicitly assigns edit ownership.
use openiec61850_scl::{
    engineering::{ControlBlockKind, EngineeringDocument, EngineeringWork},
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};

const ICD: &[u8] = include_bytes!("fixtures/exchange/device.icd");
const SCD: &[u8] = include_bytes!("fixtures/exchange/station.scd");
const IID: &[u8] = include_bytes!("fixtures/exchange/device.iid");
const POLICY: CompatibilityPolicy = CompatibilityPolicy::Exact(SclEdition::Edition2_1);

fn parse(bytes: &[u8], kind: DocumentKind) -> EngineeringDocument {
    EngineeringDocument::parse(bytes, kind, POLICY, Default::default()).unwrap()
}

// Each named projection in this station fixture is unique. Ambiguity is a test failure.
fn unique(doc: &EngineeringDocument, name: &str) -> usize {
    let mut matches = doc
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.opaque && n.name == name);
    let index = matches.next().unwrap().0;
    assert!(matches.next().is_none(), "{name}");
    index
}

fn source(doc: &EngineeringDocument, index: usize) -> &[u8] {
    let span = doc.nodes[index].span;
    &doc.original()[span.start..span.end]
}

fn check_device(doc: &EngineeringDocument, ied: &str) {
    let set = &doc.data_sets[0];
    assert_eq!(doc.data_sets.len(), 1);
    assert_eq!(
        (
            &*set.owner.ied,
            &*set.owner.access_point,
            &*set.owner.logical_device,
            &*set.owner.logical_node
        ),
        (ied, "AP1", "LD0", "LLN0")
    );
    assert_eq!(&*set.name, "events");
    assert_eq!(set.members.len(), 1);
    let fcda = &set.members[0];
    assert_eq!(
        (
            &*fcda.logical_device,
            &*fcda.logical_node,
            &*fcda.data_object,
            fcda.data_attribute.as_deref(),
            &*fcda.functional_constraint
        ),
        ("LD0", "LLN0", "Mod", Some("stVal"), "ST")
    );
    assert_eq!(doc.controls.len(), 3);
    for (cb, (kind, name)) in doc.controls.iter().zip([
        (ControlBlockKind::Report, "report"),
        (ControlBlockKind::Goose, "goose"),
        (ControlBlockKind::SampledValue, "sv"),
    ]) {
        assert_eq!(
            (cb.kind, cb.name.as_str(), cb.data_set.as_deref()),
            (kind, name, Some("events"))
        );
        assert_eq!(cb.owner, set.owner);
    }
    let dai = &doc.nodes[unique(doc, "DAI")];
    assert_eq!(dai.attribute("name"), Some("stVal"));
    assert_eq!(doc.owner(unique(doc, "DAI")).as_ref(), Some(&set.owner));
    for node in [dai, &doc.nodes[unique(doc, "DA")]] {
        assert_eq!(node.attribute("valKind"), Some("Conf"));
        assert_eq!(node.boolean_attribute("valImport").unwrap(), Some(true));
    }
}

fn check_station(doc: &EngineeringDocument) {
    let ap = &doc.communication[0];
    assert_eq!(
        (
            ap.ied.as_str(),
            ap.access_point.as_str(),
            ap.address["IP"].as_str()
        ),
        ("TestIED", "AP1", "192.0.2.1")
    );
    assert_eq!(ap.controls.len(), 2);
    for (link, (name, app_id)) in ap.controls.iter().zip([("goose", 0x1001), ("sv", 0x4001)]) {
        assert_eq!(doc.controls[link.control].name, name);
        assert_eq!(link.ethernet_destination().unwrap().app_id, app_id);
    }
    assert_eq!(
        doc.substation_nodes[0].target.as_ref(),
        Some(&doc.data_sets[0].owner)
    );
    let input = doc
        .inputs
        .iter()
        .find(|r| r.service_type.as_deref() == Some("Report"))
        .unwrap();
    assert_eq!(input.ied.as_deref(), Some("TestIED"));
    assert_eq!(doc.nodes[input.node].attribute("srcCBName"), Some("report"));
}

fn edits(station: &EngineeringDocument, returned: &EngineeringDocument) -> Vec<(usize, Vec<u8>)> {
    // ICT owns the instance value and client capability in this fixture.
    ["ClientServices", "DAI"]
        .map(|name| {
            (
                unique(station, name),
                source(returned, unique(returned, name)).to_vec(),
            )
        })
        .into()
}

#[test]
fn exchange_preserves_station_ownership_and_imports_both_device_edits() {
    let device = parse(ICD, DocumentKind::Icd);
    let station = parse(SCD, DocumentKind::Scd);
    let returned = parse(IID, DocumentKind::Iid);
    check_device(&device, "TEMPLATE");
    for graph in [&station, &returned] {
        check_device(graph, "TestIED");
    }
    check_station(&station);
    assert!(returned.communication.is_empty());
    let merged = station
        .replace_elements_with_work(
            &edits(&station, &returned),
            POLICY,
            Default::default(),
            &mut EngineeringWork::new(usize::MAX, &mut || false),
        )
        .unwrap();
    check_device(&merged, "TestIED");
    check_station(&merged);
    // Byte-level oracle independently constrains the entire semantic delta.
    let expected = std::str::from_utf8(SCD)
        .unwrap()
        .replace(
            r#"<ClientServices goose="true"/>"#,
            r#"<ClientServices goose="true" sv="true"/>"#,
        )
        .replace("<Val>false</Val></DAI>", "<Val>true</Val></DAI>");
    assert_eq!(merged.original(), expected.as_bytes());
    let caps = merged.services_at("TestIED", None).unwrap();
    assert_eq!(
        merged.nodes[caps.capabilities["ClientServices"]]
            .boolean_attribute("sv")
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        caps.report_control_capacity(&merged).unwrap().unwrap().max,
        4
    );
}

#[test]
fn rejected_exchange_leaves_original_station_and_links_intact() {
    let station = parse(SCD, DocumentKind::Scd);
    let returned = parse(IID, DocumentKind::Iid);
    let mut changes = edits(&station, &returned);
    let attempt = |changes: &[_], work: &mut EngineeringWork<'_>| {
        station
            .replace_elements_with_work(changes, POLICY, Default::default(), work)
            .unwrap_err()
            .code
    };
    assert_eq!(
        attempt(&changes, &mut EngineeringWork::new(4, &mut || false)),
        "SCL_LIMIT"
    );
    let mut polls = 0;
    assert_eq!(
        attempt(
            &changes,
            &mut EngineeringWork::new(usize::MAX, &mut || {
                polls += 1;
                polls > 8
            })
        ),
        "SCL_CANCELLED"
    );
    changes.push((unique(&station, "DOI"), b"<DOI/>".to_vec()));
    assert_eq!(
        attempt(
            &changes,
            &mut EngineeringWork::new(usize::MAX, &mut || false)
        ),
        "SCL_EDIT"
    );
    changes.pop();
    changes.push((unique(&station, "DataSet"), vec![]));
    assert!(
        station
            .replace_elements(&changes, POLICY, Default::default())
            .is_err()
    );
    assert_eq!(station.original(), SCD);
    check_station(&station);
}

// Bounded evaluation of one authored OCL invariant, compiled to a typed check:
// context SampledValueControl inv StationV1: self.nofASDU = 1
// This is the station fixture's versioned engineering rule.
fn station_v1(
    doc: &EngineeringDocument,
    work: &mut EngineeringWork<'_>,
) -> Result<(), openiec61850_scl::engineering::EngineeringError> {
    use openiec61850_scl::engineering::EngineeringError;
    for cb in &doc.controls {
        let node = &doc.nodes[cb.node];
        work.checkpoint(node.opening, 1)?;
        if cb.kind == ControlBlockKind::SampledValue
            && node.unsigned_attribute("nofASDU") != Ok(Some(1))
        {
            return Err(EngineeringError {
                span: doc
                    .attribute_value_span(cb.node, "nofASDU")
                    .unwrap_or(node.opening),
                code: "EXCHANGE_STATION_V1",
                detail: "nofASDU".into(),
            });
        }
    }
    Ok(())
}

#[test]
fn authored_station_rule_has_a_source_location_and_a_work_limit() {
    let doc = parse(SCD, DocumentKind::Scd);
    station_v1(&doc, &mut EngineeringWork::new(3, &mut || false)).unwrap();
    assert_eq!(
        station_v1(&doc, &mut EngineeringWork::new(2, &mut || false))
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    let changed = std::str::from_utf8(SCD)
        .unwrap()
        .replace("nofASDU=\"1\"", "nofASDU=\"8\"");
    let changed = parse(changed.as_bytes(), DocumentKind::Scd);
    let error = station_v1(&changed, &mut EngineeringWork::new(3, &mut || false)).unwrap_err();
    assert_eq!(error.code, "EXCHANGE_STATION_V1");
    assert_eq!(&changed.original()[error.span.start..error.span.end], b"8");
}

#[test]
#[ignore = "requires the local 2007B4 schema bundle and xmllint"]
fn edition_schema_accepts_every_exchange_stage() {
    use std::{
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
    };
    let schema = PathBuf::from(std::env::var_os("OPENIEC61850_EXCHANGE_XSD").unwrap());
    let station = parse(SCD, DocumentKind::Scd);
    let returned = parse(IID, DocumentKind::Iid);
    let merged = station
        .replace_elements(&edits(&station, &returned), POLICY, Default::default())
        .unwrap();
    for bytes in [ICD, SCD, IID, merged.original()] {
        let mut child = Command::new(std::env::var_os("OPENIEC61850_XMLLINT").unwrap())
            .arg("--nonet")
            .arg("--noout")
            .arg("--schema")
            .arg(&schema)
            .arg("-")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        assert!(child.wait().unwrap().success());
    }
}

#[test]
fn edited_graph_retains_original_semantic_quota() {
    use openiec61850_scl::validation::ValidationLimits;
    let xml = include_bytes!("fixtures/v1/ed2_1.scd");
    let limits = ValidationLimits {
        max_ieds: 1,
        ..Default::default()
    };
    let doc = EngineeringDocument::parse_with_validation_limits(
        xml,
        DocumentKind::Scd,
        POLICY,
        limits,
        10000,
    )
    .unwrap();
    let ied = unique(&doc, "IED");
    let original = core::str::from_utf8(source(&doc, ied)).unwrap();
    let mut replacement = original.as_bytes().to_vec();
    replacement.extend_from_slice(original.replace("TestIED", "SecondIED").as_bytes());
    let edits = [(ied, replacement)];
    let unrestricted = parse(xml, DocumentKind::Scd);
    let error = doc
        .replace_elements(&edits, POLICY, Default::default())
        .unwrap_err();
    let candidate = unrestricted
        .replace_elements(&edits, POLICY, Default::default())
        .unwrap();
    let expected = EngineeringDocument::parse_with_validation_limits(
        candidate.original(),
        DocumentKind::Scd,
        POLICY,
        limits,
        10000,
    )
    .unwrap_err();
    assert_eq!(error, expected);
    assert_eq!(doc.original(), xml);
}

/// Local copies of the original exports are supplied by the test operator.
#[cfg(feature = "nsd")]
#[test]
#[ignore = "requires OPENIEC61850_REF630_CID and OPENIEC61850_UPSTREAM_EXAMPLES"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn vendor_cid_exchange_preserves_unedited_bytes_and_refuses_partial_changes() {
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;
    let abb = PathBuf::from(std::env::var_os("OPENIEC61850_REF630_CID").unwrap());
    let examples = PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let fuhua = examples.join("server_example_deadband/cid_example_deadband.cid");
    for (path, hash, tool, edition, sets, members, reports, private, old) in [
        (
            abb,
            "c2e91e1e3175115493b6011fbde443a4391d5607b80bd104ed120bcb9a1a31f5",
            "ABB PCM600",
            SclEdition::Edition1,
            4,
            102,
            4,
            68,
            "10",
        ),
        (
            fuhua,
            "765114e5128b1c0a3979a4dfeb4894276c73a35920c839807371257df7740056",
            "FUHUA Model Designer ICT",
            SclEdition::Edition2_0,
            1,
            4,
            2,
            0,
            "10000",
        ),
    ] {
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(&bytes)), hash);
        let policy = CompatibilityPolicy::Exact(edition);
        let limits_for = |bytes| {
            let mut limits = openiec61850_scl::engineering::EngineeringLimits::default();
            limits.xml.max_document_size = bytes;
            limits
        };
        let oversize = EngineeringDocument::parse(
            &bytes,
            DocumentKind::Cid,
            policy,
            limits_for(bytes.len() - 1),
        )
        .unwrap_err();
        assert_eq!(oversize.code, "SCL_LIMIT", "{oversize}");
        let graph =
            EngineeringDocument::parse(&bytes, DocumentKind::Cid, policy, limits_for(bytes.len()))
                .unwrap();
        let inventory = |doc: &EngineeringDocument| {
            assert_eq!(
                doc.nodes[unique(doc, "Header")].attribute("toolID"),
                Some(tool)
            );
            assert_eq!(doc.data_sets.len(), sets);
            assert_eq!(
                doc.data_sets
                    .iter()
                    .map(|set| set.members.len())
                    .sum::<usize>(),
                members
            );
            assert_eq!(
                doc.controls
                    .iter()
                    .filter(|c| c.kind == ControlBlockKind::Report)
                    .count(),
                reports
            );
            assert_eq!(
                doc.nodes.iter().filter(|n| n.name == "Private").count(),
                private
            );
        };
        inventory(&graph);
        let original = format!("<Val>{old}</Val>");
        let (index, node) = graph
            .nodes
            .iter()
            .enumerate()
            .find(|(i, n)| {
                n.name == "Val"
                    && !n.opaque
                    && source(&graph, *i) == original.as_bytes()
                    && n.parent.is_some_and(|p| {
                        graph.nodes[p].name == "DAI"
                            && graph.nodes[p].attribute("name") == Some("db")
                    })
            })
            .unwrap();
        let replacement = b"<Val>9</Val>".to_vec();
        let mut cancelled = || false;
        let work = &mut EngineeringWork::new(usize::MAX, &mut cancelled);
        let edited_size = bytes.len() - (node.span.end - node.span.start) + replacement.len();
        let edits = [(index, replacement.clone())];
        let oversize = graph
            .replace_elements_with_work(&edits, policy, limits_for(edited_size - 1), work)
            .unwrap_err();
        assert_eq!(oversize.code, "SCL_LIMIT", "{oversize}");
        assert_eq!(graph.original(), bytes);
        let changed = graph
            .replace_elements_with_work(&edits, policy, limits_for(edited_size), work)
            .unwrap();
        inventory(&changed);
        let expected = [
            &bytes[..node.span.start],
            &replacement,
            &bytes[node.span.end..],
        ]
        .concat();
        assert_eq!(changed.original(), expected);
        let fcda = graph.elements("FCDA").next().unwrap().0;
        let invalid = graph.replace_elements_with_work(
            &[(index, replacement), (fcda, b"<FCDA>".to_vec())],
            policy,
            Default::default(),
            work,
        );
        assert!(invalid.is_err());
        assert_eq!(graph.original(), bytes);
    }
}

/// Verify the complete, separately supplied ABB directory from the pinned corpus.
#[cfg(feature = "std")]
#[test]
#[ignore = "requires OPENIEC61850_REF630_CID inside the complete pinned ABB corpus"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn abb_corpus_exchange_preserves_extensions_and_locates_refusals() {
    use sha2::{Digest, Sha256};
    use std::{fs, path::PathBuf, process::Command};

    let fixture = PathBuf::from(std::env::var_os("OPENIEC61850_REF630_CID").unwrap());
    let mut files: Vec<_> = fs::read_dir(fixture.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "cid"))
        .collect();
    files.sort_by(|a, b| {
        a.file_name()
            .unwrap()
            .to_str()
            .cmp(&b.file_name().unwrap().to_str())
    });
    assert_eq!(files.len(), 21);
    let mut digest = Sha256::new();
    let mut accepted = 0;
    for file in files {
        let name = file.file_name().unwrap().to_str().unwrap();
        let bytes = fs::read(&file).unwrap();
        digest.update(name.as_bytes());
        digest.update(Sha256::digest(&bytes));
        let edition = match name {
            "MNSREF615_1.cid" | "SAFEPLUS615.cid" | "ZS1DIG640A1.cid" | "ZS1REF620A1.cid"
            | "Zx0REF630A1.cid" => SclEdition::Edition1,
            "ONEFITREF615_1.cid" | "UNISECREF615.cid" | "ZS1550REX640.cid" | "ZX0REF615A1.cid" => {
                SclEdition::Edition2_0
            }
            _ => SclEdition::Edition2_1,
        };
        let refusal = match name {
            "BLG065J1M101Q04A1.cid" => Some(("invalid value", "bytes 1482256..1482269")),
            "BLG065J1M102Q04A1.cid" => Some(("invalid value", "bytes 1474000..1474013")),
            "MNSREF615_1.cid" => Some((
                "missing, invalid or duplicate EnumVal",
                "bytes 714100..714118",
            )),
            _ => None,
        };
        if let Some((reason, span)) = refusal {
            let result = Command::new(env!("CARGO_BIN_EXE_scl-tool"))
                .args(["roundtrip", "--input"])
                .arg(&file)
                .args([
                    "--edition",
                    if edition == SclEdition::Edition1 {
                        "1"
                    } else {
                        "2.1"
                    },
                ])
                .output()
                .unwrap();
            let message = String::from_utf8_lossy(&result.stderr);
            assert!(
                !result.status.success() && result.stdout.is_empty(),
                "{name}"
            );
            assert!(
                message.contains(reason) && message.contains(span),
                "{name}: {message}"
            );
            continue;
        }
        let policy = CompatibilityPolicy::Exact(edition);
        let doc = EngineeringDocument::parse(&bytes, DocumentKind::Cid, policy, Default::default())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let private = doc.nodes.iter().filter(|n| n.name == "Private").count();
        assert!(
            private > 0 && doc.elements("Private").next().is_none(),
            "{name}"
        );
        let scl = &doc.nodes[0].namespace;
        assert!(
            doc.nodes.iter().all(|n| &n.namespace == scl || n.opaque),
            "{name}"
        );
        let (attribute, replacement): (&str, &[u8]) = if name == "Zx0REF630A1.cid" {
            ("db", b"<Val>9</Val>")
        } else {
            ("d", b"<Val>Exchange test</Val>")
        };
        let (index, value) = doc
            .elements("Val")
            .find(|(_, n)| {
                n.parent.is_some_and(|p| {
                    let parent = &doc.nodes[p];
                    parent.name == "DAI" && parent.attribute("name") == Some(attribute)
                })
            })
            .unwrap_or_else(|| panic!("missing instance {attribute} in {name}"));
        assert_ne!(source(&doc, index), replacement);
        let changed = doc
            .replace_elements(&[(index, replacement.to_vec())], policy, Default::default())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let expected = [
            &bytes[..value.span.start],
            replacement,
            &bytes[value.span.end..],
        ]
        .concat();
        assert!(changed.original() == expected, "{name}");
        accepted += 1;
    }
    assert_eq!(accepted, 18);
    assert_eq!(
        format!("{:x}", digest.finalize()),
        "eae25bcc80da29bc8c7ee13c5aff6844ae04c05ac7aa1c63c6ba20212c9d1233"
    );
}
// This observer uses the same ownership policy and merge as the Rust exchange test.
#[cfg(feature = "std")]
#[test]
#[ignore = "requires Python, pinned genmodel.jar and the go-iec61850 sclparse CLI"]
fn matched_station_reimports_after_device_edits() {
    observe_station_merge(SCD, IID, None, None);
}

#[cfg(feature = "std")]
#[test]
#[ignore = "requires OPENIEC61850_MEINBERG_IID and both external readers"]
fn matched_meinberg_export_reimports_after_device_edits() {
    use sha2::{Digest, Sha256};
    let path = std::path::PathBuf::from(std::env::var_os("OPENIEC61850_MEINBERG_IID").unwrap());
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        "1ba6a7597353e1c981a7dc19d302116dfa9ac27d29e2e25ca0fb815bdbd4b864"
    );
    observe_station_merge(SCD, &bytes, Some(&path), None);
}

#[cfg(feature = "std")]
#[test]
#[ignore = "requires an OpenSCD station export and its returned Meinberg IID"]
fn openscd_station_and_meinberg_iid_exchange() {
    use sha2::{Digest, Sha256};
    let path = |key| std::path::PathBuf::from(std::env::var_os(key).unwrap());
    let scd = path("OPENIEC61850_OPENSCD_STATION");
    let iid = path("OPENIEC61850_OPENSCD_RETURNED_IID");
    let station = std::fs::read(&scd).unwrap();
    let returned = std::fs::read(&iid).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&station)),
        "ac8124cf9c313c76d07c2d406e95ed5b50ce8dffdbd1fb51baa419bdf8c55995"
    );
    assert_eq!(
        format!("{:x}", Sha256::digest(&returned)),
        "1ba6a7597353e1c981a7dc19d302116dfa9ac27d29e2e25ca0fb815bdbd4b864"
    );
    observe_station_merge(&station, &returned, Some(&iid), Some(&scd));
}

#[cfg(feature = "std")]
fn observe_station_merge(
    station_bytes: &[u8],
    iid_bytes: &[u8],
    external_iid: Option<&std::path::Path>,
    external_station: Option<&std::path::Path>,
) {
    use std::{
        io::Write,
        path::Path,
        process::{Command, Stdio},
    };
    let station = parse(station_bytes, DocumentKind::Scd);
    let returned = parse(iid_bytes, DocumentKind::Iid);
    check_device(&returned, "TestIED");
    let merged = station
        .replace_elements(&edits(&station, &returned), POLICY, Default::default())
        .unwrap();
    check_station(&merged);
    assert_eq!(
        merged.nodes[unique(&merged, "ClientServices")]
            .boolean_attribute("sv")
            .unwrap(),
        Some(true)
    );
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/interop/check-scl-station-exchange.py");
    let mut observer = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .arg(script)
        .args(external_iid)
        .args(external_station)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    observer
        .stdin
        .take()
        .unwrap()
        .write_all(merged.original())
        .unwrap();
    assert!(observer.wait().unwrap().success());
}
