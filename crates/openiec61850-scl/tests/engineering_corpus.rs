//! Original project fixtures; IEC 61850-6 edition fingerprints; PROVISIONAL semantic subset.
use openiec61850_scl::{
    engineering::{EngineeringDocument, EngineeringLimits},
    generator::{
        GeneratorLimits, Language, ModelGeneratorLimits, PreparedModelSource, generate_model,
        generate_model_from_scl,
    },
    instance_model::{self, InstanceLimits},
    model::DocumentKind,
    runtime::RuntimeLimits,
    type_model::TypeModelLimits,
    version::{CompatibilityPolicy, SclEdition},
};
use std::{env, fs, path::PathBuf, process::Command};

fn fixtures() -> impl Iterator<Item = (PathBuf, DocumentKind, CompatibilityPolicy)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1");
    [
        ("1", SclEdition::Edition1),
        ("2_0", SclEdition::Edition2_0),
        ("2_1", SclEdition::Edition2_1),
        ("2_2", SclEdition::Edition2_2),
    ]
    .into_iter()
    .flat_map(move |(version, edition)| {
        let root = root.clone();
        [
            ("icd", DocumentKind::Icd),
            ("cid", DocumentKind::Cid),
            ("scd", DocumentKind::Scd),
            ("iid", DocumentKind::Iid),
            ("sed", DocumentKind::Sed),
        ]
        .into_iter()
        .map(move |(extension, kind)| {
            (
                root.join(format!("ed{version}.{extension}")),
                kind,
                CompatibilityPolicy::Exact(edition),
            )
        })
    })
}

#[test]
fn authored_corpus_preserves_bytes_and_generates_both_languages() {
    for (path, kind, policy) in fixtures() {
        let bytes = fs::read(path).expect("fixture");
        let graph = EngineeringDocument::parse(&bytes, kind, policy, EngineeringLimits::default())
            .expect("graph");
        assert_eq!(graph.original(), bytes);
        let model = instance_model::generate(
            &bytes,
            kind,
            policy,
            RuntimeLimits::default(),
            TypeModelLimits::default(),
            InstanceLimits::default(),
        )
        .expect("model");
        let prepared = PreparedModelSource::prepare(
            &bytes,
            kind,
            policy,
            ModelGeneratorLimits::default(),
            &mut || false,
        )
        .expect("prepared model");
        assert_eq!(prepared.element_count(), graph.nodes.len());
        for language in [Language::Rust, Language::C] {
            let first = generate_model(&model, &graph, language, GeneratorLimits::default())
                .expect("source");
            assert_eq!(
                first,
                prepared
                    .emit(language, &mut || false)
                    .expect("prepared source")
            );
        }
    }
}

const RUST_CONSUMER: &str = r#"
fn main() {
    assert_eq!(SCL_SOURCE, std::fs::read(std::env::args_os().nth(1).unwrap()).unwrap());
    assert_eq!(SCL_HEADER_ID, "openiec61850-authored-v1");
    assert_eq!(LOGICAL_NODES[0].class, "LLN0");
    assert_eq!(SCL_ELEMENTS[0].name, "SCL");
    let (private_index, private) = SCL_ELEMENTS.iter().enumerate()
        .find(|(_, row)| row.name == "Private" && row.namespace == SCL_ELEMENTS[0].namespace)
        .expect("Private element");
    assert!(SCL_ATTRIBUTES.contains(&(private_index, "", "type", "urn:openiec61850:test")));
    let note = SCL_ELEMENTS.iter()
        .find(|row| row.parent == Some(private_index) && row.name == "note"
            && row.namespace == "urn:openiec61850:test")
        .expect("extension child");
    assert!(private.source_start < note.source_start && note.source_end < private.source_end);
    assert!(std::str::from_utf8(&SCL_SOURCE[note.source_start..note.source_end])
        .unwrap().contains("Keep &amp; preserve"));
    assert!(SCL_DECLARATIONS.iter().any(|row| row.kind == "DA" && row.name == "stVal"));
    assert!(SCL_INITIAL_VALUES.iter().any(|row| row.lexical == "false"));
}
"#;

const C_CONSUMER: &str = r#"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 2 || strcmp(openiec61850_scl_header_id, "openiec61850-authored-v1")
        || !openiec61850_logical_node_count
        || strcmp(openiec61850_logical_nodes[0].ln_class, "LLN0")
        || !openiec61850_scl_element_count || strcmp(openiec61850_scl_elements[0].name, "SCL")
        || !openiec61850_scl_attribute_count || !openiec61850_scl_attributes[0].name) return 1;
    bool declaration = false, initial_value = false;
    for (size_t i = 0; i < openiec61850_scl_declaration_count; ++i)
        if (!strcmp(openiec61850_scl_declarations[i].kind, "DA")
            && !strcmp(openiec61850_scl_declarations[i].name, "stVal")) declaration = true;
    for (size_t i = 0; i < openiec61850_scl_initial_value_count; ++i)
        if (!strcmp(openiec61850_scl_initial_values[i].lexical, "false")) initial_value = true;
    if (!declaration || !initial_value) return 2;
    size_t private_index = openiec61850_scl_element_count;
    for (size_t i = 0; i < openiec61850_scl_attribute_count; ++i) {
        const openiec61850_scl_attribute *attr = &openiec61850_scl_attributes[i];
        if (attr->element >= openiec61850_scl_element_count) return 5;
        const openiec61850_scl_element *row = &openiec61850_scl_elements[attr->element];
        if (!strcmp(row->name, "Private") && !strcmp(row->ns, openiec61850_scl_elements[0].ns)
            && !strcmp(attr->ns, "") && !strcmp(attr->name, "type")
            && !strcmp(attr->value, "urn:openiec61850:test")) private_index = attr->element;
    }
    if (private_index == openiec61850_scl_element_count) return 6;
    const openiec61850_scl_element *private_node = &openiec61850_scl_elements[private_index];
    bool extension = false;
    const char payload[] = "Keep &amp; preserve";
    for (size_t i = 0; i < openiec61850_scl_element_count; ++i) {
        const openiec61850_scl_element *row = &openiec61850_scl_elements[i];
        if (row->parent != private_index || strcmp(row->name, "note")
            || strcmp(row->ns, "urn:openiec61850:test")) continue;
        if (row->source_start <= private_node->source_start || row->source_end >= private_node->source_end
            || row->source_end > openiec61850_scl_source_size || row->source_end < row->source_start
            || row->source_end - row->source_start < sizeof payload - 1) return 7;
        for (size_t offset = row->source_start; offset <= row->source_end - (sizeof payload - 1); ++offset)
            if (!memcmp(openiec61850_scl_source + offset, payload, sizeof payload - 1)) extension = true;
    }
    if (!extension) return 8;
    FILE *source = fopen(argv[1], "rb");
    if (!source) return 3;
    bool equal = true;
    for (size_t i = 0; i < openiec61850_scl_source_size; ++i)
        if (fgetc(source) != openiec61850_scl_source[i]) { equal = false; break; }
    if (equal) equal = fgetc(source) == EOF && !ferror(source);
    fclose(source);
    return equal ? 0 : 4;
}
"#;

struct Scratch(PathBuf);

const CONSUMER_EXE: &str = if cfg!(windows) {
    "consumer.exe"
} else {
    "consumer"
};

impl Drop for Scratch {
    fn drop(&mut self) {
        for name in ["model.c", "model.rs", CONSUMER_EXE] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

fn run(command: &mut Command, fixture: &std::path::Path) {
    let result = command
        .output()
        .unwrap_or_else(|error| panic!("{command:?}: {error}"));
    assert!(
        result.status.success(),
        "{}: {command:?} returned {}\n{}",
        fixture.display(),
        result.status,
        String::from_utf8_lossy(&result.stderr),
    );
}

#[test]
#[ignore = "requires a C11 compiler (CC or cc) and rustc (RUSTC or rustc)"]
fn generated_consumers_compile_and_recover_the_original_scl() {
    for (path, kind, policy) in fixtures() {
        compile_consumers(
            &path,
            kind,
            policy,
            C_CONSUMER,
            RUST_CONSUMER,
            &[],
            "authored",
        );
    }
}

fn compile_consumers(
    path: &std::path::Path,
    kind: DocumentKind,
    policy: CompatibilityPolicy,
    c_consumer: &str,
    rust_consumer: &str,
    arguments: &[&str],
    suite: &str,
) {
    let directory = env::temp_dir().join(format!(
        "openiec61850-corpus-{suite}-{}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let scratch = Scratch(directory);
    let exe = scratch.0.join(CONSUMER_EXE);
    let cc = env::var_os("CC").unwrap_or_else(|| "cc".into());
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let bytes = fs::read(path).unwrap();
    for (language, compiler, filename, flags, consumer) in [
        (
            Language::C,
            &cc,
            "model.c",
            &["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic"][..],
            c_consumer,
        ),
        (
            Language::Rust,
            &rustc,
            "model.rs",
            &["--edition=2024", "-Dwarnings"][..],
            rust_consumer,
        ),
    ] {
        let mut generated = generate_model_from_scl(
            &bytes,
            kind,
            policy,
            language,
            ModelGeneratorLimits::default(),
            &mut || false,
        )
        .unwrap();
        generated.push_str(consumer);
        let source = scratch.0.join(filename);
        fs::write(&source, generated).unwrap();
        run(
            Command::new(compiler)
                .args(flags)
                .arg(&source)
                .arg("-o")
                .arg(&exe),
            path,
        );
        run(Command::new(&exe).arg(path).args(arguments), path);
    }
}

#[test]
#[ignore = "requires both external CID fixtures, CC and RUSTC"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn external_vendor_cid_consumers_match_source_and_inventory() {
    let abb = PathBuf::from(env::var_os("OPENIEC61850_REF630_CID").unwrap());
    let examples = PathBuf::from(env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let fuhua = examples.join("server_example_deadband/cid_example_deadband.cid");
    let rust = r#"
fn main() {
    let mut args = std::env::args().skip(1);
    assert_eq!(SCL_SOURCE, std::fs::read(args.next().unwrap()).unwrap());
    let tool = args.next().unwrap();
    let header = SCL_ELEMENTS.iter().position(|row| row.name == "Header").unwrap();
    assert!(SCL_ATTRIBUTES.contains(&(header, "", "toolID", tool.as_str())));
    for name in ["DataSet", "FCDA", "ReportControl", "Private"] {
        let expected = args.next().unwrap().parse::<usize>().unwrap();
        assert_eq!(SCL_ELEMENTS.iter().filter(|row| row.name == name).count(), expected);
    }
    let deadband = args.next().unwrap();
    let owner = args.next().unwrap();
    let path = args.next().unwrap();
    assert_eq!(SCL_HEADER_ID, args.next().unwrap());
    assert!(LOGICAL_NODES.iter().any(|r| r.class == "LLN0"));
    assert!(SCL_DECLARATIONS.iter().any(|r| r.kind == "DA" && r.name == "db"));
    assert!(SCL_INITIAL_VALUES.iter().any(|r| r.owner_kind == "LN" && r.owner == owner
        && r.path == path && r.setting_group == 0 && r.lexical == deadband));
}
"#;
    let c = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 11 || strcmp(openiec61850_scl_header_id, argv[10])) return 1;
    bool lln0 = false, db = false;
    for (size_t i = 0; i < openiec61850_logical_node_count; ++i)
        if (!strcmp(openiec61850_logical_nodes[i].ln_class, "LLN0")) lln0 = true;
    for (size_t i = 0; i < openiec61850_scl_declaration_count; ++i)
        if (!strcmp(openiec61850_scl_declarations[i].kind, "DA")
                && !strcmp(openiec61850_scl_declarations[i].name, "db")) db = true;
    if (!lln0 || !db) return 8;
    FILE *source = fopen(argv[1], "rb");
    if (!source) return 2;
    for (size_t i = 0; i < openiec61850_scl_source_size; ++i)
        if (fgetc(source) != openiec61850_scl_source[i]) return 3;
    if (fgetc(source) != EOF || ferror(source) || fclose(source)) return 4;
    const char *names[] = {"DataSet", "FCDA", "ReportControl", "Private"};
    size_t counts[4] = {0};
    bool header = false, initial = false;
    for (size_t i = 0; i < openiec61850_scl_element_count; ++i)
        for (size_t j = 0; j < 4; ++j)
            if (!strcmp(openiec61850_scl_elements[i].name, names[j])) ++counts[j];
    for (size_t j = 0; j < 4; ++j)
        if (counts[j] != strtoul(argv[j + 3], NULL, 10)) return 5;
    for (size_t i = 0; i < openiec61850_scl_attribute_count; ++i) {
        const openiec61850_scl_attribute *a = &openiec61850_scl_attributes[i];
        if (a->element >= openiec61850_scl_element_count) return 6;
        if (!strcmp(openiec61850_scl_elements[a->element].name, "Header")
                && !strcmp(a->name, "toolID") && !strcmp(a->value, argv[2])) header = true;
    }
    for (size_t i = 0; i < openiec61850_scl_initial_value_count; ++i)
        if (!strcmp(openiec61850_scl_initial_values[i].lexical, argv[7])
                && !strcmp(openiec61850_scl_initial_values[i].owner_kind, "LN")
                && !strcmp(openiec61850_scl_initial_values[i].owner, argv[8])
                && !strcmp(openiec61850_scl_initial_values[i].path, argv[9])
                && openiec61850_scl_initial_values[i].setting_group == 0) initial = true;
    return header && initial ? 0 : 7;
}
"#;
    for (path, edition, args) in [
        (
            abb,
            SclEdition::Edition1,
            [
                "ABB PCM600",
                "4",
                "102",
                "4",
                "68",
                "10",
                "ZX0REF630A1/S1/LD0/PWRMMXU1",
                "TotW.db",
                "ELSE CEC",
            ],
        ),
        (
            fuhua,
            SclEdition::Edition2_0,
            [
                "FUHUA Model Designer ICT",
                "1",
                "4",
                "2",
                "0",
                "10000",
                "IED1/AP1/LD1/AnInGGIO1",
                "AnIn1.db",
                "",
            ],
        ),
    ] {
        compile_consumers(
            &path,
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(edition),
            c,
            rust,
            &args,
            "vendor",
        );
    }
}
