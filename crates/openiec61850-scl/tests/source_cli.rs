//! Source-aware CLI error and atomic publication regression on an original local fixture.
#![cfg(feature = "std")]

#[test]
fn generators_reject_malformed_and_oversized_input_before_publication() {
    generator_boundaries(include_bytes!("fixtures/v1/ed2_1.cid"), "2.1", "authored");
}

#[test]
#[ignore = "requires OPENIEC61850_REF630_CID and OPENIEC61850_UPSTREAM_EXAMPLES"]
fn vendor_cid_generator_boundaries() {
    use std::{env, fs, path::PathBuf};
    let abb = PathBuf::from(env::var_os("OPENIEC61850_REF630_CID").unwrap());
    let examples = PathBuf::from(env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let fuhua = examples.join("server_example_deadband/cid_example_deadband.cid");
    for (path, edition, suite) in [(abb, "1", "abb"), (fuhua, "2.0", "fuhua")] {
        generator_boundaries(&fs::read(path).unwrap(), edition, suite);
    }
}

fn generator_boundaries(fixture: &[u8], edition: &str, suite: &str) {
    use std::{fs, process::Command};

    let root = std::env::temp_dir().join(format!(
        "openiec61850-scl-input-{suite}-{}",
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    let input = root.join("input.cid");
    let output = root.join("existing");
    let limit = fixture.len().to_string();
    fs::write(&output, b"existing artifact").unwrap();

    for language in ["rust", "c"] {
        let run =
            |limit: &str, output_limit: Option<usize>, destination: Option<&std::path::Path>| {
                let mut command = Command::new(env!("CARGO_BIN_EXE_scl-tool"));
                command.args([language, "--input"]).arg(&input).args([
                    "--edition",
                    edition,
                    "--max-input-bytes",
                    limit,
                ]);
                if let Some(size) = output_limit {
                    command.arg("--max-output-bytes").arg(size.to_string());
                }
                if let Some(destination) = destination {
                    command.arg("--output").arg(destination);
                }
                command.output().unwrap()
            };
        fs::write(&input, fixture).unwrap();
        let result = run(&limit, None, None);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let size = result.stdout.len();
        assert!(size > 0);
        let exact = run(&limit, Some(size), Some(&output));
        assert!(
            exact.status.success(),
            "{}",
            String::from_utf8_lossy(&exact.stderr)
        );
        assert_eq!(exact.stdout, [] as [u8; 0]);
        assert_eq!(fs::read(&output).unwrap(), result.stdout);
        fs::write(&output, b"existing artifact").unwrap();
        for destination in [None, Some(output.as_path())] {
            let rejected = run(&limit, Some(size - 1), destination);
            assert!(!rejected.status.success());
            assert_eq!(rejected.stdout, [] as [u8; 0]);
            let diagnostic = String::from_utf8(rejected.stderr).unwrap();
            assert!(
                diagnostic.contains(&format!("generated source exceeds limit {}", size - 1)),
                "{diagnostic}"
            );
            assert_eq!(fs::read(&output).unwrap(), b"existing artifact");
        }

        let too_small = (fixture.len() - 1).to_string();
        for destination in [None, Some(output.as_path())] {
            let result = run(&too_small, None, destination);
            let error = String::from_utf8(result.stderr).unwrap();
            assert!(!result.status.success());
            assert_eq!(result.stdout, [] as [u8; 0]);
            assert!(
                error.contains(&format!(
                    "{}: input size limit exceeded ({too_small} bytes)",
                    input.display()
                )),
                "{error}"
            );
        }

        // Truncate the root closing tag after all model data has been read.
        let closing = fixture
            .windows(b"</SCL>".len())
            .rposition(|w| w == b"</SCL>")
            .unwrap();
        fs::write(&input, &fixture[..closing + b"</SC".len()]).unwrap();
        for destination in [None, Some(output.as_path())] {
            let result = run(&limit, None, destination);
            assert!(!result.status.success());
            assert_eq!(result.stdout, [] as [u8; 0]);
            let error = String::from_utf8(result.stderr).unwrap();
            assert!(error.contains(&format!("{}:", input.display())), "{error}");
        }
        assert_eq!(fs::read(&output).unwrap(), b"existing artifact");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    }

    fs::remove_file(input).unwrap();
    fs::remove_file(output).unwrap();
    fs::remove_dir(root).unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One CLI fixture verifies locations and atomic output across commands"
)]
fn cli_reports_source_location_and_preserves_existing_output_on_error() {
    let root = std::env::temp_dir().join(format!("openiec61850-scl-source-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let input = root.join("invalid.cid");
    let output = root.join("generated.rs");
    let fixture =
        include_str!("fixtures/v1/ed2_1.cid").replace(r#"bType="BOOLEAN""#, r#"bType="BROKEN""#);
    std::fs::write(&input, fixture.as_bytes()).unwrap();
    std::fs::write(&output, b"existing artifact").unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_scl-tool"))
        .args(["rust", "--input"])
        .arg(&input)
        .args(["--edition", "2.1", "--output"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let error = String::from_utf8(result.stderr).unwrap();
    let offset = fixture.find("BROKEN").unwrap();
    let location = openiec61850_scl::SourceSpan {
        start: offset,
        end: offset + 6,
    }
    .locate(&fixture)
    .unwrap();
    assert!(
        error.contains(&format!(
            "{}:{}:{}",
            input.display(),
            location.start.line,
            location.start.scalar_column
        )),
        "{error}"
    );
    assert!(
        error.contains("UTF-16 column") && error.contains("BROKEN"),
        "{error}"
    );
    assert_eq!(std::fs::read(&output).unwrap(), b"existing artifact");
    std::fs::write(&input, include_bytes!("fixtures/v1/ed2_1.cid")).unwrap();
    let validation_error = std::process::Command::new(env!("CARGO_BIN_EXE_scl-tool"))
        .args(["rust", "--input"])
        .arg(&input)
        .args([
            "--edition",
            "2.1",
            "--max-output-bytes",
            "8",
            "--xsd-bundle",
        ])
        .arg(&root)
        .args(["--output"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(!validation_error.status.success());
    assert_eq!(validation_error.stdout.len(), 0);
    let diagnostic = String::from_utf8(validation_error.stderr).unwrap();
    assert!(
        diagnostic.contains("--xsd-bundle and --xmllint must be provided together"),
        "{diagnostic}"
    );
    assert_eq!(std::fs::read(&output).unwrap(), b"existing artifact");
    for action in ["rust", "c", "manifest", "validate", "roundtrip"] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_scl-tool"))
            .args([action, "--input"])
            .arg(&input)
            .args(["--edition", "2.1", "--output"])
            .arg(root.join(".").join("invalid.cid"))
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert_eq!(result.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8(result.stderr)
                .unwrap()
                .contains("output must differ")
        );
        assert_eq!(
            std::fs::read(&input).unwrap(),
            include_bytes!("fixtures/v1/ed2_1.cid")
        );
    }
    for language in ["rust", "c"] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_scl-tool"))
            .args([language, "--input"])
            .arg(&input)
            .args(["--edition", "2.1", "--max-output-bytes", "8", "--output"])
            .arg(&output)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert_eq!(result.stdout, [] as [u8; 0]);
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(
            error.contains("generated source exceeds limit 8"),
            "{error}"
        );
        assert_eq!(std::fs::read(&output).unwrap(), b"existing artifact");
    }
    let fixture = include_str!("fixtures/v1/ed2_1.cid").replace(
        "</LN0>",
        "<DOI name=\"Mod\"><DAI name=\"stVal\"><Val>true</Val></DAI></DOI></LN0>",
    );
    std::fs::write(&input, &fixture).unwrap();
    for (language, node_row, type_row, value_row) in [
        (
            "rust",
            "LogicalNode { ied: \"TestIED\"",
            "kind: \"DOType\", owner: \"\"",
            "owner_kind: \"LN\"",
        ),
        (
            "c",
            "{ \"TestIED\", \"LD0\", \"\", \"LLN0\",",
            "{ \"DOType\", \"\",",
            "{ \"LN\", \"TestIED/AP1/LD0/LLN0\", \"Mod.stVal\",",
        ),
    ] {
        let command = || {
            let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_scl-tool"));
            command
                .args([language, "--input"])
                .arg(&input)
                .args(["--edition", "2.1"]);
            command
        };
        let complete = command().output().unwrap();
        assert!(complete.status.success(), "{:?}", complete.stderr);
        let generated = String::from_utf8(complete.stdout).unwrap();
        for (row, tag) in [
            (node_row, "<LN0 "),
            (type_row, "<DOType "),
            (value_row, "<Val>true"),
        ] {
            let row_start = generated[..generated.find(row).unwrap()]
                .rfind('\n')
                .unwrap()
                + 1;
            let result = command()
                .args(["--max-output-bytes", &row_start.to_string(), "--output"])
                .arg(&output)
                .output()
                .unwrap();
            let start = fixture.find(tag).unwrap();
            let location = openiec61850_scl::SourceSpan { start, end: start }
                .locate(&fixture)
                .unwrap();
            let diagnostic = String::from_utf8(result.stderr).unwrap();
            assert!(!result.status.success());
            assert_eq!(result.stdout.len(), 0);
            assert!(
                diagnostic.contains(&format!(
                    "{}:{}:{}",
                    input.display(),
                    location.start.line,
                    location.start.scalar_column
                )),
                "{diagnostic}"
            );
            assert_eq!(std::fs::read(&output).unwrap(), b"existing artifact");
        }
    }
    std::fs::remove_file(input).unwrap();
    std::fs::remove_file(output).unwrap();
    std::fs::remove_dir(root).unwrap();
}
