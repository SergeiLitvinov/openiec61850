//! Explicit SCL engineering CLI; no downloads, hidden validation or generated archives.
use openiec61850_scl::{
    build_support::publish_file,
    generator::{GeneratorLimits, Language, ModelGeneratorLimits, PreparedModelSource},
    model::DocumentKind,
    namespace::{NamespaceEvent, NamespaceReader},
    version::{CompatibilityPolicy, SclEdition},
    xsd::{XsdEdition, XsdError, XsdLimits, XsdValidator},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt::Write as _,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
struct LocatedError {
    path: PathBuf,
    span: openiec61850_scl::SourceSpan,
    location: Option<openiec61850_scl::SourceRange>,
    cause: Box<dyn Error>,
}
impl std::fmt::Debug for LocatedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}
impl std::fmt::Display for LocatedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(location) = self.location {
            write!(
                formatter,
                "{}:{}:{} (UTF-16 column {}, bytes {}..{}): {}",
                self.path.display(),
                location.start.line,
                location.start.scalar_column,
                location.start.utf16_column,
                self.span.start,
                self.span.end,
                self.cause
            )
        } else {
            write!(
                formatter,
                "{} (bytes {}..{}): {}",
                self.path.display(),
                self.span.start,
                self.span.end,
                self.cause
            )
        }
    }
}
impl Error for LocatedError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.cause.as_ref())
    }
}
fn located(
    path: &Path,
    bytes: &[u8],
    span: openiec61850_scl::SourceSpan,
    cause: impl Error + 'static,
) -> Box<dyn Error> {
    Box::new(LocatedError {
        path: path.to_owned(),
        span,
        location: std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| span.locate(text)),
        cause: Box::new(cause),
    })
}
fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(path)?
        .take(u64::try_from(maximum)?.saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() > maximum {
        return Err(format!(
            "{}: input size limit exceeded ({maximum} bytes)",
            path.display()
        )
        .into());
    }
    Ok(data)
}
fn digest(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}
fn bundle_files(root: &Path) -> Result<Vec<(String, String)>> {
    let root = root.canonicalize()?;
    let mut pending = vec![root.clone()];
    let mut files = Vec::new();
    let mut total = 0usize;
    let mut visited = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            visited += 1;
            if visited > 4096 {
                return Err("schema bundle entry limit".into());
            }
            let path = entry.path();
            if entry.file_type()?.is_symlink() {
                return Err("schema bundle links are not permitted".into());
            }
            let canonical = path.canonicalize()?;
            if !canonical.starts_with(&root) {
                return Err("schema bundle escapes its root".into());
            }
            if canonical.is_dir() {
                pending.push(canonical);
                continue;
            }
            if !canonical
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("xsd"))
            {
                continue;
            }
            let bytes = read(&canonical, 4 * 1024 * 1024)?;
            total = total
                .checked_add(bytes.len())
                .ok_or("bundle byte overflow")?;
            if total > 64 * 1024 * 1024 || files.len() >= 256 {
                return Err("schema bundle quota".into());
            }
            check_schema_references(&root, &canonical, &bytes)?;
            files.push((
                canonical
                    .strip_prefix(&root)?
                    .to_string_lossy()
                    .replace(char::from(92), "/"),
                digest(&bytes),
            ));
        }
    }
    files.sort();
    Ok(files)
}

fn check_schema_references(root: &Path, schema: &Path, bytes: &[u8]) -> Result<()> {
    let mut reader = NamespaceReader::new(bytes)?;
    while let Some(event) = reader.next_event()? {
        let (NamespaceEvent::StartElement { name, attributes }
        | NamespaceEvent::EmptyElement { name, attributes }) = event
        else {
            continue;
        };
        if attributes.iter().any(|attribute| {
            attribute.name.prefix == Some("xml") && attribute.name.local_name == "base"
        }) {
            return Err("xml:base is not permitted in schema bundles".into());
        }
        if name.namespace_uri != Some("http://www.w3.org/2001/XMLSchema")
            || !matches!(
                name.local_name,
                "include" | "import" | "redefine" | "override"
            )
        {
            continue;
        }
        let Some(location) = attributes.iter().find(|attribute| {
            attribute.name.namespace_uri.is_none() && attribute.name.local_name == "schemaLocation"
        }) else {
            continue;
        };
        let location = location.value;
        let path = Path::new(location);
        if location.starts_with('/')
            || !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("xsd"))
            || !location
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"./_-".contains(&byte))
        {
            return Err(format!("schema reference must be a relative XSD path: {location}").into());
        }
        let mut relative = schema.strip_prefix(root)?.to_path_buf();
        relative.pop();
        for component in path.components() {
            match component {
                std::path::Component::Normal(name) => relative.push(name),
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir if relative.pop() => {}
                _ => return Err(format!("schema reference escapes bundle: {location}").into()),
            }
        }
    }
    Ok(())
}
fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    publish_file(path, bytes, &mut || false)?;
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "single CLI transaction validates all inputs before publishing output"
)]
fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    let log_safe = args.next_if(|arg| arg == "--log-safe").is_some();
    let args = args
        .map(|arg| arg.into_string().map_err(|_| "non-Unicode argument".into()))
        .collect::<Result<Vec<_>>>();
    match args.and_then(|args| run(args.into_iter(), log_safe)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) if log_safe => {
            eprintln!("SCL operation failed");
            std::process::ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("Error: {error}");
            if let Some(
                XsdError::InvalidDocument(diagnostics)
                | XsdError::ValidatorFailure { diagnostics, .. },
            ) = error.downcast_ref::<XsdError>()
            {
                for diagnostic in diagnostics {
                    eprintln!("{}", diagnostic.message);
                }
            }
            std::process::ExitCode::FAILURE
        }
    }
}

fn parse_options(mut args: impl Iterator<Item = String>) -> Result<BTreeMap<String, String>> {
    let mut options = BTreeMap::new();
    while let Some(key) = args.next() {
        if ![
            "--input",
            "--edition",
            "--kind",
            "--output",
            "--max-input-bytes",
            "--max-output-bytes",
            "--xsd-bundle",
            "--xmllint",
        ]
        .contains(&key.as_str())
        {
            return Err(format!("unknown option {key}").into());
        }
        let value = args.next().ok_or("option needs a value")?;
        if options.insert(key, value).is_some() {
            return Err("duplicate option".into());
        }
    }
    Ok(options)
}

fn validate_schemas(
    options: &BTreeMap<String, String>,
    edition: SclEdition,
    input: &Path,
    bytes: &[u8],
    input_limit: usize,
) -> Result<Vec<(String, String)>> {
    let mut schemas = Vec::new();
    match (options.get("--xsd-bundle"), options.get("--xmllint")) {
        (Some(bundle), Some(executable)) => {
            let xsd_edition = match edition {
                SclEdition::Edition1 => XsdEdition::Edition1,
                SclEdition::Edition2_0 => XsdEdition::Edition2_0,
                SclEdition::Edition2_1 => XsdEdition::Edition2_1,
                SclEdition::Edition2_2 => XsdEdition::Edition2_2,
            };
            schemas = bundle_files(Path::new(bundle))?;
            let limits = XsdLimits {
                max_document_size: u64::try_from(input_limit)?,
                ..XsdLimits::default()
            };
            XsdValidator::new(executable, bundle, xsd_edition, limits)?.validate_file(input)?;
            if schemas != bundle_files(Path::new(bundle))? || bytes != read(input, input_limit)? {
                return Err("input or schema bundle changed during validation".into());
            }
        }
        (None, None) => {}
        _ => return Err("--xsd-bundle and --xmllint must be provided together".into()),
    }
    Ok(schemas)
}

fn emit_output(
    action: &str,
    kind: DocumentKind,
    edition: SclEdition,
    bytes: &[u8],
    prepared: &PreparedModelSource,
    schemas: Vec<(String, String)>,
    locate_generation_error: impl FnOnce(openiec61850_scl::generator::GeneratorError) -> Box<dyn Error>,
) -> Result<Vec<u8>> {
    let output = match action {
        "validate" => format!(
            "SCL semantic profile accepted: {:?}, {:?}, {} nodes; XSD={}\n",
            kind,
            edition,
            prepared.element_count(),
            !schemas.is_empty()
        )
        .into_bytes(),
        "rust" | "c" => prepared
            .emit(
                if action == "rust" {
                    Language::Rust
                } else {
                    Language::C
                },
                &mut || false,
            )
            .map_err(locate_generation_error)?
            .into_bytes(),
        "manifest" => {
            let mut output = format!(
                "format=openiec61850-scl-manifest-v1\nedition={edition:?}\nkind={kind:?}\ninput_sha256={}\nsemantic_profile=provisional\nxsd_validated={}\n",
                digest(bytes),
                !schemas.is_empty()
            );
            for (name, hash) in schemas {
                writeln!(output, "xsd_sha256={hash} {name}")?;
            }
            output.into_bytes()
        }
        _ => unreachable!(),
    };
    Ok(output)
}

fn output_limits(action: &str, limit: Option<&String>) -> Result<GeneratorLimits> {
    Ok(if let Some(limit) = limit {
        if !matches!(action, "rust" | "c") {
            return Err("--max-output-bytes requires rust or c generation".into());
        }
        let max_output_size = limit
            .parse::<usize>()
            .ok()
            .filter(|limit| *limit > 0)
            .ok_or("--max-output-bytes requires a positive byte count")?;
        GeneratorLimits { max_output_size }
    } else {
        GeneratorLimits::default()
    })
}

fn run(mut args: impl Iterator<Item = String>, log_safe: bool) -> Result<()> {
    let action = args
        .next()
        .ok_or("expected validate|rust|c|roundtrip|manifest; use --help")?;
    if action == "--help" {
        println!(
            "scl-tool [--log-safe] validate|rust|c|roundtrip|manifest --input FILE --edition 1|2.0|2.1|2.2 [--kind icd|cid|scd|iid|sed] [--output FILE] [--max-input-bytes N] [--max-output-bytes N (rust/c only)] [--xsd-bundle DIR --xmllint EXE]"
        );
        println!(
            "Validation is explicit. Without --xsd-bundle only the implemented semantic profile is checked."
        );
        return Ok(());
    }
    if !["validate", "rust", "c", "roundtrip", "manifest"].contains(&action.as_str()) {
        return Err("unknown action".into());
    }
    let options = parse_options(args)?;
    if log_safe && action != "validate" && !options.contains_key("--output") {
        return Err("log-safe exports require --output".into());
    }
    let generator_limits = output_limits(&action, options.get("--max-output-bytes"))?;
    let input = PathBuf::from(options.get("--input").ok_or("--input required")?);
    if let Some(output) = options.get("--output")
        && Path::new(output).canonicalize().ok().as_ref() == Some(&input.canonicalize()?)
    {
        return Err("output must differ from the SCL input file".into());
    }
    let edition = match options.get("--edition").map(String::as_str) {
        Some("1") => SclEdition::Edition1,
        Some("2.0") => SclEdition::Edition2_0,
        Some("2.1") => SclEdition::Edition2_1,
        Some("2.2") => SclEdition::Edition2_2,
        _ => return Err("explicit supported --edition required".into()),
    };
    let kind = options
        .get("--kind")
        .map(String::as_str)
        .or_else(|| input.extension().and_then(|s| s.to_str()))
        .and_then(DocumentKind::from_extension)
        .ok_or("explicit supported document kind required")?;
    let default_input_limit = openiec61850_scl::XmlLimits::default().max_document_size;
    let input_limit = match options.get("--max-input-bytes") {
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|size| (1..=default_input_limit).contains(size))
            .ok_or_else(|| {
                format!("--max-input-bytes requires a byte count in 1..={default_input_limit}")
            })?,
        None => default_input_limit,
    };
    let bytes = read(&input, input_limit)?;
    let policy = CompatibilityPolicy::Exact(edition);
    let locate_generation_error =
        |error: openiec61850_scl::generator::GeneratorError| -> Box<dyn Error> {
            if let Some(span) = error.source_span() {
                located(&input, &bytes, span, error)
            } else {
                format!("{}: {error}", input.display()).into()
            }
        };
    let prepared = PreparedModelSource::prepare(
        &bytes,
        kind,
        policy,
        ModelGeneratorLimits {
            output: generator_limits,
            ..ModelGeneratorLimits::default()
        },
        &mut || false,
    )
    .map_err(locate_generation_error)?;
    let schemas = validate_schemas(&options, edition, &input, &bytes, input_limit)?;
    let output = if action == "roundtrip" {
        bytes
    } else {
        emit_output(
            &action,
            kind,
            edition,
            &bytes,
            &prepared,
            schemas,
            locate_generation_error,
        )?
    };
    if let Some(path) = options.get("--output") {
        save(Path::new(path), &output)?;
    } else {
        use std::io::Write;
        std::io::stdout().lock().write_all(&output)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_temporary_file_does_not_block_publication() {
        let root = std::env::temp_dir().join(format!("scl-tool-save-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let output = root.join("model.rs");
        let stale = root.join(format!("model.rs.{}.0.part", std::process::id()));
        fs::write(&output, b"previous output").unwrap();
        fs::write(&stale, b"interrupted output").unwrap();
        save(&output, b"complete output").unwrap();
        assert_eq!(fs::read(&output).unwrap(), b"complete output");
        assert_eq!(fs::read(&stale).unwrap(), b"interrupted output");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        fs::remove_file(output).unwrap();
        fs::remove_file(stale).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
