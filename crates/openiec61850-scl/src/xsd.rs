//! External, edition-specific IEC XSD validation backend.
//!
//! Standard baselines: IEC 61850-6 SCL code components `1.7`, `2007B`, `2007B4`, and `2007C5`.
//! The schemas remain external under IEC CCv1; validation is delegated to a caller-selected
//! XML Schema processor (tested with libxml2 `xmllint` 2.15.3). Verification: `PROVISIONAL` until
//! the selected package is obtained from IEC or verified against an IEC-published digest. Once its
//! provenance is verified, constraints expressed by that unmodified bundle are `NORMATIVE`.

use std::error::Error;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Supported normative IEC SCL schema bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XsdEdition {
    /// IEC 61850-6 Edition 1 code component.
    Edition1,
    /// IEC 61850-6 Edition 2.0 code component.
    Edition2_0,
    /// IEC 61850-6 Edition 2.1 code component.
    Edition2_1,
    /// IEC 61850-6 Edition 2.2 code component.
    Edition2_2,
}

impl XsdEdition {
    /// Canonical `xs:schema/@version` marker; exact supported releases are listed separately.
    #[must_use]
    pub const fn schema_version(self) -> &'static str {
        match self {
            Self::Edition1 => "1.7",
            Self::Edition2_0 => "2007B",
            Self::Edition2_1 => "2007B4",
            Self::Edition2_2 => "2007C5",
        }
    }
    /// Exact accepted schema-root markers for the selected edition. A known dated Ed.2.0
    /// release is supported without accepting arbitrary prefixes, dates or later editions.
    /// Marker recognition does not establish package publisher identity, hashes or usage rights.
    #[must_use]
    pub const fn supported_schema_versions(self) -> &'static [&'static str] {
        match self {
            Self::Edition1 => &["1.7"],
            Self::Edition2_0 => &["2007B", "2007B.2014-01-22"],
            Self::Edition2_1 => &["2007B4"],
            Self::Edition2_2 => &["2007C5"],
        }
    }
}

/// Resource limits for external XSD validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XsdLimits {
    /// Maximum `SCL.xsd` size inspected during setup.
    pub max_root_schema_size: usize,
    /// Maximum document size passed to the validator.
    pub max_document_size: u64,
    /// Maximum captured diagnostic bytes.
    pub max_diagnostics_size: usize,
    /// Maximum external validator run time in milliseconds.
    pub max_validation_millis: u64,
}

impl Default for XsdLimits {
    fn default() -> Self {
        Self {
            max_root_schema_size: 4 * 1024 * 1024,
            max_document_size: 64 * 1024 * 1024,
            max_diagnostics_size: 1024 * 1024,
            max_validation_millis: 30_000,
        }
    }
}

/// One line-oriented diagnostic emitted by the XSD processor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XsdDiagnostic {
    /// One-based source line when recognized in processor output.
    pub line: Option<usize>,
    /// Original diagnostic line.
    pub message: String,
}

/// External XSD backend failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XsdError {
    /// File/process I/O failed.
    Io {
        /// Failed operation.
        operation: &'static str,
        /// Platform error text.
        message: String,
    },
    /// Root schema exceeds its configured inspection limit.
    RootSchemaLimit(usize),
    /// Document exceeds its configured validation limit.
    DocumentLimit(u64),
    /// `SCL.xsd` does not declare the expected edition marker.
    WrongSchemaVersion {
        /// Required marker.
        expected: &'static str,
    },
    /// Validator diagnostics exceeded their configured capture limit.
    DiagnosticsLimit(usize),
    /// The external validator did not finish before its deadline.
    ValidationTimeout(u64),
    /// The document is not valid according to the selected bundle.
    InvalidDocument(Vec<XsdDiagnostic>),
    /// The external validator failed to complete schema validation.
    ValidatorFailure {
        /// Process exit code, if available.
        code: Option<i32>,
        /// Bounded diagnostics from the validator.
        diagnostics: Vec<XsdDiagnostic>,
    },
}

impl fmt::Display for XsdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, message } => {
                write!(formatter, "XSD {operation} failed: {message}")
            }
            Self::RootSchemaLimit(limit) => write!(formatter, "root XSD exceeds limit {limit}"),
            Self::DocumentLimit(limit) => {
                write!(formatter, "SCL document exceeds XSD limit {limit}")
            }
            Self::WrongSchemaVersion { expected } => {
                write!(formatter, "SCL.xsd is not schema version {expected}")
            }
            Self::DiagnosticsLimit(limit) => {
                write!(formatter, "XSD diagnostics exceed limit {limit}")
            }
            Self::ValidationTimeout(milliseconds) => {
                write!(formatter, "XSD validation exceeded {milliseconds} ms")
            }
            Self::InvalidDocument(diagnostics) => {
                write!(
                    formatter,
                    "SCL failed XSD validation ({} diagnostics)",
                    diagnostics.len()
                )
            }
            Self::ValidatorFailure { code, diagnostics } => {
                write!(
                    formatter,
                    "XSD validator failed (exit {code:?}, {} diagnostics)",
                    diagnostics.len()
                )
            }
        }
    }
}

impl Error for XsdError {}

fn io(operation: &'static str, error: impl fmt::Display) -> XsdError {
    XsdError::Io {
        operation,
        message: error.to_string(),
    }
}

fn has_version(schema: &str, version: &str) -> bool {
    use crate::namespace::{NamespaceEvent, NamespaceReader};

    let Ok(reader) = NamespaceReader::new(schema.as_bytes()) else {
        return false;
    };
    for event in reader {
        match event {
            Ok(NamespaceEvent::Text(text)) if crate::lexical::is_xml_whitespace(text) => {}
            Ok(
                NamespaceEvent::StartElement { name, attributes }
                | NamespaceEvent::EmptyElement { name, attributes },
            ) => {
                return name.namespace_uri == Some("http://www.w3.org/2001/XMLSchema")
                    && name.local_name == "schema"
                    && attributes.iter().any(|attribute| {
                        attribute.name.namespace_uri.is_none()
                            && attribute.name.local_name == "version"
                            && attribute.value == version
                    });
            }
            _ => return false,
        }
    }
    false
}

fn diagnostics(bytes: &[u8]) -> Vec<XsdDiagnostic> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.ends_with(" validates"))
        .map(|message| {
            let line = message
                .find(": element ")
                .and_then(|end| message[..end].rsplit_once(':'))
                .and_then(|(_, line)| line.parse().ok());
            XsdDiagnostic {
                line,
                message: message.to_owned(),
            }
        })
        .collect()
}

/// Configured external validator for one immutable IEC schema bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XsdValidator {
    executable: PathBuf,
    schema: PathBuf,
    edition: XsdEdition,
    limits: XsdLimits,
}

impl XsdValidator {
    /// Checks an external schema bundle and creates a validator.
    ///
    /// `bundle` must contain its normative root `SCL.xsd` and all relative includes. No schema is
    /// copied into the project or generated output.
    ///
    /// # Errors
    ///
    /// Returns [`XsdError`] for inaccessible/oversized schemas or a mismatched version marker.
    pub fn new(
        executable: impl Into<PathBuf>,
        bundle: impl AsRef<Path>,
        edition: XsdEdition,
        limits: XsdLimits,
    ) -> Result<Self, XsdError> {
        let schema = bundle.as_ref().join("SCL.xsd");
        let file = fs::File::open(&schema).map_err(|error| io("schema open", error))?;
        let metadata = file
            .metadata()
            .map_err(|error| io("schema metadata", error))?;
        let size_limit = u64::try_from(limits.max_root_schema_size).unwrap_or(u64::MAX);
        if metadata.len() > size_limit {
            return Err(XsdError::RootSchemaLimit(limits.max_root_schema_size));
        }
        let mut schema_bytes = Vec::new();
        file.take(size_limit.saturating_add(1))
            .read_to_end(&mut schema_bytes)
            .map_err(|error| io("schema read", error))?;
        if schema_bytes.len() > limits.max_root_schema_size {
            return Err(XsdError::RootSchemaLimit(limits.max_root_schema_size));
        }
        let schema_text =
            core::str::from_utf8(&schema_bytes).map_err(|error| io("schema read", error))?;
        if !edition
            .supported_schema_versions()
            .iter()
            .any(|marker| has_version(schema_text, marker))
        {
            return Err(XsdError::WrongSchemaVersion {
                expected: edition.schema_version(),
            });
        }
        Ok(Self {
            executable: executable.into(),
            schema,
            edition,
            limits,
        })
    }

    /// Returns the configured IEC schema edition.
    #[must_use]
    pub const fn edition(&self) -> XsdEdition {
        self.edition
    }

    /// Validates one SCL file against the complete selected IEC XSD bundle.
    ///
    /// The executable must follow xmllint's command-line and exit-code conventions.
    /// The process is launched directly with network access and XML catalogs disabled.
    /// A successful return means the external processor accepted the document.
    ///
    /// # Errors
    ///
    /// Returns [`XsdError`] for invalid SCL, process failures, or exceeded resource limits.
    pub fn validate_file(&self, document: impl AsRef<Path>) -> Result<(), XsdError> {
        let document = document.as_ref();
        let metadata = fs::metadata(document).map_err(|error| io("document metadata", error))?;
        if metadata.len() > self.limits.max_document_size {
            return Err(XsdError::DocumentLimit(self.limits.max_document_size));
        }
        let mut child = Command::new(&self.executable)
            .env_remove("XML_CATALOG_FILES")
            .env_remove("SGML_CATALOG_FILES")
            .arg("--noout")
            .arg("--nonet")
            .arg("--nocatalogs")
            .arg("--schema")
            .arg(&self.schema)
            .arg(document)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| io("validator start", error))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| io("diagnostic capture", "missing stderr pipe"))?;
        let capture_limit = self.limits.max_diagnostics_size.saturating_add(1);
        let reader = thread::spawn(move || {
            let mut captured = Vec::new();
            stderr
                .take(u64::try_from(capture_limit).unwrap_or(u64::MAX))
                .read_to_end(&mut captured)
                .map(|_| captured)
        });
        let started = Instant::now();
        let timeout = Duration::from_millis(self.limits.max_validation_millis);
        let status = loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|error| io("validator wait", error))?
            {
                break status;
            }
            if started.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(XsdError::ValidationTimeout(
                    self.limits.max_validation_millis,
                ));
            }
            thread::sleep(Duration::from_millis(2));
        };
        let captured = reader
            .join()
            .map_err(|_| io("diagnostic capture", "reader thread panicked"))?
            .map_err(|error| io("diagnostic read", error))?;
        if captured.len() > self.limits.max_diagnostics_size {
            return Err(XsdError::DiagnosticsLimit(self.limits.max_diagnostics_size));
        }
        if status.success() {
            Ok(())
        } else {
            let mut parsed = diagnostics(&captured);
            if parsed.is_empty() {
                parsed.push(XsdDiagnostic {
                    line: None,
                    message: format!("validator exited with {status}"),
                });
            }
            let code = status.code();
            // xmllint uses 3 for document validation errors and 5 for schema compilation.
            Err(if code == Some(3) {
                XsdError::InvalidDocument(parsed)
            } else {
                XsdError::ValidatorFailure {
                    code,
                    diagnostics: parsed,
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_exact_schema_markers() {
        assert_eq!(XsdEdition::Edition1.schema_version(), "1.7");
        assert_eq!(XsdEdition::Edition2_0.schema_version(), "2007B");
        assert_eq!(XsdEdition::Edition2_1.schema_version(), "2007B4");
        assert_eq!(XsdEdition::Edition2_2.schema_version(), "2007C5");
        assert!(has_version(
            "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' version='2007C5'/>",
            "2007C5"
        ));
        assert!(!has_version("<xs:schema version='2007B4'>", "2007C5"));
    }

    #[test]
    fn schema_version_comes_only_from_the_namespaced_root() {
        let valid = "<?xml version='1.0'?> <!-- version='wrong' -->\n\
            <schema xmlns='http://www.w3.org/2001/XMLSchema' version = '2007C5'/>";
        assert!(has_version(valid, "2007C5"));
        assert!(!has_version(&format!("\u{a0}{valid}"), "2007C5"));
        for schema in [
            "<!-- version='2007C5' --><schema xmlns='http://www.w3.org/2001/XMLSchema' version='2007B4'/>",
            "<schema xmlns='http://www.w3.org/2001/XMLSchema' version='2007B4'><child version='2007C5'/></schema>",
            "<schema xmlns='urn:wrong' version='2007C5'/>",
            "<other xmlns='http://www.w3.org/2001/XMLSchema' version='2007C5'/>",
            "<xs:schema version='2007C5'/>",
            "<schema xmlns='http://www.w3.org/2001/XMLSchema' xmlns:a='urn:other' a:version='2007C5'/>",
            "<schema xmlns='http://www.w3.org/2001/XMLSchema' version='2007C5' version='2007C5'/>",
        ] {
            assert!(!has_version(schema, "2007C5"), "{schema}");
        }
    }

    #[test]
    fn dated_edition_two_release_is_recognized_without_cross_edition_or_namespace_guessing() {
        let root =
            std::env::temp_dir().join(format!("openiec61850-xsd-release-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let schema = root.join("SCL.xsd");
        for (text, accepted) in [
            (
                "<schema xmlns='http://www.w3.org/2001/XMLSchema' version='2007B'/>",
                true,
            ),
            (
                "<schema xmlns='http://www.w3.org/2001/XMLSchema' version='2007B.2014-01-22'/>",
                true,
            ),
            (
                "<schema xmlns='http://www.w3.org/2001/XMLSchema' version='2007B4'/>",
                false,
            ),
            (
                "<schema xmlns='http://www.w3.org/2001/XMLSchema' version='2007B.2025-01-01'/>",
                false,
            ),
            (
                "<schema xmlns='http://www.w3.org/2001/XMLSchema' version='3.0'/>",
                false,
            ),
            (
                "<schema xmlns='urn:wrong' version='2007B.2014-01-22'/>",
                false,
            ),
            (
                "<!-- version='2007B.2014-01-22' --><schema xmlns='http://www.w3.org/2001/XMLSchema' version='2007C5'/>",
                false,
            ),
        ] {
            fs::write(&schema, text).unwrap();
            let result = XsdValidator::new(
                "not-invoked",
                &root,
                XsdEdition::Edition2_0,
                XsdLimits::default(),
            );
            assert_eq!(result.is_ok(), accepted, "{text}");
            if !accepted {
                assert!(matches!(result, Err(XsdError::WrongSchemaVersion { .. })));
            }
        }
        fs::remove_file(schema).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn parses_libxml_line_diagnostics() {
        let parsed = diagnostics(
            b"file.scd:17: element IED: Schemas validity error : Element 'IED': missing name\n",
        );
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].line, Some(17));
        assert!(parsed[0].message.contains("missing name"));
    }
}
