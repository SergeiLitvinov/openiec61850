//! Deterministic static C and Rust source generation from an owned SCL runtime model.
//!
//! Standard baseline: IEC 61850-6:2009, Edition 2.0 hierarchy implemented by [`crate::runtime`].
//! Normative `2007B4` and `2007C5` XSD bundles are acquired; later-edition output remains
//! `PROVISIONAL` pending complete constraint implementation.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::string::ToString;
#[cfg(test)]
use alloc::vec;
#[cfg(test)]
use alloc::vec::Vec;
mod declarations;
use core::error::Error;
use core::fmt;
use core::fmt::Write as _;
pub use declarations::{generate_model, generate_model_cancellable};

use crate::SourceSpan;
use crate::engineering::{EngineeringDocument, EngineeringError, EngineeringLimits};
use crate::instance_model::{self, InstanceError, InstanceLimits};
use crate::model::DocumentKind;
use crate::runtime::{
    LogicalNodeKind, RuntimeError, RuntimeLimits, RuntimeLogicalNode, RuntimeModel,
};
use crate::type_model::TypeModelLimits;
use crate::version::CompatibilityPolicy;

/// Target language for static model generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Language {
    /// Freestanding C11-compatible source.
    C,
    /// Dependency-free Rust source.
    Rust,
}

/// Static-generator resource limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneratorLimits {
    /// Maximum generated UTF-8 source size.
    pub max_output_size: usize,
}

impl Default for GeneratorLimits {
    fn default() -> Self {
        Self {
            max_output_size: 64 * 1024 * 1024,
        }
    }
}

/// Resource limits for every stage of complete source-backed model generation.
#[derive(Clone, Copy, Debug, Default)]
pub struct ModelGeneratorLimits {
    /// Source and engineering graph bounds.
    pub engineering: EngineeringLimits,
    /// Runtime hierarchy bounds.
    pub runtime: RuntimeLimits,
    /// Template graph bounds.
    pub types: TypeModelLimits,
    /// Instance override bounds.
    pub instances: InstanceLimits,
    /// Generated source bound.
    pub output: GeneratorLimits,
}

/// Static source-generation failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GeneratorError {
    /// SCL runtime generation failed.
    Runtime(RuntimeError),
    /// The original engineering document could not be constructed.
    Engineering(Box<EngineeringError>),
    /// The type graph or checked instance model could not be constructed.
    Instance(Box<InstanceError>),
    /// Emission was cancelled, with an original XML span when available.
    Cancelled(Option<SourceSpan>),
    /// Generated output would exceed the configured limit.
    OutputLimit(usize),
    /// Output quota exhausted while emitting an identifiable original XML range.
    OutputLimitAt {
        /// Configured maximum output size in bytes.
        limit: usize,
        /// Original source associated with the generated row or bytes.
        span: SourceSpan,
    },
    /// Formatting into a String failed.
    Formatting,
}

impl fmt::Display for GeneratorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(error) => error.fmt(formatter),
            Self::Engineering(error) => error.fmt(formatter),
            Self::Instance(error) => error.fmt(formatter),
            Self::Cancelled(Some(span)) => write!(
                formatter,
                "source generation cancelled at bytes {}..{}",
                span.start, span.end
            ),
            Self::Cancelled(None) => formatter.write_str("source generation cancelled"),
            Self::OutputLimit(limit) | Self::OutputLimitAt { limit, .. } => {
                write!(formatter, "generated source exceeds limit {limit}")
            }
            Self::Formatting => formatter.write_str("failed to format generated source"),
        }
    }
}

impl Error for GeneratorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Runtime(error) => Some(error),
            Self::Engineering(error) => Some(error.as_ref()),
            Self::Instance(error) => Some(error.as_ref()),
            Self::Cancelled(_)
            | Self::OutputLimit(_)
            | Self::OutputLimitAt { .. }
            | Self::Formatting => None,
        }
    }
}

impl GeneratorError {
    /// Whether the caller cancelled during runtime, engineering, instance or source generation.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        match self {
            Self::Runtime(error) => crate::namespace::has_cancellation(error),
            Self::Engineering(error) => error.is_cancelled(),
            Self::Instance(error) => crate::namespace::has_cancellation(error.as_ref()),
            Self::Cancelled(_) => true,
            Self::OutputLimit(_) | Self::OutputLimitAt { .. } | Self::Formatting => false,
        }
    }

    /// Original SCL byte range associated with this diagnostic, when available.
    #[must_use]
    pub const fn source_span(&self) -> Option<SourceSpan> {
        match self {
            Self::Runtime(error) => Some(error.span),
            Self::Engineering(error) => Some(error.span),
            Self::Instance(error) => Some(error.span),
            Self::Cancelled(span) => *span,
            Self::OutputLimitAt { span, .. } => Some(*span),
            Self::OutputLimit(_) | Self::Formatting => None,
        }
    }
}

impl From<RuntimeError> for GeneratorError {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(error)
    }
}

struct Output<'c> {
    text: String,
    limit: usize,
    cancelled: &'c mut dyn FnMut() -> bool,
    span: Option<SourceSpan>,
}

struct LineWriter<'a> {
    text: &'a mut String,
    remaining: usize,
    overflowed: bool,
    cancelled: &'a mut dyn FnMut() -> bool,
    stopped: bool,
    since_checkpoint: usize,
}

impl fmt::Write for LineWriter<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let Some(remaining) = self.remaining.checked_sub(value.len()) else {
            self.overflowed = true;
            return Err(fmt::Error);
        };
        let mut tail = value;
        while !tail.is_empty() {
            if self.since_checkpoint >= 4096 {
                if (self.cancelled)() {
                    self.stopped = true;
                    return Err(fmt::Error);
                }
                self.since_checkpoint = 0;
            }
            let mut length = tail.len().min(4096 - self.since_checkpoint);
            while !tail.is_char_boundary(length) {
                length += 1;
            }
            self.text.push_str(&tail[..length]);
            self.since_checkpoint += length;
            tail = &tail[length..];
        }
        self.remaining = remaining;
        Ok(())
    }
}

impl<'c> Output<'c> {
    fn new(limit: usize, cancelled: &'c mut dyn FnMut() -> bool) -> Self {
        Self {
            text: String::new(),
            limit,
            cancelled,
            span: None,
        }
    }

    fn push(&mut self, value: &str) -> Result<(), GeneratorError> {
        self.checkpoint()?;
        if self.text.len().saturating_add(value.len()) > self.limit {
            return Err(self.limit_error());
        }
        self.text.push_str(value);
        Ok(())
    }

    fn limit_error(&self) -> GeneratorError {
        match self.span {
            Some(span) => GeneratorError::OutputLimitAt {
                limit: self.limit,
                span,
            },
            None => GeneratorError::OutputLimit(self.limit),
        }
    }

    fn checkpoint(&mut self) -> Result<(), GeneratorError> {
        crate::namespace::check_cancel(self.cancelled)
            .map_err(|_| GeneratorError::Cancelled(self.span))
    }

    fn finish(mut self) -> Result<String, GeneratorError> {
        self.checkpoint()?;
        Ok(self.text)
    }

    fn line(&mut self, arguments: fmt::Arguments<'_>) -> Result<(), GeneratorError> {
        self.checkpoint()?;
        let start = self.text.len();
        let remaining = (self.limit - self.text.len())
            .checked_sub(1)
            .ok_or_else(|| self.limit_error())?;
        let mut writer = LineWriter {
            text: &mut self.text,
            remaining,
            overflowed: false,
            cancelled: self.cancelled,
            stopped: false,
            since_checkpoint: 0,
        };
        if writer.write_fmt(arguments).is_err() {
            let error = if writer.stopped {
                GeneratorError::Cancelled(self.span)
            } else if writer.overflowed {
                self.limit_error()
            } else {
                GeneratorError::Formatting
            };
            self.text.truncate(start);
            return Err(error);
        }
        self.text.push('\n');
        Ok(())
    }
}

struct QuotedString<'a> {
    value: &'a str,
    language: Language,
}

fn rust_string(value: &str) -> QuotedString<'_> {
    QuotedString {
        value,
        language: Language::Rust,
    }
}

fn c_string(value: &str) -> QuotedString<'_> {
    QuotedString {
        value,
        language: Language::C,
    }
}

impl fmt::Display for QuotedString<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.language == Language::Rust {
            return fmt::Debug::fmt(self.value, formatter);
        }
        formatter.write_str("\"")?;
        for byte in self.value.bytes() {
            match byte {
                b'"' => formatter.write_str("\\\"")?,
                b'\\' => formatter.write_str("\\\\")?,
                0x20..=0x7e => formatter.write_char(char::from(byte))?,
                _ => write!(formatter, "\\{byte:03o}")?,
            }
        }
        formatter.write_str("\"")
    }
}

fn each_node(
    model: &RuntimeModel,
    mut visit: impl FnMut(&str, &str, &RuntimeLogicalNode) -> Result<(), GeneratorError>,
) -> Result<(), GeneratorError> {
    for ied in &model.ieds {
        for access_point in &ied.access_points {
            for device in &access_point.logical_devices {
                for node in &device.logical_nodes {
                    visit(&ied.name, &device.inst, node)?;
                }
            }
            for node in &access_point.client_logical_nodes {
                visit(&ied.name, "", node)?;
            }
        }
    }
    Ok(())
}

fn generate_rust(model: &RuntimeModel, output: &mut Output) -> Result<(), GeneratorError> {
    output.push("// Generated by openiec61850-scl. Do not edit.\n")?;
    output.push("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")?;
    output.push("pub struct LogicalNode { pub ied: &'static str, pub ld_inst: &'static str, pub prefix: &'static str, pub class: &'static str, pub inst: &'static str, pub ln_type: &'static str, pub is_ln0: bool }\n")?;
    output.line(format_args!(
        "pub const SCL_HEADER_ID: &str = {};",
        rust_string(&model.header_id)
    ))?;
    output.push("pub static LOGICAL_NODES: &[LogicalNode] = &[\n")?;
    each_node(model, |ied, ld_inst, node| {
        output.span = node.source_span();
        output.line(format_args!(
                "    LogicalNode {{ ied: {}, ld_inst: {}, prefix: {}, class: {}, inst: {}, ln_type: {}, is_ln0: {} }},",
                rust_string(ied),
                rust_string(ld_inst),
                rust_string(&node.prefix),
                rust_string(&node.class),
                rust_string(&node.inst),
                rust_string(&node.ln_type),
                node.kind == LogicalNodeKind::Ln0
            ))
    })?;
    output.span = None;
    output.push("];\n")
}

fn generate_c(model: &RuntimeModel, output: &mut Output) -> Result<(), GeneratorError> {
    output.push("/* Generated by openiec61850-scl. Do not edit. */\n")?;
    output.push("#include <stdbool.h>\n#include <stddef.h>\n\n")?;
    output.push("typedef struct { const char *ied; const char *ld_inst; const char *prefix; const char *ln_class; const char *inst; const char *ln_type; bool is_ln0; } openiec61850_logical_node;\n")?;
    output.line(format_args!(
        "static const char openiec61850_scl_header_id[] = {};",
        c_string(&model.header_id)
    ))?;
    let mut count = 0_usize;
    output.push("static const openiec61850_logical_node openiec61850_logical_nodes[] = {\n")?;
    each_node(model, |ied, ld_inst, node| {
        output.span = node.source_span();
        count += 1;
        output.line(format_args!(
            "    {{ {}, {}, {}, {}, {}, {}, {} }},",
            c_string(ied),
            c_string(ld_inst),
            c_string(&node.prefix),
            c_string(&node.class),
            c_string(&node.inst),
            c_string(&node.ln_type),
            if node.kind == LogicalNodeKind::Ln0 {
                "true"
            } else {
                "false"
            }
        ))
    })?;
    output.span = None;
    if count == 0 {
        output.push("    { NULL, NULL, NULL, NULL, NULL, NULL, false },\n")?;
    }
    output.push("};\n")?;
    output.line(format_args!(
        "static const size_t openiec61850_logical_node_count = {count};"
    ))
}

/// Generates deterministic static source from an owned runtime model.
///
/// # Errors
///
/// Returns [`GeneratorError`] if output exceeds the configured limit.
pub fn generate(
    model: &RuntimeModel,
    language: Language,
    limits: GeneratorLimits,
) -> Result<String, GeneratorError> {
    generate_cancellable(model, language, limits, &mut || false)
}

/// Generate static source with cooperative cancellation.
///
/// # Errors
/// Formatting, output quota or cancellation. No partial source is returned.
pub fn generate_cancellable(
    model: &RuntimeModel,
    language: Language,
    limits: GeneratorLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<String, GeneratorError> {
    let mut output = Output::new(limits.max_output_size, cancelled);
    write_runtime(model, language, &mut output)?;
    output.finish()
}

fn write_runtime(
    model: &RuntimeModel,
    language: Language,
    output: &mut Output<'_>,
) -> Result<(), GeneratorError> {
    match language {
        Language::C => generate_c(model, output),
        Language::Rust => generate_rust(model, output),
    }
}

/// Validates SCL, builds its runtime hierarchy, and generates static source.
///
/// # Errors
///
/// Returns [`GeneratorError`] for runtime-model or output-limit failures.
pub fn generate_from_scl(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    runtime_limits: RuntimeLimits,
    language: Language,
    generator_limits: GeneratorLimits,
) -> Result<String, GeneratorError> {
    generate_from_scl_cancellable(
        input,
        document_kind,
        policy,
        runtime_limits,
        language,
        generator_limits,
        &mut || false,
    )
}

/// Validate SCL, construct its runtime hierarchy and emit source with cancellation.
///
/// # Errors
/// Runtime-model, formatting, output quota or cancellation failures.
pub fn generate_from_scl_cancellable(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    runtime_limits: RuntimeLimits,
    language: Language,
    generator_limits: GeneratorLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<String, GeneratorError> {
    let model = crate::runtime::generate_cancellable(
        input,
        document_kind,
        policy,
        runtime_limits,
        cancelled,
    )?;
    generate_cancellable(&model, language, generator_limits, cancelled)
}

/// Generate the complete static model from one immutable SCL input.
/// The engineering graph and instance declarations are derived from the same
/// bytes and edition policy. Cancellation applies through final emission.
///
/// # Errors
/// Source validation, checked instance construction, emission bounds or cancellation.
pub fn generate_model_from_scl(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    language: Language,
    limits: ModelGeneratorLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<String, GeneratorError> {
    PreparedModelSource::prepare(input, document_kind, policy, limits, cancelled)?
        .emit(language, cancelled)
}

/// A checked model and its source locations from one immutable SCL snapshot.
///
/// Prepare once, then emit C or Rust under the configured output limit.
pub struct PreparedModelSource {
    graph: EngineeringDocument,
    model: instance_model::InstanceModel,
    locations: instance_model::Locations,
    output_limits: GeneratorLimits,
}

impl PreparedModelSource {
    /// Parse and validate the source without emitting generated text.
    ///
    /// # Errors
    /// Engineering or instance validation, resource limits, or cancellation.
    pub fn prepare(
        input: &[u8],
        document_kind: DocumentKind,
        policy: CompatibilityPolicy,
        limits: ModelGeneratorLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, GeneratorError> {
        let graph = EngineeringDocument::parse_cancellable(
            input,
            document_kind,
            policy,
            limits.engineering,
            cancelled,
        )
        .map_err(|error| GeneratorError::Engineering(Box::new(error)))?;
        let (model, locations) = instance_model::generate_located(
            input,
            document_kind,
            policy,
            crate::type_model::TypeProfile::Supported,
            limits.runtime,
            limits.types,
            limits.instances,
            cancelled,
        )
        .map_err(|error| GeneratorError::Instance(Box::new(error)))?;
        crate::namespace::check_cancel(cancelled).map_err(|_| GeneratorError::Cancelled(None))?;
        Ok(Self {
            graph,
            model,
            locations,
            output_limits: limits.output,
        })
    }

    /// Number of elements in the original engineering graph.
    #[must_use]
    pub fn element_count(&self) -> usize {
        self.graph.nodes.len()
    }

    /// Emit one complete source file with cooperative cancellation.
    ///
    /// # Errors
    /// Cancellation, formatting failure, or the configured output limit.
    pub fn emit(
        &self,
        language: Language,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<String, GeneratorError> {
        declarations::generate_model_with_locations(
            &self.model,
            &self.graph,
            language,
            self.output_limits,
            cancelled,
            Some(&self.locations),
        )
    }
}

/// Generate a complete source-backed model with owned engineering declarations.
///
/// The embedded original SCL preserves every template, instance value, control option and
/// extension. The hierarchy and flattened element/attribute tables permit inspection from
/// Rust or C without reparsing; an application may instantiate the embedded SCL using the
/// same bounded runtime pipeline. No schema files or external include paths are embedded.
/// # Errors
/// Output quota or formatting failure.
pub fn generate_engineering(
    model: &RuntimeModel,
    document: &crate::engineering::EngineeringDocument,
    language: Language,
    limits: GeneratorLimits,
) -> Result<String, GeneratorError> {
    generate_engineering_cancellable(model, document, language, limits, &mut || false)
}

/// Emit the source-backed engineering tables with cooperative cancellation.
///
/// # Errors
/// Formatting, output quota or cancellation. No partial source is returned.
pub fn generate_engineering_cancellable(
    model: &RuntimeModel,
    document: &crate::engineering::EngineeringDocument,
    language: Language,
    limits: GeneratorLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<String, GeneratorError> {
    let mut output = Output::new(limits.max_output_size, cancelled);
    write_engineering(model, document, language, &mut output)?;
    output.finish()
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep generated engineering sections in their documented emission order"
)]
fn write_engineering(
    model: &RuntimeModel,
    document: &crate::engineering::EngineeringDocument,
    language: Language,
    output: &mut Output<'_>,
) -> Result<(), GeneratorError> {
    write_runtime(model, language, output)?;
    match language {
        Language::Rust => {
            output.push("\n#[derive(Clone, Copy, Debug)]\npub struct SclElement { pub parent: Option<usize>, pub namespace: &'static str, pub name: &'static str, pub source_start: usize, pub source_end: usize }\n")?;
            output.push("pub static SCL_ELEMENTS: &[SclElement] = &[\n")?;
            for node in &document.nodes {
                output.span = Some(node.span);
                output.line(format_args!("SclElement {{ parent: {:?}, namespace: {}, name: {}, source_start: {}, source_end: {} }},",
                    node.parent, rust_string(&node.namespace), rust_string(&node.name), node.span.start, node.span.end))?;
            }
            output.span = None;
            output.push("];\npub static SCL_ATTRIBUTES: &[(usize, &str, &str, &str)] = &[\n")?;
            for (index, node) in document.nodes.iter().enumerate() {
                output.span = Some(node.opening);
                output.checkpoint()?;
                for attribute in &node.attributes {
                    output.line(format_args!(
                        "({}, {}, {}, {}),",
                        index,
                        rust_string(&attribute.namespace),
                        rust_string(&attribute.name),
                        rust_string(&attribute.value)
                    ))?;
                }
            }
            output.span = None;
            output.push("];\npub static SCL_SOURCE: &[u8] = &[\n")?;
        }
        Language::C => {
            output.push("\ntypedef struct { size_t parent; const char *ns; const char *name; size_t source_start; size_t source_end; } openiec61850_scl_element;\n")?;
            output
                .push("static const openiec61850_scl_element openiec61850_scl_elements[] = {\n")?;
            for node in &document.nodes {
                output.span = Some(node.span);
                let parent = node
                    .parent
                    .map_or_else(|| "((size_t)-1)".to_owned(), |v| v.to_string());
                output.line(format_args!(
                    "{{ {}, {}, {}, {}, {} }},",
                    parent,
                    c_string(&node.namespace),
                    c_string(&node.name),
                    node.span.start,
                    node.span.end
                ))?;
            }
            output.span = None;
            output.push("};\ntypedef struct { size_t element; const char *ns; const char *name; const char *value; } openiec61850_scl_attribute;\n")?;
            output.push(
                "static const openiec61850_scl_attribute openiec61850_scl_attributes[] = {\n",
            )?;
            let mut count = 0;
            for (index, node) in document.nodes.iter().enumerate() {
                output.span = Some(node.opening);
                output.checkpoint()?;
                for attribute in &node.attributes {
                    count += 1;
                    output.line(format_args!(
                        "{{ {}, {}, {}, {} }},",
                        index,
                        c_string(&attribute.namespace),
                        c_string(&attribute.name),
                        c_string(&attribute.value)
                    ))?;
                }
            }
            output.span = None;
            if count == 0 {
                output.push("{ 0, NULL, NULL, NULL },\n")?;
            }
            output.line(format_args!(
                "}};\nstatic const size_t openiec61850_scl_attribute_count = {count};"
            ))?;
            output.push("static const unsigned char openiec61850_scl_source[] = {\n")?;
        }
    }
    let source = document.original();
    let mut start = 0;
    while start < source.len() {
        let mut end = (start + 24).min(source.len());
        // Keep range endpoints usable by the UTF-8 line/column locator.
        while source.get(end).is_some_and(|byte| byte & 0xc0 == 0x80) {
            end += 1;
        }
        output.span = Some(SourceSpan { start, end });
        for byte in &source[start..end] {
            output.line(format_args!("{byte},"))?;
        }
        start = end;
    }
    output.span = None;
    match language {
        Language::Rust => output.push("];\n")?,
        Language::C => {
            output.push("};\n")?;
            output.line(format_args!(
                "static const size_t openiec61850_scl_source_size = {};",
                document.original().len()
            ))?;
            output.line(format_args!(
                "static const size_t openiec61850_scl_element_count = {};",
                document.nodes.len()
            ))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{RuntimeAccessPoint, RuntimeIed, RuntimeLogicalDevice};
    use alloc::format;

    fn model() -> RuntimeModel {
        RuntimeModel {
            document_kind: DocumentKind::Icd,
            header_id: "P\"1".to_owned(),
            ieds: vec![RuntimeIed {
                name: "IED1".to_owned(),
                access_points: vec![RuntimeAccessPoint {
                    name: "AP1".to_owned(),
                    logical_devices: vec![RuntimeLogicalDevice::new_for_generator_test()],
                    client_logical_nodes: Vec::new(),
                }],
            }],
        }
    }

    #[test]
    fn long_escaped_lines_can_cancel_with_the_original_source_span() {
        let value = "é\\\"".repeat(5000);
        for language in [Language::C, Language::Rust] {
            let mut checks = 0;
            let mut cancelled = || {
                checks += 1;
                checks == 2
            };
            let mut output = Output::new(100_000, &mut cancelled);
            output.text.push_str("previous line\n");
            let span = SourceSpan { start: 10, end: 20 };
            output.span = Some(span);
            assert_eq!(
                output.line(format_args!(
                    "{}",
                    QuotedString {
                        value: &value,
                        language
                    }
                )),
                Err(GeneratorError::Cancelled(Some(span)))
            );
            assert_eq!(output.text, "previous line\n");
        }
    }

    #[test]
    fn escaped_strings_stream_into_the_output_quota() {
        let value = "\"\\\n\0é";
        assert_eq!(
            alloc::format!("{}", rust_string(value)),
            alloc::format!("{value:?}")
        );
        assert_eq!(
            alloc::format!("{}", c_string(value)),
            "\"\\\"\\\\\\012\\000\\303\\251\""
        );
        let mut cancelled = || false;
        let mut output = Output::new(6, &mut cancelled);
        assert_eq!(
            output.line(format_args!("{}", c_string(value))),
            Err(GeneratorError::OutputLimit(6))
        );
        assert_eq!(output.text, "");
    }

    #[test]
    fn formatting_failure_restores_the_previous_output() {
        struct Broken;
        impl fmt::Display for Broken {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("partial")?;
                Err(fmt::Error)
            }
        }
        let mut cancelled = || false;
        let mut output = Output::new(100, &mut cancelled);
        output.push("previous line\n").unwrap();
        assert_eq!(
            output.line(format_args!("{Broken}")),
            Err(GeneratorError::Formatting)
        );
        assert_eq!(output.text, "previous line\n");
        output.line(format_args!("complete")).unwrap();
        assert_eq!(output.finish().unwrap(), "previous line\ncomplete\n");
    }

    #[test]
    fn generates_deterministic_rust_and_c_sources() {
        let model = model();
        let rust = generate(&model, Language::Rust, GeneratorLimits::default()).expect("Rust");
        assert!(rust.contains("pub static LOGICAL_NODES"));
        assert!(rust.contains("class: \"LLN0\""));
        let c = generate(&model, Language::C, GeneratorLimits::default()).expect("C");
        assert!(c.contains("openiec61850_logical_node_count = 1"));
        assert!(c.contains("\"P\\\"1\""));
        assert_eq!(
            c,
            generate(&model, Language::C, GeneratorLimits::default()).expect("C")
        );
    }

    #[test]
    fn complete_generator_uses_one_source_and_preserves_diagnostics() {
        let bytes = include_bytes!("../tests/fixtures/v1/ed2_1.cid");
        let kind = DocumentKind::Cid;
        let policy = CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1);
        let limits = ModelGeneratorLimits::default();
        let document = EngineeringDocument::parse(bytes, kind, policy, limits.engineering).unwrap();
        let instances = instance_model::generate(
            bytes,
            kind,
            policy,
            limits.runtime,
            limits.types,
            limits.instances,
        )
        .unwrap();
        for language in [Language::Rust, Language::C] {
            let generated =
                generate_model_from_scl(bytes, kind, policy, language, limits, &mut || false)
                    .unwrap();
            assert_eq!(
                generated,
                generate_model(&instances, &document, language, limits.output).unwrap()
            );
        }
        let cancelled =
            generate_model_from_scl(bytes, kind, policy, Language::Rust, limits, &mut || true)
                .unwrap_err();
        assert!(matches!(&cancelled, GeneratorError::Engineering(error) if error.is_cancelled()));
        assert!(cancelled.source_span().is_some());
        assert!(cancelled.is_cancelled());
    }

    #[test]
    fn complete_source_generation_classifies_cancellation_at_each_stage() {
        let bytes = include_bytes!("../tests/fixtures/v1/ed2_1.cid");
        let kind = DocumentKind::Cid;
        let policy = CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1);
        let limits = ModelGeneratorLimits::default();
        let mut engineering_checks = 0;
        EngineeringDocument::parse_cancellable(
            bytes,
            kind,
            policy,
            limits.engineering,
            &mut || {
                engineering_checks += 1;
                false
            },
        )
        .unwrap();
        let mut instance_checks = 0;
        instance_model::generate_cancellable(
            bytes,
            kind,
            policy,
            limits.runtime,
            limits.types,
            limits.instances,
            &mut || {
                instance_checks += 1;
                false
            },
        )
        .unwrap();
        let prepare_boundary = engineering_checks + instance_checks;
        for stop in [
            0,
            engineering_checks,
            prepare_boundary,
            prepare_boundary + 1,
        ] {
            let mut checks = 0;
            let error =
                generate_model_from_scl(bytes, kind, policy, Language::Rust, limits, &mut || {
                    let stop_now = checks == stop;
                    checks += 1;
                    stop_now
                })
                .unwrap_err();
            assert!(error.is_cancelled(), "checkpoint {stop}: {error}");
            assert_eq!(checks, stop + 1);
        }
    }

    #[test]
    fn engineering_emission_cancels_with_original_xml_span() {
        let bytes = include_bytes!("../tests/fixtures/v1/ed2_1.cid");
        let document = crate::engineering::EngineeringDocument::parse(
            bytes,
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            crate::engineering::EngineeringLimits::default(),
        )
        .unwrap();
        let runtime = model();
        let limits = GeneratorLimits::default();
        let expected = generate_engineering(&runtime, &document, Language::Rust, limits).unwrap();
        assert_eq!(
            generate_engineering_cancellable(
                &runtime,
                &document,
                Language::Rust,
                limits,
                &mut || false,
            )
            .unwrap(),
            expected
        );
        let first_node = document.nodes[0].span;
        let cancelled_at_node = (1..30).any(|stop| {
            let mut checks = 0;
            generate_engineering_cancellable(
                &runtime,
                &document,
                Language::Rust,
                limits,
                &mut || {
                    checks += 1;
                    checks == stop
                },
            ) == Err(GeneratorError::Cancelled(Some(first_node)))
        });
        assert!(cancelled_at_node);
    }

    #[test]
    fn engineering_output_quota_locates_source_rows_and_embedded_utf8() {
        // The first character of the comment crosses the original 24-byte chunk boundary.
        let source = format!(
            "<!--{}é-->\n{}",
            " ".repeat(19),
            include_str!("../tests/fixtures/v1/ed2_1.cid")
        );
        let document = EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            crate::engineering::EngineeringLimits::default(),
        )
        .unwrap();
        let model = model();
        for (language, element_table, attribute_table, source_table) in [
            (
                Language::Rust,
                "pub static SCL_ELEMENTS:",
                "pub static SCL_ATTRIBUTES:",
                "pub static SCL_SOURCE:",
            ),
            (
                Language::C,
                "static const openiec61850_scl_element openiec61850_scl_elements[]",
                "static const openiec61850_scl_attribute openiec61850_scl_attributes[]",
                "static const unsigned char openiec61850_scl_source[]",
            ),
        ] {
            let generated =
                generate_engineering(&model, &document, language, GeneratorLimits::default())
                    .unwrap();
            let first_row = |table: &str| {
                let header = generated.find(table).unwrap();
                header + generated[header..].find('\n').unwrap() + 1
            };
            let first_element = first_row(element_table);
            let first_attribute = first_row(attribute_table);
            let first_source = first_row(source_table);
            let after_elements = generated[first_element..first_attribute]
                .find("];\n")
                .or_else(|| generated[first_element..first_attribute].find("};\n"))
                .unwrap()
                + first_element;
            for (limit, span) in [
                (first_element, Some(document.nodes[0].span)),
                (after_elements, None),
                (first_attribute, Some(document.nodes[0].opening)),
                (first_source, Some(SourceSpan { start: 0, end: 25 })),
            ] {
                let error = generate_engineering(
                    &model,
                    &document,
                    language,
                    GeneratorLimits {
                        max_output_size: limit,
                    },
                )
                .unwrap_err();
                assert_eq!(error.source_span(), span);
                if let Some(span) = span {
                    assert_eq!(error, GeneratorError::OutputLimitAt { limit, span });
                    assert!(span.locate(&source).is_some());
                } else {
                    assert_eq!(error, GeneratorError::OutputLimit(limit));
                }
            }
        }
    }

    #[test]
    fn enforces_atomic_output_limit() {
        assert_eq!(
            generate(
                &model(),
                Language::Rust,
                GeneratorLimits { max_output_size: 8 }
            ),
            Err(GeneratorError::OutputLimit(8))
        );
        for language in [Language::C, Language::Rust] {
            let expected = generate(&model(), language, GeneratorLimits::default()).unwrap();
            for limit in [expected.len() - 1, expected.len()] {
                let result = generate(
                    &model(),
                    language,
                    GeneratorLimits {
                        max_output_size: limit,
                    },
                );
                if limit == expected.len() {
                    assert_eq!(result.unwrap(), expected);
                } else {
                    assert_eq!(result, Err(GeneratorError::OutputLimit(limit)));
                }
            }
        }
    }
}
