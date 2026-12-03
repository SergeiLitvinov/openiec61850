//! Resource-bounded, zero-copy XML reader for IEC 61850 SCL.
//!
//! Standard baseline: IEC 61850-6:2009+A1:2018+A2:2024 CSV, Edition 2.2.
//! Verification: `PROVISIONAL`.

#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
#[cfg(test)]
extern crate std;
use alloc::vec::Vec;
#[cfg(feature = "std")]
pub mod build_support;
pub mod engineering;
pub mod generator;
pub mod information_model;
pub mod instance_model;
pub mod lexical;
pub mod model;
pub mod namespace;
#[cfg(feature = "nsd")]
pub mod nsd;
pub mod runtime;
mod source;
pub use source::{SourcePosition, SourceRange};
pub mod type_model;
pub mod validation;
pub mod version;
#[cfg(feature = "std")]
pub mod xsd;

use core::error::Error;
use core::fmt;

/// XML reader resource limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XmlLimits {
    /// Maximum complete document size.
    pub max_document_size: usize,
    /// Maximum nested element depth.
    pub max_depth: usize,
    /// Maximum attributes on one element.
    pub max_attributes: usize,
    /// Maximum qualified-name length.
    pub max_name_length: usize,
    /// Maximum text or CDATA event length.
    pub max_text_length: usize,
}

impl Default for XmlLimits {
    fn default() -> Self {
        Self {
            max_document_size: 64 * 1024 * 1024,
            max_depth: 128,
            max_attributes: 256,
            max_name_length: 1024,
            max_text_length: 8 * 1024 * 1024,
        }
    }
}

/// One borrowed XML attribute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attribute<'a> {
    /// Qualified attribute name.
    pub name: &'a str,
    /// Raw attribute value without quotes; entity references remain encoded.
    pub value: &'a str,
}

/// Half-open byte range in the original XML document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceSpan {
    /// First byte belonging to the event.
    pub start: usize,
    /// First byte after the event.
    pub end: usize,
}

/// A parsed value paired with its exact source range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Spanned<T> {
    /// Exact half-open byte range in the source document.
    pub span: SourceSpan,
    /// Parsed value.
    pub value: T,
}

/// One zero-copy XML event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    /// Non-empty start element.
    StartElement {
        /// Qualified element name.
        name: &'a str,
        /// Borrowed attributes in document order.
        attributes: Vec<Attribute<'a>>,
    },
    /// Empty element (`<name/>`).
    EmptyElement {
        /// Qualified element name.
        name: &'a str,
        /// Borrowed attributes in document order.
        attributes: Vec<Attribute<'a>>,
    },
    /// End element.
    EndElement {
        /// Qualified element name.
        name: &'a str,
    },
    /// Character data; entity references remain encoded.
    Text(&'a str),
    /// CDATA contents without delimiters.
    Cdata(&'a str),
}

/// XML syntax or resource-limit error with byte offset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XmlError {
    /// Byte offset at or immediately after the error.
    pub offset: usize,
    /// Error category.
    pub kind: XmlErrorKind,
}

/// XML reader error category.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XmlErrorKind {
    /// Input is not valid UTF-8.
    InvalidUtf8,
    /// Markup, quoting, or element nesting is malformed.
    Malformed(&'static str),
    /// DTD/DOCTYPE processing is intentionally disabled.
    DoctypeForbidden,
    /// Closing element differs from the open element.
    MismatchedEndTag,
    /// End of input was reached with unclosed elements.
    UnclosedElement,
    /// A configured resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for XmlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "XML byte {}: ", self.offset)?;
        match &self.kind {
            XmlErrorKind::InvalidUtf8 => formatter.write_str("invalid UTF-8"),
            XmlErrorKind::Malformed(reason) => write!(formatter, "malformed XML: {reason}"),
            XmlErrorKind::DoctypeForbidden => formatter.write_str("DOCTYPE is forbidden"),
            XmlErrorKind::MismatchedEndTag => formatter.write_str("mismatched end tag"),
            XmlErrorKind::UnclosedElement => formatter.write_str("unclosed element"),
            XmlErrorKind::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "{resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for XmlError {}

/// Streaming zero-copy XML event reader.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    input: &'a str,
    offset: usize,
    limits: XmlLimits,
    open_elements: Vec<&'a str>,
    finished: bool,
}

impl<'a> Reader<'a> {
    /// Creates a reader with default limits.
    ///
    /// # Errors
    ///
    /// Returns [`XmlError`] for invalid UTF-8 or an oversized document.
    pub fn new(input: &'a [u8]) -> Result<Self, XmlError> {
        Self::with_limits(input, XmlLimits::default())
    }

    /// Creates a reader with explicit limits.
    ///
    /// # Errors
    ///
    /// Returns [`XmlError`] for invalid UTF-8 or an oversized document.
    pub fn with_limits(input: &'a [u8], limits: XmlLimits) -> Result<Self, XmlError> {
        if input.len() > limits.max_document_size {
            return Err(XmlError {
                offset: 0,
                kind: XmlErrorKind::ResourceLimitExceeded {
                    resource: "document size",
                    limit: limits.max_document_size,
                },
            });
        }
        let input = core::str::from_utf8(input).map_err(|error| XmlError {
            offset: error.valid_up_to(),
            kind: XmlErrorKind::InvalidUtf8,
        })?;
        Ok(Self {
            input,
            // The optional UTF-8 signature is not XML character data. Keep it in input
            // and in document-size accounting so every following span stays original.
            offset: if input.starts_with('\u{feff}') { 3 } else { 0 },
            limits,
            open_elements: Vec::new(),
            finished: false,
        })
    }

    /// Returns the current byte offset.
    pub fn offset(&self) -> usize {
        self.offset
    }

    fn error(&self, kind: XmlErrorKind) -> XmlError {
        XmlError {
            offset: self.offset,
            kind,
        }
    }

    fn validate_characters(&self, value: &str) -> Result<(), XmlError> {
        if let Some((index, _)) = value
            .char_indices()
            .find(|&(_, character)| !lexical::is_xml_character(character))
        {
            return Err(self.malformed_at(value, index, "invalid literal XML character"));
        }
        Ok(())
    }

    fn malformed_at(&self, value: &str, index: usize, reason: &'static str) -> XmlError {
        XmlError {
            offset: value.as_ptr() as usize - self.input.as_ptr() as usize + index,
            kind: XmlErrorKind::Malformed(reason),
        }
    }

    fn remaining(&self) -> &'a str {
        &self.input[self.offset..]
    }

    fn advance(&mut self, length: usize) {
        self.offset += length;
    }

    fn skip_ignorable_markup(&mut self) -> Result<(), XmlError> {
        loop {
            let remaining = self.remaining();
            if let Some(content) = remaining.strip_prefix("<!--") {
                let end = content
                    .find("-->")
                    .ok_or_else(|| self.error(XmlErrorKind::Malformed("unclosed comment")))?;
                let comment = &content[..end];
                self.validate_characters(comment)?;
                if let Some(index) = content[..=end].find("--") {
                    return Err(self.malformed_at(comment, index, "double hyphen in comment"));
                }
                self.advance(end + 7);
            } else if remaining.starts_with("<?") {
                let end = remaining.find("?>").ok_or_else(|| {
                    self.error(XmlErrorKind::Malformed("unclosed processing instruction"))
                })?;
                self.validate_characters(&remaining[2..end])?;
                self.advance(end + 2);
            } else {
                return Ok(());
            }
        }
    }

    fn validate_name(&self, name: &str) -> Result<(), XmlError> {
        if name.len() > self.limits.max_name_length {
            return Err(self.error(XmlErrorKind::ResourceLimitExceeded {
                resource: "qualified-name length",
                limit: self.limits.max_name_length,
            }));
        }
        let mut bytes = name.bytes();
        let first = bytes
            .next()
            .ok_or_else(|| self.error(XmlErrorKind::Malformed("empty qualified name")))?;
        let valid_first = first.is_ascii_alphabetic() || matches!(first, b'_' | b':');
        let valid_rest = bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-' | b'.'));
        if valid_first && valid_rest {
            Ok(())
        } else {
            Err(self.error(XmlErrorKind::Malformed("invalid qualified name")))
        }
    }

    fn parse_name(&self, input: &'a str) -> Result<(&'a str, &'a str), XmlError> {
        let length = input
            .bytes()
            .take_while(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>'))
            .count();
        let name = &input[..length];
        self.validate_name(name)?;
        Ok((name, &input[length..]))
    }

    fn parse_attributes(&self, mut input: &'a str) -> Result<(Vec<Attribute<'a>>, bool), XmlError> {
        let mut attributes = Vec::new();
        loop {
            let trimmed = input.trim_start_matches(lexical::XML_WHITESPACE);
            let separated = trimmed.len() != input.len();
            input = trimmed;
            if input == ">" {
                return Ok((attributes, false));
            }
            if input == "/>" {
                return Ok((attributes, true));
            }
            if !separated {
                return Err(self.malformed_at(input, 0, "missing whitespace before attribute"));
            }
            if attributes.len() >= self.limits.max_attributes {
                return Err(self.error(XmlErrorKind::ResourceLimitExceeded {
                    resource: "attribute count",
                    limit: self.limits.max_attributes,
                }));
            }
            let equals = input
                .find('=')
                .ok_or_else(|| self.error(XmlErrorKind::Malformed("attribute without value")))?;
            let name = input[..equals].trim_end_matches(lexical::XML_WHITESPACE);
            if name.bytes().any(|byte| byte.is_ascii_whitespace()) {
                return Err(self.error(XmlErrorKind::Malformed("whitespace in attribute name")));
            }
            self.validate_name(name)?;
            input = input[equals + 1..].trim_start_matches(lexical::XML_WHITESPACE);
            let quote = input
                .as_bytes()
                .first()
                .copied()
                .filter(|quote| matches!(quote, b'\'' | b'"'))
                .ok_or_else(|| self.error(XmlErrorKind::Malformed("unquoted attribute value")))?;
            let value_end = input[1..]
                .bytes()
                .position(|byte| byte == quote)
                .ok_or_else(|| self.error(XmlErrorKind::Malformed("unclosed attribute value")))?
                + 1;
            let value = &input[1..value_end];
            self.validate_characters(value)?;
            if let Some(index) = value.find('<') {
                return Err(self.malformed_at(value, index, "unescaped '<' in attribute"));
            }
            if attributes
                .iter()
                .any(|attribute: &Attribute<'_>| attribute.name == name)
            {
                return Err(self.error(XmlErrorKind::Malformed("duplicate attribute")));
            }
            attributes.push(Attribute { name, value });
            input = &input[value_end + 1..];
        }
    }

    fn start_tag_end(&self, input: &str) -> Result<usize, XmlError> {
        let mut quote = None;
        for (index, byte) in input.bytes().enumerate().skip(1) {
            match (quote, byte) {
                (None, b'\'' | b'"') => quote = Some(byte),
                (Some(current), value) if current == value => quote = None,
                (None, b'>') => return Ok(index),
                _ => {}
            }
        }
        Err(self.error(XmlErrorKind::Malformed("unclosed start tag")))
    }

    fn parse_start(&mut self) -> Result<Event<'a>, XmlError> {
        let remaining = self.remaining();
        let end = self.start_tag_end(remaining)?;
        let markup = &remaining[1..=end];
        let (name, rest) = self.parse_name(markup)?;
        let (attributes, empty) = self.parse_attributes(rest)?;
        if self.open_elements.len() >= self.limits.max_depth {
            return Err(self.error(XmlErrorKind::ResourceLimitExceeded {
                resource: "element depth",
                limit: self.limits.max_depth,
            }));
        }
        self.advance(end + 1);
        if empty {
            Ok(Event::EmptyElement { name, attributes })
        } else {
            self.open_elements.push(name);
            Ok(Event::StartElement { name, attributes })
        }
    }

    fn parse_end(&mut self) -> Result<Event<'a>, XmlError> {
        let remaining = self.remaining();
        let end = remaining
            .find('>')
            .ok_or_else(|| self.error(XmlErrorKind::Malformed("unclosed end tag")))?;
        let name = remaining[2..end].trim_end_matches(lexical::XML_WHITESPACE);
        self.validate_name(name)?;
        let expected = self
            .open_elements
            .last()
            .copied()
            .ok_or_else(|| self.error(XmlErrorKind::MismatchedEndTag))?;
        if name != expected {
            return Err(self.error(XmlErrorKind::MismatchedEndTag));
        }
        self.advance(end + 1);
        self.open_elements.pop();
        Ok(Event::EndElement { name })
    }

    fn parse_cdata(&mut self) -> Result<Event<'a>, XmlError> {
        let remaining = self.remaining();
        let end = remaining
            .find("]]>")
            .ok_or_else(|| self.error(XmlErrorKind::Malformed("unclosed CDATA")))?;
        let value = &remaining[9..end];
        if value.len() > self.limits.max_text_length {
            return Err(self.error(XmlErrorKind::ResourceLimitExceeded {
                resource: "CDATA length",
                limit: self.limits.max_text_length,
            }));
        }
        self.validate_characters(value)?;
        self.advance(end + 3);
        Ok(Event::Cdata(value))
    }

    /// Reads the next XML event.
    ///
    /// Comments and processing instructions are skipped. `None` is returned only after a complete,
    /// balanced document.
    ///
    /// # Errors
    ///
    /// Returns [`XmlError`] for malformed input, forbidden DTDs, or exceeded limits.
    pub fn next_event(&mut self) -> Result<Option<Event<'a>>, XmlError> {
        Ok(self.next_spanned_event()?.map(|spanned| spanned.value))
    }

    /// Reads the next XML event with its exact byte range in the input.
    ///
    /// Comments and processing instructions are excluded from the returned range.
    ///
    /// # Errors
    ///
    /// Returns [`XmlError`] for malformed input, forbidden DTDs, or exceeded limits.
    pub fn next_spanned_event(&mut self) -> Result<Option<Spanned<Event<'a>>>, XmlError> {
        if self.finished {
            return Ok(None);
        }
        self.skip_ignorable_markup()?;
        let start = self.offset;
        if self.remaining().is_empty() {
            if self.open_elements.is_empty() {
                self.finished = true;
                return Ok(None);
            }
            return Err(self.error(XmlErrorKind::UnclosedElement));
        }
        if self.remaining().starts_with("<!DOCTYPE") || self.remaining().starts_with("<!ENTITY") {
            return Err(self.error(XmlErrorKind::DoctypeForbidden));
        }
        let value = if self.remaining().starts_with("<![CDATA[") {
            self.parse_cdata()?
        } else if self.remaining().starts_with("</") {
            self.parse_end()?
        } else if self.remaining().starts_with('<') {
            self.parse_start()?
        } else {
            let remaining = self.remaining();
            let length = remaining.find('<').unwrap_or(remaining.len());
            if length > self.limits.max_text_length {
                return Err(self.error(XmlErrorKind::ResourceLimitExceeded {
                    resource: "text length",
                    limit: self.limits.max_text_length,
                }));
            }
            let text = &remaining[..length];
            self.validate_characters(text)?;
            if let Some(index) = text.find("]]>") {
                return Err(self.malformed_at(text, index, "CDATA terminator in text"));
            }
            self.advance(length);
            Event::Text(text)
        };
        Ok(Some(Spanned {
            span: SourceSpan {
                start,
                end: self.offset,
            },
            value,
        }))
    }
}

#[cfg(test)]
mod bom_tests {
    use super::*;
    #[test]
    fn leading_utf8_signature_preserves_offsets_and_original_size_quota() {
        let input = b"\xef\xbb\xbf<SCL/>";
        let mut reader = Reader::new(input).unwrap();
        assert_eq!(reader.offset(), 3);
        let root = reader.next_spanned_event().unwrap().unwrap();
        assert_eq!(
            root.span,
            SourceSpan {
                start: 3,
                end: input.len()
            }
        );
        assert_eq!(&input[root.span.start..root.span.end], b"<SCL/>");
        assert!(reader.next_spanned_event().unwrap().is_none());
        assert!(
            Reader::with_limits(
                input,
                XmlLimits {
                    max_document_size: input.len() - 1,
                    ..XmlLimits::default()
                }
            )
            .is_err()
        );
        let mut reader = Reader::new(b"\xef\xbb\xbf\xef\xbb\xbf<SCL/>").unwrap();
        let text = reader.next_spanned_event().unwrap().unwrap();
        assert_eq!(text.span, SourceSpan { start: 3, end: 6 });
        assert!(matches!(text.value, Event::Text("\u{feff}")));
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = Result<Event<'a>, XmlError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_event() {
            Ok(Some(event)) => Some(Ok(event)),
            Ok(None) => None,
            Err(error) => {
                self.finished = true;
                Some(Err(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_scl_shape_without_copying() {
        let input = br#"<?xml version="1.0"?><SCL xmlns="urn:iec:std:61850:2003:SCL"><IED name="IED1"><![CDATA[x]]><AccessPoint name='AP1'/></IED></SCL>"#;
        let events = Reader::new(input)
            .expect("reader")
            .collect::<Result<Vec<_>, _>>()
            .expect("valid XML");
        assert_eq!(events.len(), 6);
        assert!(matches!(
            &events[0],
            Event::StartElement { name: "SCL", attributes } if attributes[0].name == "xmlns"
        ));
        assert!(matches!(events[2], Event::Cdata("x")));
        let Event::StartElement { name, .. } = &events[1] else {
            panic!("expected IED start");
        };
        assert!(name.as_ptr() >= input.as_ptr());
        assert!(name.as_ptr() < input[input.len()..].as_ptr());
    }

    #[test]
    fn permits_greater_than_inside_quoted_attribute() {
        let events = Reader::new(br#"<SCL desc="a > b"/>"#)
            .expect("reader")
            .collect::<Result<Vec<_>, _>>()
            .expect("valid XML");
        assert!(matches!(
            &events[0],
            Event::EmptyElement { attributes, .. } if attributes[0].value == "a > b"
        ));
    }

    #[test]
    fn rejects_doctype_mismatch_and_duplicate_attributes() {
        assert!(matches!(
            Reader::new(b"<!DOCTYPE SCL><SCL/>")
                .expect("reader")
                .next_event(),
            Err(XmlError {
                kind: XmlErrorKind::DoctypeForbidden,
                ..
            })
        ));
        assert!(
            Reader::new(b"<SCL><IED></SCL>")
                .expect("reader")
                .collect::<Result<Vec<_>, _>>()
                .is_err()
        );
        assert!(
            Reader::new(b"<SCL x='1' x='2'/>")
                .expect("reader")
                .collect::<Result<Vec<_>, _>>()
                .is_err()
        );
    }

    #[test]
    fn enforces_depth_attribute_and_text_limits() {
        let limits = XmlLimits {
            max_depth: 1,
            max_attributes: 1,
            max_text_length: 2,
            ..XmlLimits::default()
        };
        for input in [
            b"<a><b/></a>".as_slice(),
            b"<a x='1' y='2'/>".as_slice(),
            b"<a>abc</a>".as_slice(),
        ] {
            assert!(
                Reader::with_limits(input, limits)
                    .expect("reader")
                    .collect::<Result<Vec<_>, _>>()
                    .is_err()
            );
        }
    }

    #[test]
    fn malformed_xml_reports_original_byte_offsets() {
        for (input, marker, reason) in [
            ("\u{feff}<a x='Ж<y'/>", "<y", "unescaped '<' in attribute"),
            (
                "<a x='1'y='2'/>",
                "y=",
                "missing whitespace before attribute",
            ),
            ("<a>Ж]]></a>", "]]>", "CDATA terminator in text"),
            ("<!--Ж--x--><a/>", "--x", "double hyphen in comment"),
            ("<!--Ж---><a/>", "--->", "double hyphen in comment"),
            ("<?p Ж\0?><a/>", "\0", "invalid literal XML character"),
            ("<!--Ж\0--><a/>", "\0", "invalid literal XML character"),
        ] {
            assert_eq!(
                Reader::new(input.as_bytes())
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>(),
                Err(XmlError {
                    offset: input.find(marker).unwrap(),
                    kind: XmlErrorKind::Malformed(reason),
                }),
                "{input:?}",
            );
        }
        for input in ["<a></ a>", "<a\u{a0}x='1'/>", "<a x=\u{a0}'1'/>"] {
            assert!(
                Reader::new(input.as_bytes())
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .is_err()
            );
        }
    }

    #[test]
    fn reports_exact_event_source_spans() {
        let input = b"<?xml version='1.0'?><!--x--><SCL>text<![CDATA[x]]></SCL>";
        let mut reader = Reader::new(input).expect("reader");
        let mut ranges = Vec::new();
        while let Some(event) = reader.next_spanned_event().expect("event") {
            ranges.push((event.span, &input[event.span.start..event.span.end]));
        }
        assert_eq!(ranges[0].1, b"<SCL>");
        assert_eq!(ranges[1].1, b"text");
        assert_eq!(ranges[2].1, b"<![CDATA[x]]>");
        assert_eq!(ranges[3].1, b"</SCL>");
        assert!(
            ranges
                .windows(2)
                .all(|pair| pair[0].0.end <= pair[1].0.start)
        );
    }
}
