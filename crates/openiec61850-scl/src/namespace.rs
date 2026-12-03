//! Zero-copy Namespaces in XML resolution for SCL documents.
//!
//! Standard baseline: W3C Namespaces in XML 1.0, Third Edition (2009-12-08).
//! IEC 61850-6:2009+A1:2018+A2:2024 CSV, Edition 2.2 compatibility remains `PROVISIONAL`.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::{Attribute, Event, Reader, SourceSpan, Spanned, XmlError, XmlLimits};

const XML_PREFIX: &str = "xml";

pub(crate) fn has_cancellation(error: &(dyn Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(current) = cause {
        if current.downcast_ref::<NamespaceError>() == Some(&NamespaceError::Cancelled) {
            return true;
        }
        cause = current.source();
    }
    false
}

pub(crate) fn check_cancel(cancelled: &mut dyn FnMut() -> bool) -> Result<(), NamespaceError> {
    if cancelled() {
        Err(NamespaceError::Cancelled)
    } else {
        Ok(())
    }
}
const XMLNS_PREFIX: &str = "xmlns";
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// Expanded XML name retaining its borrowed lexical components.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpandedName<'a> {
    /// Resolved namespace URI, or `None` for no namespace.
    pub namespace_uri: Option<&'a str>,
    /// Optional lexical prefix.
    pub prefix: Option<&'a str>,
    /// Local part after the optional colon.
    pub local_name: &'a str,
}

/// One namespace-resolved, borrowed attribute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpandedAttribute<'a> {
    /// Expanded attribute name.
    pub name: ExpandedName<'a>,
    /// Raw attribute value without quotes.
    pub value: &'a str,
}

pub(crate) fn with_decoded_attributes<T, E>(
    attributes: &[ExpandedAttribute<'_>],
    invalid_reference: impl FnOnce() -> E,
    apply: impl FnOnce(&[ExpandedAttribute<'_>]) -> Result<T, E>,
) -> Result<T, E> {
    if !attributes
        .iter()
        .any(|a| a.value.contains(['&', '\r', '\n', '\t']))
    {
        return apply(attributes);
    }
    let values = attributes
        .iter()
        .map(|a| crate::lexical::decode_xml_attribute(a.value))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid_reference())?;
    let decoded = attributes
        .iter()
        .zip(&values)
        .map(|(a, value)| ExpandedAttribute {
            name: a.name,
            value,
        })
        .collect::<Vec<_>>();
    apply(&decoded)
}

/// Namespace-aware XML event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NamespaceEvent<'a> {
    /// Non-empty start element.
    StartElement {
        /// Expanded element name.
        name: ExpandedName<'a>,
        /// Non-namespace-declaration attributes.
        attributes: Vec<ExpandedAttribute<'a>>,
    },
    /// Empty element.
    EmptyElement {
        /// Expanded element name.
        name: ExpandedName<'a>,
        /// Non-namespace-declaration attributes.
        attributes: Vec<ExpandedAttribute<'a>>,
    },
    /// End element.
    EndElement {
        /// Expanded element name.
        name: ExpandedName<'a>,
    },
    /// Character data.
    Text(&'a str),
    /// CDATA contents.
    Cdata(&'a str),
}

/// Namespace declaration or resolution error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NamespaceError {
    /// Cooperative cancellation requested by the caller.
    Cancelled,
    /// Underlying XML parsing failed.
    Xml(XmlError),
    /// Qualified name has more than one colon or an empty component.
    InvalidQualifiedName,
    /// A qualified name uses an undeclared prefix.
    UndeclaredPrefix(String),
    /// A reserved `xml`/`xmlns` binding is invalid.
    InvalidReservedBinding,
    /// Namespace declaration contains an encoded entity reference.
    EncodedNamespaceUri,
    /// Two attributes have the same expanded name.
    DuplicateExpandedAttribute,
}

impl fmt::Display for NamespaceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("SCL loading cancelled"),
            Self::Xml(error) => error.fmt(formatter),
            Self::InvalidQualifiedName => formatter.write_str("invalid XML qualified name"),
            Self::UndeclaredPrefix(prefix) => write!(formatter, "undeclared XML prefix {prefix}"),
            Self::InvalidReservedBinding => {
                formatter.write_str("invalid reserved namespace binding")
            }
            Self::EncodedNamespaceUri => {
                formatter.write_str("encoded entity in namespace URI is unsupported")
            }
            Self::DuplicateExpandedAttribute => {
                formatter.write_str("duplicate expanded XML attribute name")
            }
        }
    }
}

impl Error for NamespaceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Xml(error) => Some(error),
            _ => None,
        }
    }
}

impl From<XmlError> for NamespaceError {
    fn from(error: XmlError) -> Self {
        Self::Xml(error)
    }
}

#[derive(Clone, Copy, Debug)]
struct Binding<'a> {
    prefix: Option<&'a str>,
    uri: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
enum Declaration<'a> {
    Default,
    Prefixed(&'a str),
}

/// Streaming namespace-aware wrapper over [`Reader`].
#[derive(Clone, Debug)]
pub struct NamespaceReader<'a> {
    reader: Reader<'a>,
    bindings: Vec<Binding<'a>>,
    frame_bindings: Vec<usize>,
    diagnostic_span: SourceSpan,
}

impl<'a> NamespaceReader<'a> {
    /// Read one event with cooperative cancellation before parsing it.
    /// A single XML event scan is not interruptible. Cancellation leaves reader position unchanged.
    /// # Errors
    /// Returns Cancelled when requested, otherwise the ordinary namespace/XML errors.
    pub fn next_spanned_event_cancellable(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Spanned<NamespaceEvent<'a>>>, NamespaceError> {
        self.diagnostic_span = SourceSpan {
            start: self.offset(),
            end: self.offset(),
        };
        check_cancel(cancelled)?;
        self.read_spanned_event(cancelled)
    }
    /// Creates a namespace-aware reader with default XML limits.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError`] if the input cannot initialize an XML reader.
    pub fn new(input: &'a [u8]) -> Result<Self, NamespaceError> {
        Self::with_limits(input, XmlLimits::default())
    }

    /// Creates a namespace-aware reader with explicit XML limits.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError`] if the input cannot initialize an XML reader.
    pub fn with_limits(input: &'a [u8], limits: XmlLimits) -> Result<Self, NamespaceError> {
        Ok(Self {
            reader: Reader::with_limits(input, limits)?,
            bindings: Vec::new(),
            frame_bindings: Vec::new(),
            diagnostic_span: SourceSpan { start: 0, end: 0 },
        })
    }

    /// Returns the current byte offset in the original document.
    pub fn offset(&self) -> usize {
        self.reader.offset()
    }

    /// Range associated with the latest read error: the whole tag for namespace resolution,
    /// or an empty range at the XML error/cancellation cursor. After success/EOF, current cursor.
    /// This records diagnostic location only; it does not promise recovery after a parse error.
    pub fn diagnostic_span(&self) -> SourceSpan {
        self.diagnostic_span
    }

    fn split_name(name: &'a str) -> Result<(Option<&'a str>, &'a str), NamespaceError> {
        let mut parts = name.split(':');
        let first = parts.next().ok_or(NamespaceError::InvalidQualifiedName)?;
        match (parts.next(), parts.next()) {
            (None, None) if !first.is_empty() => Ok((None, first)),
            (Some(local), None) if !first.is_empty() && !local.is_empty() => {
                Ok((Some(first), local))
            }
            _ => Err(NamespaceError::InvalidQualifiedName),
        }
    }

    fn lookup(&self, prefix: Option<&str>) -> Option<&'a str> {
        if prefix == Some(XML_PREFIX) {
            return Some(XML_NAMESPACE);
        }
        self.bindings
            .iter()
            .rev()
            .find(|binding| binding.prefix == prefix)
            .and_then(|binding| binding.uri)
    }

    fn expand_element(&self, name: &'a str) -> Result<ExpandedName<'a>, NamespaceError> {
        let (prefix, local_name) = Self::split_name(name)?;
        let namespace_uri = match prefix {
            Some(prefix) => Some(
                self.lookup(Some(prefix))
                    .ok_or_else(|| NamespaceError::UndeclaredPrefix(prefix.to_owned()))?,
            ),
            None => self.lookup(None),
        };
        Ok(ExpandedName {
            namespace_uri,
            prefix,
            local_name,
        })
    }

    fn expand_attribute(&self, name: &'a str) -> Result<ExpandedName<'a>, NamespaceError> {
        let (prefix, local_name) = Self::split_name(name)?;
        let namespace_uri = match prefix {
            Some(prefix) => Some(
                self.lookup(Some(prefix))
                    .ok_or_else(|| NamespaceError::UndeclaredPrefix(prefix.to_owned()))?,
            ),
            None => None,
        };
        Ok(ExpandedName {
            namespace_uri,
            prefix,
            local_name,
        })
    }

    fn declaration(attribute: Attribute<'a>) -> Option<Declaration<'a>> {
        if attribute.name == XMLNS_PREFIX {
            Some(Declaration::Default)
        } else {
            attribute
                .name
                .strip_prefix("xmlns:")
                .map(Declaration::Prefixed)
        }
    }

    fn push_declarations(
        &mut self,
        attributes: &[Attribute<'a>],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<usize, NamespaceError> {
        let mut additions = Vec::new();
        for (index, &attribute) in attributes.iter().enumerate() {
            if index % 16 == 15 {
                check_cancel(cancelled)?;
            }
            let Some(declaration) = Self::declaration(attribute) else {
                continue;
            };
            let prefix = match declaration {
                Declaration::Default => None,
                Declaration::Prefixed(prefix) => Some(prefix),
            };
            if attribute.value.contains('&') {
                return Err(NamespaceError::EncodedNamespaceUri);
            }
            let uri = (!attribute.value.is_empty()).then_some(attribute.value);
            match prefix {
                Some(XML_PREFIX) if uri != Some(XML_NAMESPACE) => {
                    return Err(NamespaceError::InvalidReservedBinding);
                }
                Some(XMLNS_PREFIX) => return Err(NamespaceError::InvalidReservedBinding),
                Some(_) if uri.is_none() => return Err(NamespaceError::InvalidReservedBinding),
                Some(_) | None if uri == Some(XML_NAMESPACE) || uri == Some(XMLNS_NAMESPACE) => {
                    return Err(NamespaceError::InvalidReservedBinding);
                }
                _ => {}
            }
            additions.push(Binding { prefix, uri });
        }
        let count = additions.len();
        self.bindings.extend(additions);
        Ok(count)
    }

    fn expand_attributes(
        &self,
        attributes: Vec<Attribute<'a>>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<ExpandedAttribute<'a>>, NamespaceError> {
        let mut expanded = Vec::new();
        for (index, attribute) in attributes.into_iter().enumerate() {
            if index % 16 == 15 {
                check_cancel(cancelled)?;
            }
            if Self::declaration(attribute).is_some() {
                continue;
            }
            let name = self.expand_attribute(attribute.name)?;
            if expanded.iter().any(|existing: &ExpandedAttribute<'_>| {
                existing.name.namespace_uri == name.namespace_uri
                    && existing.name.local_name == name.local_name
            }) {
                return Err(NamespaceError::DuplicateExpandedAttribute);
            }
            expanded.push(ExpandedAttribute {
                name,
                value: attribute.value,
            });
        }
        Ok(expanded)
    }

    fn resolve_event(
        &mut self,
        event: Event<'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<NamespaceEvent<'a>, NamespaceError> {
        match event {
            Event::StartElement { name, attributes } => {
                let count = self.push_declarations(&attributes, cancelled)?;
                let result = (|| {
                    Ok((
                        self.expand_element(name)?,
                        self.expand_attributes(attributes, cancelled)?,
                    ))
                })();
                let (name, attributes) = match result {
                    Ok(value) => value,
                    Err(error) => {
                        self.bindings.truncate(self.bindings.len() - count);
                        return Err(error);
                    }
                };
                self.frame_bindings.push(count);
                Ok(NamespaceEvent::StartElement { name, attributes })
            }
            Event::EmptyElement { name, attributes } => {
                let count = self.push_declarations(&attributes, cancelled)?;
                let result = (|| {
                    Ok(NamespaceEvent::EmptyElement {
                        name: self.expand_element(name)?,
                        attributes: self.expand_attributes(attributes, cancelled)?,
                    })
                })();
                self.bindings.truncate(self.bindings.len() - count);
                result
            }
            Event::EndElement { name } => {
                let name = self.expand_element(name)?;
                let count = self.frame_bindings.pop().unwrap_or(0);
                self.bindings.truncate(self.bindings.len() - count);
                Ok(NamespaceEvent::EndElement { name })
            }
            Event::Text(value) => Ok(NamespaceEvent::Text(value)),
            Event::Cdata(value) => Ok(NamespaceEvent::Cdata(value)),
        }
    }

    /// Reads the next namespace-resolved event.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError`] for XML errors, invalid bindings, undeclared prefixes, or
    /// duplicate expanded attribute names.
    pub fn next_event(&mut self) -> Result<Option<NamespaceEvent<'a>>, NamespaceError> {
        Ok(self.next_spanned_event()?.map(|spanned| spanned.value))
    }

    #[cfg(feature = "nsd")]
    pub(crate) fn next_event_cancellable(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<NamespaceEvent<'a>>, NamespaceError> {
        Ok(self
            .next_spanned_event_cancellable(cancelled)?
            .map(|spanned| spanned.value))
    }

    /// Reads the next namespace-resolved event with its original byte range.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError`] for XML errors, invalid bindings, undeclared prefixes, or
    /// duplicate expanded attribute names.
    pub fn next_spanned_event(
        &mut self,
    ) -> Result<Option<Spanned<NamespaceEvent<'a>>>, NamespaceError> {
        self.read_spanned_event(&mut || false)
    }

    fn read_spanned_event(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Spanned<NamespaceEvent<'a>>>, NamespaceError> {
        self.diagnostic_span = SourceSpan {
            start: self.offset(),
            end: self.offset(),
        };
        let event = self.reader.next_spanned_event().map_err(|error| {
            self.diagnostic_span = SourceSpan {
                start: error.offset,
                end: error.offset,
            };
            NamespaceError::Xml(error)
        })?;
        let Some(event) = event else {
            self.diagnostic_span = SourceSpan {
                start: self.offset(),
                end: self.offset(),
            };
            return Ok(None);
        };
        self.diagnostic_span = event.span;
        let resolved = Spanned {
            span: event.span,
            value: self.resolve_event(event.value, cancelled)?,
        };
        self.diagnostic_span = SourceSpan {
            start: self.offset(),
            end: self.offset(),
        };
        Ok(Some(resolved))
    }
}

impl<'a> Iterator for NamespaceReader<'a> {
    type Item = Result<NamespaceEvent<'a>, NamespaceError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_event() {
            Ok(Some(event)) => Some(Ok(event)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_prefixed_and_attribute_namespaces() {
        let input =
            br#"<SCL xmlns="urn:scl" xmlns:x="urn:ext" x:id="1"><IED name="A" x:mode="B"/></SCL>"#;
        let events = NamespaceReader::new(input)
            .expect("reader")
            .collect::<Result<Vec<_>, _>>()
            .expect("namespace resolution");
        let NamespaceEvent::StartElement { name, attributes } = &events[0] else {
            panic!("root start");
        };
        assert_eq!(name.namespace_uri, Some("urn:scl"));
        assert_eq!(attributes[0].name.namespace_uri, Some("urn:ext"));
        let NamespaceEvent::EmptyElement { name, attributes } = &events[1] else {
            panic!("IED element");
        };
        assert_eq!(name.namespace_uri, Some("urn:scl"));
        assert_eq!(attributes[0].name.namespace_uri, None);
        assert_eq!(attributes[1].name.namespace_uri, Some("urn:ext"));
    }

    #[test]
    fn restores_shadowed_namespace_after_element() {
        let input = br#"<a xmlns:p="one"><p:b xmlns:p="two"></p:b><p:c/></a>"#;
        let events = NamespaceReader::new(input)
            .expect("reader")
            .collect::<Result<Vec<_>, _>>()
            .expect("namespace resolution");
        let NamespaceEvent::StartElement { name, .. } = &events[1] else {
            panic!("p:b start");
        };
        assert_eq!(name.namespace_uri, Some("two"));
        let NamespaceEvent::EmptyElement { name, .. } = &events[3] else {
            panic!("p:c empty");
        };
        assert_eq!(name.namespace_uri, Some("one"));
    }

    #[test]
    fn rejects_unknown_reserved_and_duplicate_expanded_names() {
        for input in [
            br"<p:SCL/>".as_slice(),
            br#"<SCL xmlns:xml="wrong"/>"#.as_slice(),
            br#"<SCL xmlns:a="u" xmlns:b="u" a:x="1" b:x="2"/>"#.as_slice(),
        ] {
            assert!(
                NamespaceReader::new(input)
                    .expect("reader")
                    .collect::<Result<Vec<_>, _>>()
                    .is_err()
            );
        }
    }

    #[test]
    fn preserves_source_spans_during_namespace_resolution() {
        let input = br#"<SCL xmlns="urn:scl"><IED/></SCL>"#;
        let mut reader = NamespaceReader::new(input).expect("reader");
        let root = reader.next_spanned_event().expect("event").expect("root");
        let ied = reader.next_spanned_event().expect("event").expect("ied");
        assert_eq!(
            &input[root.span.start..root.span.end],
            br#"<SCL xmlns="urn:scl">"#
        );
        assert_eq!(&input[ied.span.start..ied.span.end], b"<IED/>");
    }
}
