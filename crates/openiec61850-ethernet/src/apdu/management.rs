//! Read-only GOOSE directory queries over management APDUs.
mod link;
use super::{
    ApduError as E, ApduLimits, Class, Fields, Tag, Writer, add_field, complete_outer, context,
    decode_one, encoded_len, prepare_output, require_tag, unsigned, unsigned_len, validate_limits,
    validate_string, visible,
};
pub use link::ManagementLink;

/// One application's ordered control-block directory. Offsets start at `first_offset`.
#[derive(Clone, Copy)]
pub struct Directory<'a> {
    /// Identifier echoed by the command.
    pub control: &'a str,
    /// DataSet returned in successful answers.
    pub data_set: &'a str,
    /// Configuration revision of this snapshot.
    pub revision: u32,
    /// Offset assigned to the first member by the application.
    pub first_offset: u32,
    /// Member references in directory order.
    pub members: &'a [&'a str],
}

#[derive(Clone, Copy)]
enum Query {
    Reference,
    Number,
}
impl Query {
    fn tag(self) -> u8 {
        match self {
            Self::Reference => 0xa1,
            Self::Number => 0xa2,
        }
    }
}

#[derive(Clone, Copy)]
enum Item<'a> {
    Number(u32),
    Reference(&'a str),
    Missing,
}
impl Item<'_> {
    fn len(self) -> usize {
        match self {
            Self::Number(n) => unsigned_len(n),
            Self::Reference(s) => s.len(),
            Self::Missing => 1,
        }
    }
    fn write(self, w: &mut Writer<'_>) -> Result<(), E> {
        match self {
            Self::Number(n) => w.unsigned(0x80, n),
            Self::Reference(s) => w.field(0x81, s.as_bytes()),
            Self::Missing => w.unsigned(0x82, 1),
        }
    }
}

fn visit<'a>(
    mut data: &[u8],
    query: Query,
    dir: Option<Directory<'a>>,
    limits: ApduLimits,
    mut f: impl FnMut(Item<'a>) -> Result<(), E>,
) -> Result<(), E> {
    if data.is_empty() {
        return Err(E::EntryCount);
    }
    let mut count = 0;
    while !data.is_empty() {
        count += 1;
        if count > limits.max_entries {
            return Err(E::ResourceLimit(limits.max_entries));
        }
        let (tlv, rest) = decode_one(data, limits)?;
        let item = match query {
            Query::Reference => {
                let offset = unsigned(require_tag(tlv, Tag::new(Class::Universal, false, 2))?)?;
                dir.and_then(|d| {
                    d.members
                        .get(usize::try_from(offset.checked_sub(d.first_offset)?).ok()?)
                })
                .map(|&s| Item::Reference(s))
            }
            Query::Number => {
                let name = visible(
                    require_tag(tlv, Tag::new(Class::Universal, false, 26))?,
                    limits,
                )?;
                dir.and_then(|d| {
                    d.first_offset.checked_add(
                        u32::try_from(d.members.iter().position(|&s| s == name)?).ok()?,
                    )
                })
                .map(Item::Number)
            }
        };
        f(item.unwrap_or(Item::Missing))?;
        data = rest;
    }
    Ok(())
}

/// Answer GetGoReference or GetGOOSEElementNumber for an immutable directory.
/// Unknown control identifiers receive a global negative answer. Missing members
/// receive an individual error in request order. The caller selects the directory
/// and enforces access policy before invoking this function.
/// # Errors
/// Invalid input, unsupported command, ambiguous directory or insufficient storage.
/// On error the caller's output is preserved.
pub fn respond(
    input: &[u8],
    directory: Option<Directory<'_>>,
    limits: ApduLimits,
    out: &mut [u8],
) -> Result<usize, E> {
    validate_limits(input, limits)?;
    let outer = complete_outer(input, Tag::new(Class::Application, true, 0), limits)?;
    let mut fields = Fields::new(outer.value, limits);
    let state = unsigned(fields.required(context(false, 0))?)?;
    let request = fields.required(context(true, 1))?;
    fields.finish()?;
    let (service, trailing) = decode_one(request.value, limits)?;
    if !trailing.is_empty() {
        return Err(E::FieldOrder);
    }
    let query = if service.tag == context(true, 1) {
        Query::Reference
    } else if service.tag == context(true, 2) {
        Query::Number
    } else {
        return Err(E::UnexpectedTag);
    };
    let mut args = Fields::new(service.value, limits);
    let ident = visible(args.required(context(false, 0))?, limits)?;
    let keys = args.required(context(true, 1))?.value;
    args.finish()?;
    let dir = directory.filter(|d| d.control == ident);
    if let Some(d) = dir {
        validate_string(d.data_set, limits)?;
        if d.members.len() > limits.max_entries {
            return Err(E::ResourceLimit(limits.max_entries));
        }
        if let Some(last) = d.members.len().checked_sub(1) {
            d.first_offset
                .checked_add(u32::try_from(last).map_err(|_| E::LengthOverflow)?)
                .ok_or(E::LengthOverflow)?;
        }
        for (i, s) in d.members.iter().enumerate() {
            validate_string(s, limits)?;
            if d.members[..i].contains(s) {
                return Err(E::EntryCount);
            }
        }
    }
    let mut results = 0;
    visit(keys, query, dir, limits, |item| {
        results = add_field(results, item.len())?;
        Ok(())
    })?;
    let ident_len = encoded_len(ident.len())?;
    let positive = if let Some(d) = dir {
        add_field(encoded_len(d.data_set.len())?, results)?
    } else {
        0
    };
    let service_len = if let Some(d) = dir {
        add_field(add_field(ident_len, unsigned_len(d.revision))?, positive)?
    } else {
        add_field(ident_len, 1)?
    };
    let response_len = encoded_len(service_len)?;
    let content = add_field(encoded_len(unsigned_len(state))?, response_len)?;
    prepare_output(out, encoded_len(content)?, limits)?;
    let mut w = Writer::new(out);
    w.header(0x60, content)?;
    w.unsigned(0x80, state)?;
    w.header(0xa2, response_len)?;
    w.header(query.tag(), service_len)?;
    w.field(0x80, ident.as_bytes())?;
    if let Some(d) = dir {
        w.unsigned(0x81, d.revision)?;
        w.header(0xa2, positive)?;
        w.field(0x80, d.data_set.as_bytes())?;
        w.header(0xa1, results)?;
        visit(keys, query, dir, limits, |item| item.write(&mut w))?;
    } else {
        w.unsigned(0x83, 1)?;
    }
    Ok(w.position)
}

/// Member selectors in the order expected in a positive response.
#[derive(Clone, Copy)]
pub enum Selectors<'a> {
    /// GetGoReference offsets.
    Offsets(&'a [u32]),
    /// GetGOOSEElementNumber references.
    References(&'a [&'a str]),
}

/// Request identity and expected response shape.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// State identifier assigned by the requester.
    pub state_id: u32,
    /// Expected control-block identifier.
    pub control: &'a str,
    /// Ordered member selectors.
    pub selectors: Selectors<'a>,
}

/// A decoded directory lookup result.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lookup<'a> {
    /// Offset returned for a requested reference.
    Offset(u32),
    /// Reference returned for a requested offset.
    Reference(&'a str),
    /// Per-member error code reported by the peer.
    Error(u32),
}

/// Complete correlated response, borrowing the original APDU.
pub enum Reply<'a> {
    /// Peer reports that it does not support the service (only state ID is echoed).
    Unsupported,
    /// Control-wide error code and optional configuration revision.
    Negative {
        /// Global error code.
        reason: u32,
        /// Reported revision.
        revision: Option<u32>,
    },
    /// Ordered results, including per-member refusals.
    Positive {
        /// Reported revision.
        revision: Option<u32>,
        /// Returned DataSet name, if supplied.
        data_set: Option<&'a str>,
        /// Prevalidated responses.
        results: Results<'a>,
    },
}

/// Iterator over a previously validated, immutable result list.
pub struct Results<'a> {
    fields: Fields<'a>,
    query: Query,
    remaining: usize,
}

fn next_result<'a>(fields: &mut Fields<'a>, query: Query) -> Result<Lookup<'a>, E> {
    let value = fields.take()?.ok_or(E::EntryCount)?;
    if value.tag == context(false, 2) {
        return Ok(Lookup::Error(unsigned(value)?));
    }
    match query {
        Query::Number => Ok(Lookup::Offset(unsigned(require_tag(
            value,
            context(false, 0),
        )?)?)),
        Query::Reference => Ok(Lookup::Reference(visible(
            require_tag(value, context(false, 1))?,
            fields.limits,
        )?)),
    }
}

impl<'a> Iterator for Results<'a> {
    type Item = Lookup<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(
            next_result(&mut self.fields, self.query)
                .expect("validated immutable management result"),
        )
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for Results<'_> {}

impl Request<'_> {
    fn shape(self, limits: ApduLimits) -> Result<(Query, usize), E> {
        validate_limits(&[], limits)?;
        validate_string(self.control, limits)?;
        let (query, count) = match self.selectors {
            Selectors::Offsets(values) => (Query::Reference, values.len()),
            Selectors::References(values) => (Query::Number, values.len()),
        };
        if count == 0 {
            return Err(E::EntryCount);
        }
        if count > limits.max_entries {
            return Err(E::ResourceLimit(limits.max_entries));
        }
        Ok((query, count))
    }

    /// Encode the request after checking all selectors and the output capacity.
    /// # Errors
    /// Invalid identifier, empty or oversized request, or insufficient output.
    pub fn encode(self, limits: ApduLimits, out: &mut [u8]) -> Result<usize, E> {
        let (query, _) = self.shape(limits)?;
        let mut size = 0;
        match self.selectors {
            Selectors::Offsets(values) => {
                for &v in values {
                    size = add_field(size, unsigned_len(v))?;
                }
            }
            Selectors::References(values) => {
                for &v in values {
                    validate_string(v, limits)?;
                    size = add_field(size, v.len())?;
                }
            }
        }
        let service = add_field(encoded_len(self.control.len())?, size)?;
        let request = encoded_len(service)?;
        let content = add_field(encoded_len(unsigned_len(self.state_id))?, request)?;
        prepare_output(out, encoded_len(content)?, limits)?;
        let mut w = Writer::new(out);
        w.header(0x60, content)?;
        w.unsigned(0x80, self.state_id)?;
        w.header(0xa1, request)?;
        w.header(query.tag(), service)?;
        w.field(0x80, self.control.as_bytes())?;
        w.header(0xa1, size)?;
        match self.selectors {
            Selectors::Offsets(values) => {
                for &v in values {
                    w.unsigned(0x02, v)?;
                }
            }
            Selectors::References(values) => {
                for &v in values {
                    w.field(0x1a, v.as_bytes())?;
                }
            }
        }
        Ok(w.position)
    }

    /// Check the response against this request before exposing any result.
    /// # Errors
    /// Wrong state, service, control, result count or type, invalid BER or quota.
    pub fn reply(self, input: &[u8], limits: ApduLimits) -> Result<Reply<'_>, E> {
        validate_limits(input, limits)?;
        let (query, count) = self.shape(limits)?;
        let outer = complete_outer(input, Tag::new(Class::Application, true, 0), limits)?;
        let mut f = Fields::new(outer.value, limits);
        if unsigned(f.required(context(false, 0))?)? != self.state_id {
            return Err(E::FieldOrder);
        }
        let response = f.required(context(true, 2))?;
        f.finish()?;
        let mut f = Fields::new(response.value, limits);
        if let Some(null) = f.optional(context(false, 0))? {
            f.finish()?;
            if !null.value.is_empty() {
                return Err(E::FieldOrder);
            }
            return Ok(Reply::Unsupported);
        }
        let service = f.required(context(true, u32::from(query.tag() & 0x1f)))?;
        f.finish()?;
        let mut f = Fields::new(service.value, limits);
        if visible(f.required(context(false, 0))?, limits)? != self.control {
            return Err(E::FieldOrder);
        }
        let revision = f.optional(context(false, 1))?.map(unsigned).transpose()?;
        if let Some(reason) = f.optional(context(false, 3))? {
            f.finish()?;
            return Ok(Reply::Negative {
                reason: unsigned(reason)?,
                revision,
            });
        }
        let positive = f.required(context(true, 2))?;
        f.finish()?;
        let mut f = Fields::new(positive.value, limits);
        let data_set = f
            .optional(context(false, 0))?
            .map(|t| visible(t, limits))
            .transpose()?;
        let rows = f.required(context(true, 1))?;
        f.finish()?;
        let mut fields = Fields::new(rows.value, limits);
        for _ in 0..count {
            next_result(&mut fields, query)?;
        }
        fields.finish()?;
        Ok(Reply::Positive {
            revision,
            data_set,
            results: Results {
                fields: Fields::new(rows.value, limits),
                query,
                remaining: count,
            },
        })
    }
}
