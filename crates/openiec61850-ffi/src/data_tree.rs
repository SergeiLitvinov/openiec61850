//! Allocation-free C tree inspection over the original strict borrowed MMS Data decoder.
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850FrameSpan as Span, decode_status,
    ranges_overlap, valid_byte_range,
};
use core::{mem, slice};
use openiec61850_ber::decode_tlv;
use openiec61850_mms::data::{
    BorrowedData, DataError, DataLimits, decode_data_borrowed_with_limits,
};
#[cfg(test)]
mod tests;
/// Explicit whole-tree/forest limits. No allocation, callback, implicit defaults or format inference.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OpenIec61850DataTreeConfig {
    /// Whole input bytes, 1..=16 MiB, including all roots in forest mode.
    pub max_encoded_octets: usize,
    /// Recursive depth, 0..=32; root depth is zero. Select for the target's stack budget.
    pub max_depth: usize,
    /// Aggregate nodes including roots/containers, 1..=65536.
    pub max_nodes: usize,
    /// Maximum contents bytes of every primitive, 1..=max_encoded_octets.
    pub max_value_octets: usize,
}
impl OpenIec61850DataTreeConfig {
    fn valid(self) -> bool {
        (1..=16 * 1024 * 1024).contains(&self.max_encoded_octets)
            && self.max_depth <= 32
            && (1..=65536).contains(&self.max_nodes)
            && (1..=self.max_encoded_octets).contains(&self.max_value_octets)
    }
    fn limits(self, remaining: usize) -> DataLimits {
        DataLimits {
            max_encoded_size: self.max_encoded_octets,
            max_depth: self.max_depth,
            max_values: remaining,
            max_value_octets: self.max_value_octets,
        }
    }
}
/// One preorder node. No field holds a pointer; all unused scalar fields are zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850DataTreeNode {
    /// Native MMS Data tag: 1 Array,2 Structure,3 Boolean,4 BitString,5 Integer,6 Unsigned,
    /// 7 FloatingPoint,9 Octets,10 VisibleString,11 GeneralizedTime,12 BinaryTime,13 BCD,
    /// 14 BooleanArray,15 OID,16 MMSString,17 UTC. Unsupported tags refuse the entire input.
    pub kind: u32,
    /// Parent preorder index; SIZE_MAX for a root.
    pub parent: usize,
    /// First immediate child; SIZE_MAX for scalars or empty containers.
    pub first_child: usize,
    /// Next sibling preorder index; SIZE_MAX when last. Forest roots also form a sibling chain.
    pub next_sibling: usize,
    /// Exclusive preorder end of this subtree, including this node.
    pub subtree_end: usize,
    /// Number of immediate children, excluding descendants.
    pub children: usize,
    /// Exact original complete Data TLV, relative to this call's input start.
    pub encoded: crate::OpenIec61850FrameSpan,
    /// Exact original BER contents; bit strings include the unused-bit octet.
    pub content: crate::OpenIec61850FrameSpan,
    /// Integer/BCD i64; zero for other alternatives.
    pub integer: i64,
    /// Unsigned u64 or normalized Boolean zero/one; original Boolean octet remains in content.
    pub unsigned_value: u64,
    /// Original IEEE bits including NaN/negative zero, only for recognized formats below.
    pub ieee_bits: u64,
    /// 32 for 5-octet exponent=8, 64 for 9-octet exponent=11; zero for opaque formats.
    pub ieee_width: u32,
    /// BitString/BooleanArray padding count, zero for other types.
    pub unused_bits: u32,
}
/// Copied decode/query metadata. No exact error position is guessed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850DataTreeResult {
    /// 0 none,1 BER,2 Data value,3 unsupported Data type,4 resource limit,5 trailing data.
    pub diagnostic: u32,
    /// Complete root count, zero after malformed/resource refusal.
    pub roots: usize,
    /// Exact complete required node count on success/BUFFER_TOO_SMALL; zero after parse refusal.
    pub nodes: usize,
}
type Failure = (i32, u32);
fn failure(error: &DataError) -> Failure {
    match error {
        DataError::BerDecode(e) => (decode_status(*e), 1),
        DataError::UnsupportedTag(_) => (MALFORMED, 3),
        DataError::ResourceLimitExceeded { .. } => (RESOURCE, 4),
        DataError::TrailingData => (MALFORMED, 5),
        _ => (MALFORMED, 2),
    }
}
struct Walk<'a> {
    config: OpenIec61850DataTreeConfig,
    index: usize,
    nodes: Option<&'a mut [OpenIec61850DataTreeNode]>,
}
impl Walk<'_> {
    fn value(
        &mut self,
        data: BorrowedData<'_>,
        input: &[u8],
        offset: usize,
        parent: usize,
        last: bool,
    ) -> Result<(), Failure> {
        let index = self.index;
        if index >= self.config.max_nodes {
            return Err((RESOURCE, 4));
        }
        self.index += 1;
        let (tlv, rest) = decode_tlv(input).map_err(|e| (decode_status(e), 1))?;
        let length = input.len() - rest.len();
        let contents = length - tlv.value.len();
        let mut node = OpenIec61850DataTreeNode {
            kind: tlv.tag.number,
            parent,
            first_child: usize::MAX,
            next_sibling: usize::MAX,
            encoded: Span { offset, length },
            content: Span {
                offset: offset + contents,
                length: tlv.value.len(),
            },
            ..Default::default()
        };
        match data {
            BorrowedData::Array(children) | BorrowedData::Structure(children) => {
                node.children = children.len();
                if !children.is_empty() {
                    node.first_child = self.index;
                }
                let mut remaining = tlv.value;
                let mut position = offset + contents;
                for (i, child) in children.iter().enumerate() {
                    let (_, next) = decode_tlv(remaining).map_err(|e| (decode_status(e), 1))?;
                    self.value(child, remaining, position, index, i + 1 == children.len())?;
                    position += remaining.len() - next.len();
                    remaining = next;
                }
            }
            primitive => {
                if tlv.value.len() > self.config.max_value_octets {
                    return Err((RESOURCE, 4));
                }
                match primitive {
                    BorrowedData::Integer(v) | BorrowedData::Bcd(v) => node.integer = v,
                    BorrowedData::Unsigned(v) => node.unsigned_value = v,
                    BorrowedData::Boolean(v) => node.unsigned_value = u64::from(v),
                    BorrowedData::BitString(v) | BorrowedData::BooleanArray(v) => {
                        node.unused_bits = u32::from(v.unused_bits);
                    }
                    BorrowedData::FloatingPoint([8, bytes @ ..]) if bytes.len() == 4 => {
                        node.ieee_width = 32;
                        node.ieee_bits = u64::from(u32::from_be_bytes(
                            bytes.try_into().expect("checked IEEE32 width"),
                        ));
                    }
                    BorrowedData::FloatingPoint([11, bytes @ ..]) if bytes.len() == 8 => {
                        node.ieee_width = 64;
                        node.ieee_bits =
                            u64::from_be_bytes(bytes.try_into().expect("checked IEEE64 width"));
                    }
                    _ => {}
                }
            }
        }
        node.subtree_end = self.index;
        if !last {
            node.next_sibling = self.index;
        }
        if let Some(nodes) = self.nodes.as_mut() {
            nodes[index] = node;
        }
        Ok(())
    }
    fn input(&mut self, input: &[u8], forest: bool) -> Result<usize, Failure> {
        if input.len() > self.config.max_encoded_octets {
            return Err((RESOURCE, 4));
        }
        if !forest {
            let data =
                decode_data_borrowed_with_limits(input, self.config.limits(self.config.max_nodes))
                    .map_err(|e| failure(&e))?;
            self.value(data, input, 0, usize::MAX, true)?;
            return Ok(1);
        }
        let mut remaining = input;
        let mut roots = 0;
        while !remaining.is_empty() {
            let (_, next) = decode_tlv(remaining).map_err(|e| (decode_status(e), 1))?;
            let length = remaining.len() - next.len();
            let data = decode_data_borrowed_with_limits(
                &remaining[..length],
                self.config.limits(self.config.max_nodes - self.index),
            )
            .map_err(|e| failure(&e))?;
            self.value(
                data,
                remaining,
                input.len() - remaining.len(),
                usize::MAX,
                next.is_empty(),
            )?;
            roots += 1;
            remaining = next;
        }
        Ok(roots)
    }
}
unsafe fn decode(
    config: OpenIec61850DataTreeConfig,
    input: *const u8,
    length: usize,
    nodes: *mut OpenIec61850DataTreeNode,
    capacity: usize,
    result: *mut OpenIec61850DataTreeResult,
    forest: bool,
) -> i32 {
    let Some(bytes) = capacity.checked_mul(mem::size_of::<OpenIec61850DataTreeNode>()) else {
        return ARGUMENT;
    };
    let result_bytes = mem::size_of::<OpenIec61850DataTreeResult>();
    if !config.valid()
        || !valid_byte_range(input, length)
        || !valid_byte_range(nodes.cast(), bytes)
        || !valid_byte_range(result.cast(), result_bytes)
        || result.is_null()
        || !result.is_aligned()
        || (capacity != 0 && !nodes.is_aligned())
        || ranges_overlap(input, length, nodes.cast(), bytes)
        || ranges_overlap(input, length, result.cast(), result_bytes)
        || ranges_overlap(nodes.cast(), bytes, result.cast(), result_bytes)
    {
        return ARGUMENT;
    }
    let input = if length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input, length) }
    };
    let mut count = Walk {
        config,
        index: 0,
        nodes: None,
    };
    let roots = match count.input(input, forest) {
        Ok(roots) => roots,
        Err((status, diagnostic)) => {
            unsafe {
                result.write(OpenIec61850DataTreeResult {
                    diagnostic,
                    ..Default::default()
                });
            }
            return status;
        }
    };
    unsafe {
        result.write(OpenIec61850DataTreeResult {
            diagnostic: 0,
            roots,
            nodes: count.index,
        });
    }
    if capacity < count.index {
        return SMALL;
    }
    if count.index != 0 {
        // Both passes share exactly the same immutable input, limits and traversal. No callback,
        // owner change or further admission can intervene after complete preflight/capacity proof.
        let output = unsafe { slice::from_raw_parts_mut(nodes, count.index) };
        Walk {
            config,
            index: 0,
            nodes: Some(output),
        }
        .input(input, forest)
        .expect("validated immutable MMS Data tree");
    }
    0
}
/// Decode exactly one raw MMS Data TLV into a complete preorder tree without allocation or I/O.
/// Unknown alternatives refuse, opaque supported byte forms retain exact spans. Metadata writes:
/// invalid arguments preserve result/nodes; parse/resource failure writes diagnostic with zero
/// counts; BUFFER_TOO_SMALL writes complete required counts. Nodes are untouched on every failure
/// and unused capacity is preserved on success. Query with NULL nodes/capacity zero, then retry.
/// Spans address only the call input; nodes contain no pointers and may be copied/detached with an
/// exact copy of those input bytes. No implicit copy, borrowed handle or lifetime after input free.
/// Work is bounded by configured bytes/nodes/depth; both validation and traversal use bounded
/// recursion. Integer/Boolean/BER/Data policy is the existing shared strict decoder's policy.
/// # Safety
/// Stable immutable readable input; aligned writable node/result extents, mutually disjoint from
/// input and each other, including unused capacity. NULL only with zero extent; no concurrent
/// mutation/access to outputs or input. Pointer validity beyond these extents is the caller's duty.
/// # Panics
/// Only if the private deterministic preflight/emit invariant or immutable-input contract breaks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_mms_data_tree_decode(
    config: OpenIec61850DataTreeConfig,
    input: *const u8,
    length: usize,
    nodes: *mut OpenIec61850DataTreeNode,
    capacity: usize,
    result: *mut OpenIec61850DataTreeResult,
) -> i32 {
    unsafe { decode(config, input, length, nodes, capacity, result, false) }
}
/// Decode a sequence of complete MMS Data TLVs, e.g. GOOSE allData, as one bounded preorder forest.
/// No synthetic container is inserted. Roots have parent SIZE_MAX and an explicit sibling chain.
/// Empty input is an empty forest. Budgets/counts are aggregate across every root; a late invalid
/// root publishes no earlier tree. Unknown tags refuse. Spans are relative to this input, so add
/// the original GOOSE all_data.offset to address a frame. This does not apply subscriber policy.
/// # Safety
/// Same immutable-input/disjoint-output/alignment/lifetime contract as the single-tree decoder.
/// # Panics
/// Only if the same private deterministic preflight/emit invariant is violated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_mms_data_forest_decode(
    config: OpenIec61850DataTreeConfig,
    input: *const u8,
    length: usize,
    nodes: *mut OpenIec61850DataTreeNode,
    capacity: usize,
    result: *mut OpenIec61850DataTreeResult,
) -> i32 {
    unsafe { decode(config, input, length, nodes, capacity, result, true) }
}
