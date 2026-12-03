//! Native scalar/spans and whole-tree publication boundaries, using original synthetic bytes.
use super::*;
use std::ptr;
fn config() -> OpenIec61850DataTreeConfig {
    OpenIec61850DataTreeConfig {
        max_encoded_octets: 4096,
        max_depth: 16,
        max_nodes: 128,
        max_value_octets: 1024,
    }
}
const TREE: [u8; 16] = [
    0xa2, 14, 0x83, 1, 1, 0xa1, 5, 0x85, 1, 127, 0xa2, 0, 0xa1, 0, 0xa2, 0,
];
const SENTINEL: OpenIec61850DataTreeNode = OpenIec61850DataTreeNode {
    kind: 99,
    parent: 77,
    first_child: 77,
    next_sibling: 77,
    subtree_end: 77,
    children: 77,
    encoded: Span {
        offset: 77,
        length: 77,
    },
    content: Span {
        offset: 77,
        length: 77,
    },
    integer: 77,
    unsigned_value: 77,
    ieee_bits: 77,
    ieee_width: 77,
    unused_bits: 77,
};
fn call(
    input: &[u8],
    cfg: OpenIec61850DataTreeConfig,
    nodes: &mut [OpenIec61850DataTreeNode],
    forest: bool,
) -> (i32, OpenIec61850DataTreeResult) {
    let mut result = OpenIec61850DataTreeResult::default();
    let status = unsafe {
        decode(
            cfg,
            input.as_ptr(),
            input.len(),
            nodes.as_mut_ptr(),
            nodes.len(),
            &raw mut result,
            forest,
        )
    };
    (status, result)
}
#[test]
fn preorder_query_parent_children_sibling_subtrees_spans_and_detached_copy_are_exact() {
    let mut query = OpenIec61850DataTreeResult::default();
    assert_eq!(
        unsafe {
            openiec61850_mms_data_tree_decode(
                config(),
                TREE.as_ptr(),
                TREE.len(),
                ptr::null_mut(),
                0,
                &raw mut query,
            )
        },
        SMALL
    );
    assert_eq!((query.roots, query.nodes, query.diagnostic), (1, 7, 0));
    let mut nodes = [SENTINEL; 8];
    let (status, result) = call(&TREE, config(), &mut nodes[..6], false);
    assert_eq!(status, SMALL);
    assert_eq!(result, query);
    assert_eq!(nodes, [SENTINEL; 8]);
    let mut input = TREE.to_vec();
    let detached = input.clone();
    let (status, _) = call(&input, config(), &mut nodes, false);
    assert_eq!(status, 0);
    input.fill(0);
    drop(input);
    assert_eq!(nodes[7], SENTINEL);
    assert_eq!(
        nodes[..7].iter().map(|n| n.kind).collect::<Vec<_>>(),
        [2, 3, 1, 5, 2, 1, 2]
    );
    assert_eq!(
        nodes[..7].iter().map(|n| n.parent).collect::<Vec<_>>(),
        [usize::MAX, 0, 0, 2, 2, 0, 0]
    );
    assert_eq!(
        nodes[..7].iter().map(|n| n.subtree_end).collect::<Vec<_>>(),
        [7, 2, 5, 4, 5, 6, 7]
    );
    assert_eq!(
        nodes[..7]
            .iter()
            .map(|n| n.next_sibling)
            .collect::<Vec<_>>(),
        [usize::MAX, 2, 5, 4, usize::MAX, 6, usize::MAX]
    );
    assert_eq!(nodes[0].first_child, 1);
    assert_eq!(nodes[0].children, 4);
    assert_eq!(nodes[2].first_child, 3);
    assert_eq!(nodes[2].children, 2);
    for i in [1, 3, 4, 5, 6] {
        assert_eq!(nodes[i].first_child, usize::MAX);
        assert_eq!(nodes[i].children, 0);
    }
    for (node, (offset, length)) in
        nodes
            .iter()
            .zip([(0, 16), (2, 3), (5, 7), (7, 3), (10, 2), (12, 2), (14, 2)])
    {
        assert_eq!(node.encoded, Span { offset, length });
        assert_eq!(
            node.content,
            Span {
                offset: offset + 2,
                length: length - 2
            }
        );
        assert_eq!(u32::from(detached[offset] & 0x1f), node.kind);
    }
    assert_eq!(nodes[1].unsigned_value, 1);
    assert_eq!(nodes[3].integer, 127);
}
#[test]
fn native_integer_limits_boolean_padding_opaque_strings_and_ieee_bits_are_preserved() {
    let mut nodes = [SENTINEL; 2];
    for (input, kind, integer, unsigned) in [
        (vec![0x85, 8, 0x80, 0, 0, 0, 0, 0, 0, 0], 5, i64::MIN, 0),
        (
            vec![0x86, 9, 0, 255, 255, 255, 255, 255, 255, 255, 255],
            6,
            0,
            u64::MAX,
        ),
        (vec![0x83, 1, 1], 3, 0, 1),
        (vec![0x83, 1, 0], 3, 0, 0),
        (vec![0x8d, 1, 0xff], 13, -1, 0),
    ] {
        assert_eq!(call(&input, config(), &mut nodes, false).0, 0);
        assert_eq!(
            (nodes[0].kind, nodes[0].integer, nodes[0].unsigned_value),
            (kind, integer, unsigned)
        );
        assert_eq!(nodes[1], SENTINEL);
    }
    for bits in [0x8000_0000u32, 0x7f80_0000, 0xff80_0000, 0x7fc0_1234] {
        let mut input = vec![0x87, 5, 8];
        input.extend(bits.to_be_bytes());
        assert_eq!(call(&input, config(), &mut nodes, false).0, 0);
        assert_eq!(
            (nodes[0].ieee_width, nodes[0].ieee_bits),
            (32, u64::from(bits))
        );
    }
    for bits in [
        0x8000_0000_0000_0000u64,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_1234_5678_9abc,
    ] {
        let mut input = vec![0x87, 9, 11];
        input.extend(bits.to_be_bytes());
        assert_eq!(call(&input, config(), &mut nodes, false).0, 0);
        assert_eq!((nodes[0].ieee_width, nodes[0].ieee_bits), (64, bits));
    }
    for input in [
        vec![0x84, 3, 3, 0xab, 0xf8],
        vec![0x8e, 2, 1, 0xfe],
        vec![0x90, 4, 0xd0, 0x90, 0xff, 0],
        vec![0x89, 3, 0, 255, 0x80],
        vec![0x91, 8, 1, 2, 3, 4, 5, 6, 7, 8],
        vec![0x87, 3, 1, 2, 3],
    ] {
        assert_eq!(call(&input, config(), &mut nodes, false).0, 0);
        assert_eq!(
            nodes[0].content,
            Span {
                offset: 2,
                length: input.len() - 2
            }
        );
        assert_eq!(
            nodes[0].unused_bits,
            if input[0] == 0x84 {
                3
            } else {
                u32::from(input[0] == 0x8e)
            }
        );
        if input[0] == 0x87 {
            assert_eq!((nodes[0].ieee_width, nodes[0].ieee_bits), (0, 0));
        }
    }
}
#[test]
fn malformed_trailing_unknown_and_late_forest_refusals_publish_no_partial_nodes() {
    for end in 0..TREE.len() {
        let mut nodes = [SENTINEL; 8];
        let (status, result) = call(&TREE[..end], config(), &mut nodes, false);
        assert_ne!(status, 0);
        assert_ne!(status, SMALL);
        assert_eq!(result.nodes, 0);
        assert_ne!(result.diagnostic, 0);
        assert_eq!(nodes, [SENTINEL; 8]);
    }
    for (input, diagnostic) in [
        (vec![0x88, 0], 3),
        (vec![0x83, 0], 2),
        (vec![0x86, 1, 255], 2),
        (vec![0x84, 2, 3, 255], 2),
        (vec![0x83, 0x81, 1, 255], 1),
        (vec![0x83, 1, 255, 0x83, 1, 0], 5),
    ] {
        let mut nodes = [SENTINEL; 8];
        let (status, result) = call(&input, config(), &mut nodes, false);
        assert_ne!(status, 0);
        assert_eq!(result.diagnostic, diagnostic);
        assert_eq!(result.nodes, 0);
        assert_eq!(nodes, [SENTINEL; 8]);
    }
    let forest = [0x83, 1, 255, 0x88, 0];
    let mut nodes = [SENTINEL; 8];
    let (status, result) = call(&forest, config(), &mut nodes, true);
    assert_eq!(status, MALFORMED);
    assert_eq!(result.diagnostic, 3);
    assert_eq!(result.roots, 0);
    assert_eq!(nodes, [SENTINEL; 8]);
}
#[test]
fn complete_forest_budgets_are_aggregate_and_all_primitive_octets_are_bounded() {
    for cfg in [
        OpenIec61850DataTreeConfig {
            max_encoded_octets: 15,
            max_value_octets: 15,
            ..config()
        },
        OpenIec61850DataTreeConfig {
            max_depth: 0,
            ..config()
        },
        OpenIec61850DataTreeConfig {
            max_nodes: 6,
            ..config()
        },
    ] {
        let mut nodes = [SENTINEL; 8];
        let (status, result) = call(&TREE, cfg, &mut nodes, false);
        assert_eq!(status, RESOURCE);
        assert_eq!((result.roots, result.nodes, result.diagnostic), (0, 0, 4));
        assert_eq!(nodes, [SENTINEL; 8]);
    }
    let mut nodes = [SENTINEL; 8];
    let cfg = OpenIec61850DataTreeConfig {
        max_value_octets: 1,
        ..config()
    };
    assert_eq!(call(&[0x85, 2, 0, 128], cfg, &mut nodes, false).0, RESOURCE);
    assert_eq!(nodes, [SENTINEL; 8]);
    let cfg = OpenIec61850DataTreeConfig {
        max_nodes: 2,
        ..config()
    };
    let forest = [0x83, 1, 0, 0x83, 1, 0, 0x83, 1, 0];
    assert_eq!(call(&forest, cfg, &mut nodes, true).0, RESOURCE);
    assert_eq!(nodes, [SENTINEL; 8]);
    let (status, result) = call(&[], config(), &mut [], true);
    assert_eq!(status, 0);
    assert_eq!((result.roots, result.nodes), (0, 0));
    let (status, result) = call(
        &[0xa1, 0],
        OpenIec61850DataTreeConfig {
            max_depth: 0,
            max_nodes: 1,
            ..config()
        },
        &mut nodes,
        false,
    );
    assert_eq!(status, 0);
    assert_eq!(result.nodes, 1);
    assert_eq!(nodes[0].children, 0);
}
#[test]
fn invalid_arguments_alias_capacity_tail_null_alignment_and_overflow_preserve_every_output() {
    let mut nodes = [SENTINEL; 8];
    let sentinel = OpenIec61850DataTreeResult {
        diagnostic: 77,
        roots: 77,
        nodes: 77,
    };
    let mut result = sentinel;
    let cfg = OpenIec61850DataTreeConfig {
        max_nodes: 0,
        ..config()
    };
    assert_eq!(
        unsafe {
            openiec61850_mms_data_tree_decode(
                cfg,
                TREE.as_ptr(),
                TREE.len(),
                nodes.as_mut_ptr(),
                8,
                &raw mut result,
            )
        },
        ARGUMENT
    );
    assert_eq!(result, sentinel);
    assert_eq!(nodes, [SENTINEL; 8]);
    for (input, length, output, capacity, out) in [
        (ptr::null(), 1, nodes.as_mut_ptr(), 8, &raw mut result),
        (
            TREE.as_ptr(),
            TREE.len(),
            ptr::null_mut(),
            1,
            &raw mut result,
        ),
        (
            TREE.as_ptr(),
            TREE.len(),
            nodes.as_mut_ptr(),
            usize::MAX,
            &raw mut result,
        ),
        (
            TREE.as_ptr(),
            TREE.len(),
            nodes.as_mut_ptr(),
            8,
            ptr::null_mut(),
        ),
        (
            TREE.as_ptr(),
            TREE.len(),
            nodes.as_mut_ptr(),
            8,
            nodes[7..].as_mut_ptr().cast(),
        ),
        (
            nodes[7..].as_ptr().cast(),
            1,
            nodes.as_mut_ptr(),
            8,
            &raw mut result,
        ),
        (
            TREE.as_ptr(),
            TREE.len(),
            nodes.as_mut_ptr().cast::<u8>().wrapping_add(1).cast(),
            1,
            &raw mut result,
        ),
        (
            TREE.as_ptr(),
            TREE.len(),
            nodes.as_mut_ptr(),
            8,
            ptr::from_mut(&mut result)
                .cast::<u8>()
                .wrapping_add(1)
                .cast(),
        ),
    ] {
        assert_eq!(
            unsafe {
                openiec61850_mms_data_tree_decode(config(), input, length, output, capacity, out)
            },
            ARGUMENT
        );
        assert_eq!(result, sentinel);
        assert_eq!(nodes, [SENTINEL; 8]);
    }
}
