use super::*;

fn sentinel() -> OpenIec61850SclInputInspection {
    OpenIec61850SclInputInspection {
        input: 999,
        source: OpenIec61850FrameSpan::default(),
        state: 99,
        issue: 99,
        control: 999,
        data_set: 999,
        member: 999,
    }
}
#[test]
fn mixed_inspection_is_copied_and_bad_rows_do_not_mask_valid_rows() {
    let source = source().replace("doName=\"Mod\" fc=\"ST\"", "doName=\"Mod\" fc=\"MX\"").replace("</Inputs>",
        "<ExtRef iedName=\"absent\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\"/><ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" serviceType=\"MMS\" srcCBName=\"report\"/></Inputs>");
    let graph = create(source.as_bytes());
    let mut required = 999;
    let mut rows = [sentinel(); 5];
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_inspect_inputs(
                graph,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &raw mut required,
            )
        },
        SMALL
    );
    assert_eq!(required, 4);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_inspect_inputs(
                graph,
                ptr::null(),
                0,
                rows.as_mut_ptr(),
                rows.len(),
                &raw mut required,
            )
        },
        0
    );
    assert_eq!(rows.map(|row| row.state), [1, 2, 0, 3, 99]);
    assert_eq!(rows[2].issue, 3);
    assert_eq!(rows[2].input, 2);
    assert_eq!(
        rows[2].source.offset,
        source.find("<ExtRef iedName=\"absent\"").unwrap()
    );
    assert_eq!(rows[1].control, usize::MAX);
    assert_eq!(
        (rows[3].control, rows[3].data_set, rows[3].member),
        (0, 0, 0)
    );
    assert_eq!(rows[4], sentinel());
    unsafe { openiec61850_scl_engineering_destroy(graph) };
    assert_eq!(rows[3].state, 3);
}
#[test]
fn invalid_selections_and_aliases_preserve_all_outputs() {
    let graph = create(source().as_bytes());
    let mut rows = [sentinel(); 2];
    let mut required = 999;
    let choice = crate::OpenIec61850SclInputSelection { input: 2, index: 0 };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_inspect_inputs(
                graph,
                &raw const choice,
                1,
                rows.as_mut_ptr(),
                2,
                &raw mut required,
            )
        },
        MALFORMED
    );
    assert_eq!(rows, [sentinel(); 2]);
    assert_eq!(required, 999);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_inspect_inputs(
                graph,
                ptr::null(),
                0,
                rows.as_mut_ptr(),
                2,
                rows.as_mut_ptr().cast(),
            )
        },
        ARGUMENT
    );
    assert_eq!(rows, [sentinel(); 2]);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_inspect_inputs(
                graph,
                ptr::null(),
                1,
                rows.as_mut_ptr(),
                2,
                &raw mut required,
            )
        },
        ARGUMENT
    );
    assert_eq!(required, 999);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_inspect_inputs(
                graph,
                ptr::null(),
                0,
                graph.cast(),
                2,
                &raw mut required,
            )
        },
        ARGUMENT
    );
    assert_eq!(required, 999);
    unsafe { openiec61850_scl_engineering_destroy(graph) };
}
