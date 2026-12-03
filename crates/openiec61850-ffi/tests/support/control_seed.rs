//! Original fixture export to plain caller-owned CO declarations.
use core::ptr;
use openiec61850_ffi::*;
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
struct Attribute {
    role: u32,
    domain: Vec<u8>,
    item: Vec<u8>,
    schema: Vec<u8>,
}
pub(crate) struct OwnedPlan {
    mode: u32,
    _storage: Vec<Attribute>,
    pub(crate) rows: Vec<OpenIec61850ArenaControlPlanAttribute>,
}
impl OwnedPlan {
    pub(crate) fn new(plan: *const OpenIec61850SclControlPlan) -> Self {
        let mut info = OpenIec61850SclControlPlanInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_control_plan_info(plan, &raw mut info) },
            0
        );
        let mut storage = Vec::new();
        for i in 0..info.attributes {
            let mut row = OpenIec61850SclControlAttributeInfo::default();
            assert_eq!(
                unsafe { openiec61850_scl_control_plan_attribute_info(plan, i, &raw mut row) },
                0
            );
            let copy = |field, length| {
                let mut bytes = vec![0; length];
                let mut used = 0;
                assert_eq!(
                    unsafe {
                        openiec61850_scl_control_plan_copy(
                            plan,
                            field,
                            i,
                            bytes.as_mut_ptr(),
                            length,
                            &raw mut used,
                        )
                    },
                    0
                );
                assert_eq!(used, length);
                bytes
            };
            storage.push(Attribute {
                role: row.role,
                domain: copy(2, row.domain_octets),
                item: copy(3, row.item_octets),
                schema: copy(4, row.type_octets),
            });
        }
        let rows = storage
            .iter()
            .map(|a| OpenIec61850ArenaControlPlanAttribute {
                role: a.role,
                domain: span(&a.domain),
                item: span(&a.item),
                schema: span(&a.schema),
            })
            .collect();
        Self {
            mode: info.mode,
            _storage: storage,
            rows,
        }
    }
    pub(crate) fn descriptor(&self) -> OpenIec61850ArenaControlPlan {
        OpenIec61850ArenaControlPlan {
            mode: self.mode,
            maximum_encoded_bytes: 65536,
            attributes: self.rows.as_ptr(),
            count: self.rows.len(),
        }
    }
}
pub(crate) fn plans(plan: *const OpenIec61850SclCallerPlan, count: usize) -> Vec<OwnedPlan> {
    (0..count)
        .map(|i| {
            let mut child = ptr::null_mut();
            assert_eq!(
                unsafe { openiec61850_scl_caller_plan_control(plan, i, &raw mut child) },
                0
            );
            let result = OwnedPlan::new(child);
            unsafe { openiec61850_scl_control_plan_destroy(child) };
            result
        })
        .collect()
}
