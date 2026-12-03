//! Capture bounded file identities before Close deletes its association-owned handle.
use super::{AssociationId, FixedMmsModel, String, Vec, decode_confirmed_request};
use crate::files::FilePath;
use alloc::{borrow::ToOwned, vec};
use openiec61850_mms::file_service::{self as wire, BorrowedFileRequest as Q};

fn path(name: wire::BorrowedFileName<'_>) -> Option<String> {
    FilePath::wire_name(name)
        .ok()
        .map(|path| path.as_str().to_owned())
}

impl FixedMmsModel {
    pub(super) fn file_tracking_references(
        &self,
        request: &[u8],
        owner: AssociationId,
    ) -> Vec<String> {
        if self.tracking.is_none()
            || !decode_confirmed_request(request)
                .is_ok_and(|p| matches!(p.service.tag_number, 46 | 72..=77))
        {
            return Vec::new();
        }
        let Ok((_, query)) =
            wire::decode_file_request_borrowed(request, wire::FileLimits::default())
        else {
            return Vec::new();
        };
        match query {
            Q::Open { name, .. } | Q::Delete(name) => path(name).into_iter().collect(),
            Q::Read(handle) | Q::Close(handle) => self
                .files
                .as_ref()
                .and_then(|files| files.handle_reference(owner, handle))
                .map(ToOwned::to_owned)
                .into_iter()
                .collect(),
            Q::Obtain { destination, .. } => path(destination).into_iter().collect(),
            Q::Rename { current, new } => {
                [path(current), path(new)].into_iter().flatten().collect()
            }
            Q::Directory { specification, .. } => {
                vec![match specification {
                    Some(name) => path(name)
                        .unwrap_or_else(|| "$MMS/FileDirectory/invalid-specification".into()),
                    None => "$MMS/FileDirectory".into(),
                }]
            }
        }
    }
}
