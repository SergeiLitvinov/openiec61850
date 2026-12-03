//! Bounded retained root schemas, bound to one exclusively borrowed edit scope.
use super::{
    AsyncSettingGroupEdit, BorrowedType, ByteStream, CallerSettingGroupStep, Data, DataReference,
    DataSelection, IedError, IedWake, OwnedData, TypeLimits, state_error,
};
use crate::variable_access::type_description::{decode_type_borrowed, encode_type};
use alloc::vec::Vec;

/// Aggregate storage policy, additional to the edit's per-root type/Data quotas.
#[derive(Clone, Copy, Debug)]
pub struct SettingMetadataSnapshotLimits {
    /// Maximum number of declared distinct root references.
    pub max_entries: usize,
    /// Maximum total canonical encoded type bytes. Root names are separately bounded.
    pub max_retained_bytes: usize,
}
struct Root {
    reference: DataReference,
    schema: Vec<u8>,
}
/// Locally all-or-nothing metadata capture under the original continuous engineering lease.
/// The immutable schemas cannot move to another client or model. Drop releases only this
/// local borrow/storage; Confirm/Release remain on the original edit scope. No remote
/// atomicity or generation provenance is inferred from the caller's generation label.
pub struct AsyncSettingMetadataSnapshot<'capture, 'scope, 'client, S: ByteStream, W: IedWake<S>> {
    edit: &'capture mut AsyncSettingGroupEdit<'scope, 'client, S, W>,
    roots: Vec<Root>,
    generation: u64,
    retained_bytes: usize,
}
impl<'scope, 'client, S: ByteStream, W: IedWake<S>> AsyncSettingGroupEdit<'scope, 'client, S, W> {
    /// Sequentially capture distinct SG/SE root schemas, publishing only after all succeed.
    /// No metadata or values are exposed during partial capture. The fixed edit deadline
    /// and engineering lease remain in force; generation is an application label only.
    /// # Errors
    /// Empty/duplicate/cross-device roots, aggregate/per-root quotas, peer or operation stop.
    pub async fn metadata_snapshot<'capture>(
        &'capture mut self,
        references: &[DataReference],
        limits: SettingMetadataSnapshotLimits,
        generation: u64,
    ) -> Result<AsyncSettingMetadataSnapshot<'capture, 'scope, 'client, S, W>, IedError<S::Error>>
    {
        if references.is_empty()
            || references.len() > limits.max_entries
            || limits.max_retained_bytes == 0
        {
            return Err(IedError::Invalid("setting-group snapshot limits"));
        }
        self.lifecycle
            .preflight(CallerSettingGroupStep::Describe)
            .map_err(state_error)?;
        for (index, reference) in references.iter().enumerate() {
            self.scope(reference, false)?;
            if references[..index].contains(reference) {
                return Err(IedError::Invalid("duplicate setting-group snapshot root"));
            }
        }
        let mut roots = Vec::with_capacity(references.len());
        let mut retained_bytes = 0usize;
        for reference in references {
            self.scope(reference, false)?;
            let schema = self.describe(reference).await?;
            let remaining = limits.max_retained_bytes - retained_bytes;
            let types = TypeLimits {
                max_pdu_size: remaining.min(self.config.types.max_pdu_size),
                ..self.config.types
            };
            let mut wire = Vec::new();
            encode_type(&schema, types, &mut wire)
                .map_err(|_| IedError::Invalid("setting-group snapshot retention quota"))?;
            retained_bytes = retained_bytes
                .checked_add(wire.len())
                .filter(|bytes| *bytes <= limits.max_retained_bytes)
                .ok_or(IedError::Invalid("setting-group snapshot retention quota"))?;
            roots.push(Root {
                reference: reference.clone(),
                schema: wire,
            });
        }
        self.source()?;
        self.context
            .checkpoint()
            .map_err(super::MmsClientError::Stopped)?;
        Ok(AsyncSettingMetadataSnapshot {
            edit: self,
            roots,
            generation,
            retained_bytes,
        })
    }
}
impl<S: ByteStream, W: IedWake<S>> AsyncSettingMetadataSnapshot<'_, '_, '_, S, W> {
    /// Caller-supplied label; does not prove peer model version or permission.
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    /// Retained root count.
    pub fn len(&self) -> usize {
        self.roots.len()
    }
    /// Whether no schemas are present (successful captures are always nonempty).
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
    /// Total canonical encoded schema bytes, within the declared aggregate budget.
    pub const fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }
    fn root_index(&mut self, reference: &DataReference) -> Result<usize, IedError<S::Error>> {
        self.edit.scope(reference, false)?;
        self.roots
            .iter()
            .position(|root| root.reference == *reference)
            .ok_or(IedError::Invalid("setting-group root absent from snapshot"))
    }
    /// Borrow one retained root schema only while the original source and deadline are valid.
    /// # Errors
    /// Missing root, stopped operation, failed session or invalidated engineering lease.
    pub fn schema(
        &mut self,
        reference: &DataReference,
    ) -> Result<BorrowedType<'_>, IedError<S::Error>> {
        let index = self.root_index(reference)?;
        decode_type_borrowed(&self.roots[index].schema, self.edit.config.types)
            .map_err(|_| IedError::Invalid("retained setting-group schema"))
    }
    /// Read an explicitly selected retained root without another metadata query.
    /// # Errors
    /// Missing root, selection/result mismatch, source/deadline, peer or access failure.
    pub async fn read(
        &mut self,
        selection: &DataSelection,
    ) -> Result<OwnedData, IedError<S::Error>> {
        let index = self.root_index(selection.reference())?;
        let schema = decode_type_borrowed(&self.roots[index].schema, self.edit.config.types)
            .map_err(|_| IedError::Invalid("retained setting-group schema"))?;
        self.edit.read_schema(selection, schema).await
    }
    /// Stage an explicitly selected SE value against retained metadata without a new query.
    /// # Errors
    /// Missing root, selected type/range/quota, admitted Write budget, source or peer failure.
    pub async fn stage(
        &mut self,
        selection: &DataSelection,
        value: Data<'_>,
    ) -> Result<(), IedError<S::Error>> {
        let index = self.root_index(selection.reference())?;
        let schema = decode_type_borrowed(&self.roots[index].schema, self.edit.config.types)
            .map_err(|_| IedError::Invalid("retained setting-group schema"))?;
        self.edit.stage_schema(selection, value, schema).await
    }
}
