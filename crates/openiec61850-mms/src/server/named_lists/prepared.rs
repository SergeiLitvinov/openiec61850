//! Same original named-list authorization with exclusive prepared model candidates.
use super::{CallerNamedListError, CallerNamedListRegistry, NamedAccessPolicy, ObjectName};
use crate::{
    data::BorrowedDataValues,
    server::{
        CallerMmsAccessPolicy, CallerMmsModel, CallerMmsPreparedWrite, CallerMmsWriteBuffer,
        CallerMmsWriteLimits,
    },
};
impl CallerNamedListRegistry<'_, '_> {
    /// Stage a visible named-set Write with its original list/batch/member permissions.
    /// The result borrows this registry's immutable definition and the original model/scratch,
    /// so definition/model changes cannot invalidate the selection before commit/publication.
    /// No callback runs after successful preparation; dropping the result changes no model/list.
    /// Server reply capacity and authenticated association binding remain explicit.
    /// # Errors
    /// Invisible/missing list, selected-write staging/schema/space/overlap error or access denial.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent original model, visibility, candidates and policy retain their lifetimes"
    )]
    pub fn prepare_named_selected_authorized_write<
        'registry,
        'model,
        'rows,
        'name,
        'schema,
        'values,
        'scratch,
        'memory,
    >(
        &'registry self,
        model: &'model mut CallerMmsModel<'rows, 'name, 'schema, 'values>,
        name: ObjectName<'_>,
        association: u64,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &'scratch mut [CallerMmsWriteBuffer<'memory>],
        policy: &mut impl CallerMmsAccessPolicy,
    ) -> Result<
        CallerMmsPreparedWrite<
            'model,
            'rows,
            'name,
            'schema,
            'values,
            'registry,
            'scratch,
            'memory,
        >,
        CallerNamedListError,
    > {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        model
            .prepare_selected_authorized_write(
                list.definition.variables,
                values,
                limits,
                scratch,
                &mut NamedAccessPolicy {
                    list,
                    association,
                    policy,
                },
            )
            .map_err(CallerNamedListError::Model)
    }
}
