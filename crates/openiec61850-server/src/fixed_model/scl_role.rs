//! Exact read/write permissions for one application-assigned role on a model snapshot.
use super::FixedMmsModel;
use crate::authorization::{
    AuthorizationDecision, AuthorizationDenyReason, AuthorizationPolicy, AuthorizationRequest,
    AuthorizedService,
};
use crate::data_set::DataSetScope;
use crate::report_control::AssociationId;
use alloc::{collections::BTreeSet, format, string::String};

/// Local role bound to canonical domain/item paths from one server model.
/// Rebuild when changing the model. The application authenticates and assigns roles.
/// An array permission covers the declared array, including indexed access.
pub struct SclRolePolicy {
    role: String,
    objects: BTreeSet<String>,
    revision: u64,
    read: BTreeSet<String>,
    write: BTreeSet<String>,
}

impl FixedMmsModel {
    /// Capture declared objects, their structured parents, and static named lists
    /// in this IED/access-point model. The initial permission set is empty.
    /// # Errors
    /// Invalid role or non-text object identity.
    pub fn scl_role_policy(&self, role: &str) -> Option<SclRolePolicy> {
        if role.is_empty() || role.len() > 128 || role.chars().any(char::is_control) {
            return None;
        }
        let mut objects = BTreeSet::new();
        for var in &self.variables {
            let domain = core::str::from_utf8(&var.domain).ok()?;
            let item = core::str::from_utf8(&var.item).ok()?;
            let mut parts = item.split('$');
            let (Some(ln), Some(fc)) = (parts.next(), parts.next()) else {
                continue;
            };
            let mut path = format!("{domain}/{ln}${fc}");
            for component in parts {
                path.push('$');
                path.push_str(component);
                objects.insert(path.clone());
            }
        }
        objects.extend(
            self.data_sets
                .definitions()
                .filter(|s| s.scope == DataSetScope::Static)
                .map(|s| s.reference.clone()),
        );
        Some(SclRolePolicy {
            role: role.into(),
            objects,
            revision: 0,
            read: BTreeSet::new(),
            write: BTreeSet::new(),
        })
    }
}
impl SclRolePolicy {
    /// Replace the complete role grant. An empty snapshot revokes all access.
    /// Stale revisions and unknown references reject the whole update.
    pub fn replace(&mut self, revision: u64, read: &[&str], write: &[&str]) -> bool {
        if revision <= self.revision
            || read.len() > self.objects.len()
            || write.len() > self.objects.len()
            || read.iter().chain(write).any(|p| !self.objects.contains(*p))
        {
            return false;
        }
        self.read = read.iter().map(|p| String::from(*p)).collect();
        self.write = write.iter().map(|p| String::from(*p)).collect();
        self.revision = revision;
        true
    }
    /// Evaluate one dispatch callback with the currently assigned role.
    pub fn allows(&self, role: &str, service: AuthorizedService, object: &str) -> bool {
        role == self.role
            && match service {
                AuthorizedService::Read => self.read.contains(object),
                AuthorizedService::Write => self.write.contains(object),
                _ => false,
            }
    }
    /// Bind this evaluation to the association and role established by the application.
    pub fn for_association<'a>(
        &'a self,
        association: AssociationId,
        role: &'a str,
    ) -> impl AuthorizationPolicy + 'a {
        struct Bound<'a>(&'a SclRolePolicy, AssociationId, &'a str);
        impl AuthorizationPolicy for Bound<'_> {
            fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
                if request.subject.association == self.1
                    && self
                        .0
                        .allows(self.2, request.service, request.object_reference)
                {
                    AuthorizationDecision::Permit
                } else {
                    AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny)
                }
            }
        }
        Bound(self, association, role)
    }
}
