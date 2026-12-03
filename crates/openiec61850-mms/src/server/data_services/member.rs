//! Preserve original indices after aggregate admission while reusing singleton transactions.
use crate::server::{CallerMmsAccessBatch, CallerMmsAccessPolicy, CallerMmsAccessRequest};

/// Keep original member indices after the common engine has admitted the complete batch.
pub(in crate::server) struct AdmittedBatch<'a, P>(pub &'a mut P);
impl<P: CallerMmsAccessPolicy> CallerMmsAccessPolicy for AdmittedBatch<'_, P> {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
        self.0.authorize_member(request)
    }
}

pub(in crate::server) struct Member<'a, P> {
    pub policy: &'a mut P,
    pub index: usize,
}
impl<P: CallerMmsAccessPolicy> CallerMmsAccessPolicy for Member<'_, P> {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, mut request: CallerMmsAccessRequest<'_>) -> bool {
        request.index = self.index;
        self.policy.authorize_member(request)
    }
}
