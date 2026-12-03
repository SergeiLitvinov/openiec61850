//! Deny-by-default application authorization boundary.
//!
//! Standard baseline: project IEC 62351 threat model; authorization semantics are deployment
//! policy and not inferred from successful ACSE or TLS authentication.

#[cfg(test)]
use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::report_control::AssociationId;

/// Authenticated evidence bound to an association.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuthenticationEvidence {
    /// ACSE authentication completed successfully.
    pub acse: bool,
    /// TLS peer authentication completed successfully.
    pub tls: bool,
}

/// Non-secret subject presented to an authorization policy.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AuthorizationSubject<'a> {
    /// Stable local association identifier.
    pub association: AssociationId,
    /// Validated principal, absent for an unauthenticated association.
    pub principal: Option<&'a str>,
    /// Authentication mechanisms actually completed for this association.
    pub evidence: AuthenticationEvidence,
}

impl fmt::Debug for AuthorizationSubject<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationSubject")
            .field("association", &self.association)
            .field("principal", &self.principal.map(|_| "[REDACTED]"))
            .field("evidence", &self.evidence)
            .finish()
    }
}

/// Protected IEC 61850 operation family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizedService {
    /// Invoke application policy for MMS Conclude; transport release remains possible.
    AssociationClose,
    /// Read process or configuration data.
    Read,
    /// Write process or configuration data.
    Write,
    /// Create, delete, or modify a data set.
    DataSetManage,
    /// Configure or trigger reporting.
    Report,
    /// Query logs.
    LogRead,
    /// Select or operate a control object.
    Control,
    /// Edit or activate a setting group.
    SettingGroup,
    /// Read a file or directory.
    FileRead,
    /// Upload, rename, or delete a file.
    FileWrite,
}

/// One authorization request at an ACSI/server dispatch boundary.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AuthorizationRequest<'a> {
    /// Authenticated association subject.
    pub subject: AuthorizationSubject<'a>,
    /// Requested operation family.
    pub service: AuthorizedService,
    /// Canonical ACSI object or file reference.
    pub object_reference: &'a str,
}

impl fmt::Debug for AuthorizationRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRequest")
            .field("subject", &self.subject)
            .field("service", &self.service)
            .field("object_reference", &"[REDACTED]")
            .finish()
    }
}

/// Stable reason for denying an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationDenyReason {
    /// No permit rule matched.
    DefaultDeny,
    /// An explicit deny rule matched.
    ExplicitDeny,
    /// The subject lacks required authentication evidence.
    InsufficientAuthentication,
}

/// Authorization result; callers must handle denial explicitly.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationDecision {
    /// Permit this single operation.
    Permit,
    /// Deny this single operation.
    Deny(AuthorizationDenyReason),
}

/// Application authorization policy.
pub trait AuthorizationPolicy {
    /// Evaluates one operation without treating authentication as authorization.
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision;
}

/// Safe default policy used when a deployment did not configure authorization.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAll;

impl AuthorizationPolicy for DenyAll {
    fn authorize(&self, _request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny)
    }
}

/// Rule effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationEffect {
    /// Permit matching requests unless an explicit deny also matches.
    Permit,
    /// Deny matching requests; deny always wins.
    Deny,
}

/// One bounded exact-service and object-prefix rule.
#[derive(Clone, Eq, PartialEq)]
pub struct AuthorizationRule {
    /// Permit or deny effect.
    pub effect: AuthorizationEffect,
    /// Principal required by this rule; `None` matches any principal.
    pub principal: Option<String>,
    /// Exact protected operation family.
    pub service: AuthorizedService,
    /// Canonical object-reference prefix, or empty to match every object.
    pub object_prefix: String,
    /// Require ACSE authentication.
    pub require_acse: bool,
    /// Require TLS peer authentication.
    pub require_tls: bool,
}

impl fmt::Debug for AuthorizationRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRule")
            .field("effect", &self.effect)
            .field("principal", &self.principal.as_ref().map(|_| "[REDACTED]"))
            .field("service", &self.service)
            .field("object_prefix", &"[REDACTED]")
            .field("require_acse", &self.require_acse)
            .field("require_tls", &self.require_tls)
            .finish()
    }
}

/// Bounds for the local rule-set policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizationLimits {
    /// Maximum rules.
    pub max_rules: usize,
    /// Maximum principal bytes in a rule or request.
    pub max_principal_octets: usize,
    /// Maximum object-reference bytes in a rule or request.
    pub max_object_reference_octets: usize,
}

impl Default for AuthorizationLimits {
    fn default() -> Self {
        Self {
            max_rules: 1024,
            max_principal_octets: 256,
            max_object_reference_octets: 256,
        }
    }
}

/// Rule-set construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationError {
    /// One or more limits are zero.
    InvalidLimits,
    /// Rule capacity is exhausted.
    RuleLimit(usize),
    /// Principal exceeds its configured bound or contains control characters.
    InvalidPrincipal,
    /// Object prefix exceeds its configured bound or contains control characters.
    InvalidObjectReference,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid authorization limits"),
            Self::RuleLimit(limit) => write!(formatter, "authorization rule limit {limit}"),
            Self::InvalidPrincipal => formatter.write_str("invalid authorization principal"),
            Self::InvalidObjectReference => {
                formatter.write_str("invalid authorization object reference")
            }
        }
    }
}

impl Error for AuthorizationError {}

/// Deterministic bounded rule policy with default deny and deny precedence.
#[derive(Clone, Debug)]
pub struct RuleSetAuthorization {
    limits: AuthorizationLimits,
    rules: Vec<AuthorizationRule>,
}

impl RuleSetAuthorization {
    /// Creates an empty deny-by-default rule set.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::InvalidLimits`] for zero bounds.
    pub fn new(limits: AuthorizationLimits) -> Result<Self, AuthorizationError> {
        if limits.max_rules == 0
            || limits.max_principal_octets == 0
            || limits.max_object_reference_octets == 0
        {
            return Err(AuthorizationError::InvalidLimits);
        }
        Ok(Self {
            limits,
            rules: Vec::new(),
        })
    }

    /// Adds one validated rule atomically.
    ///
    /// # Errors
    ///
    /// Returns a capacity or field-validation error without changing the policy.
    pub fn add_rule(&mut self, rule: AuthorizationRule) -> Result<(), AuthorizationError> {
        if self.rules.len() == self.limits.max_rules {
            return Err(AuthorizationError::RuleLimit(self.limits.max_rules));
        }
        if rule.principal.as_deref().is_some_and(|principal| {
            principal.len() > self.limits.max_principal_octets || unsafe_text(principal)
        }) {
            return Err(AuthorizationError::InvalidPrincipal);
        }
        if rule.object_prefix.len() > self.limits.max_object_reference_octets
            || unsafe_text(&rule.object_prefix)
        {
            return Err(AuthorizationError::InvalidObjectReference);
        }
        self.rules.push(rule);
        Ok(())
    }

    /// Returns configured rules in evaluation-independent order.
    pub fn rules(&self) -> impl ExactSizeIterator<Item = &AuthorizationRule> {
        self.rules.iter()
    }
}

impl AuthorizationPolicy for RuleSetAuthorization {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        if request.subject.principal.is_some_and(|principal| {
            principal.len() > self.limits.max_principal_octets || unsafe_text(principal)
        }) || request.object_reference.len() > self.limits.max_object_reference_octets
            || unsafe_text(request.object_reference)
        {
            return AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny);
        }

        let mut permitted = false;
        let mut authentication_insufficient = false;
        for rule in self.rules.iter().filter(|rule| {
            rule.service == request.service
                && request.object_reference.starts_with(&rule.object_prefix)
                && rule
                    .principal
                    .as_deref()
                    .is_none_or(|principal| request.subject.principal == Some(principal))
        }) {
            if (rule.require_acse && !request.subject.evidence.acse)
                || (rule.require_tls && !request.subject.evidence.tls)
            {
                authentication_insufficient = true;
                continue;
            }
            match rule.effect {
                AuthorizationEffect::Deny => {
                    return AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny);
                }
                AuthorizationEffect::Permit => permitted = true,
            }
        }
        if permitted {
            AuthorizationDecision::Permit
        } else if authentication_insufficient {
            AuthorizationDecision::Deny(AuthorizationDenyReason::InsufficientAuthentication)
        } else {
            AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny)
        }
    }
}

fn unsafe_text(value: &str) -> bool {
    value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(principal: Option<&str>, tls: bool) -> AuthorizationRequest<'_> {
        AuthorizationRequest {
            subject: AuthorizationSubject {
                association: AssociationId(7),
                principal,
                evidence: AuthenticationEvidence { acse: true, tls },
            },
            service: AuthorizedService::Control,
            object_reference: "IED1LD0/CSWI1.Pos",
        }
    }

    fn rule(effect: AuthorizationEffect, prefix: &str) -> AuthorizationRule {
        AuthorizationRule {
            effect,
            principal: Some("operator-a".to_owned()),
            service: AuthorizedService::Control,
            object_prefix: prefix.to_owned(),
            require_acse: true,
            require_tls: true,
        }
    }

    #[test]
    fn authorization_debug_redacts_principal_and_object_references() {
        let request = request(Some("operator-a"), true);
        let rule = rule(AuthorizationEffect::Permit, "IED1LD0/");
        let mut policy = RuleSetAuthorization::new(AuthorizationLimits::default()).unwrap();
        policy.add_rule(rule.clone()).unwrap();
        for text in [
            alloc::format!("{request:?}"),
            alloc::format!("{request:#?}"),
            alloc::format!("{rule:?}"),
            alloc::format!("{policy:#?}"),
        ] {
            assert!(!text.contains("operator-a"));
            assert!(!text.contains("IED1LD0"));
            assert_eq!(text.matches("[REDACTED]").count(), 2);
            assert!(text.contains("Control"));
        }
        assert_eq!(policy.authorize(request), AuthorizationDecision::Permit);
    }

    #[test]
    fn empty_policy_and_missing_tls_deny_by_default() {
        let mut policy = RuleSetAuthorization::new(AuthorizationLimits::default()).expect("policy");
        assert_eq!(
            policy.authorize(request(Some("operator-a"), true)),
            AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny)
        );
        policy
            .add_rule(rule(AuthorizationEffect::Permit, "IED1LD0/"))
            .expect("rule");
        assert_eq!(
            policy.authorize(request(Some("operator-a"), false)),
            AuthorizationDecision::Deny(AuthorizationDenyReason::InsufficientAuthentication)
        );
    }

    #[test]
    fn explicit_deny_wins_over_permit_independent_of_order() {
        let mut policy = RuleSetAuthorization::new(AuthorizationLimits::default()).expect("policy");
        policy
            .add_rule(rule(AuthorizationEffect::Permit, "IED1LD0/"))
            .expect("permit");
        policy
            .add_rule(rule(AuthorizationEffect::Deny, "IED1LD0/CSWI1"))
            .expect("deny");
        assert_eq!(
            policy.authorize(request(Some("operator-a"), true)),
            AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
        );
    }

    #[test]
    fn authenticated_matching_principal_is_permitted() {
        let mut policy = RuleSetAuthorization::new(AuthorizationLimits::default()).expect("policy");
        policy
            .add_rule(rule(AuthorizationEffect::Permit, "IED1LD0/"))
            .expect("permit");
        assert_eq!(
            policy.authorize(request(Some("operator-a"), true)),
            AuthorizationDecision::Permit
        );
        assert_eq!(
            policy.authorize(request(Some("operator-b"), true)),
            AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny)
        );
    }

    #[test]
    fn invalid_rule_does_not_change_policy() {
        let mut policy = RuleSetAuthorization::new(AuthorizationLimits::default()).expect("policy");
        let invalid = rule(AuthorizationEffect::Permit, "IED1\nsecret");
        assert_eq!(
            policy.add_rule(invalid),
            Err(AuthorizationError::InvalidObjectReference)
        );
        assert_eq!(policy.rules().len(), 0);
    }
}
