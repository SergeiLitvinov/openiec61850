//! Allocation is limited to output/decoded result materialization.
use super::{
    BorrowedApplicationEntityIdentity, BorrowedApplicationEntityQualifier,
    BorrowedApplicationProcessTitle, BorrowedAssociateRequest, BorrowedAssociateResponse,
    BorrowedAuthentication, BorrowedAuthenticationValue, BorrowedContextNames,
    BorrowedDirectoryName, BorrowedExternal, BorrowedExternals, BorrowedRelativeDistinguishedName,
    DecodedBorrowedAssociateRequest, DecodedBorrowedAssociateResponse,
};
use crate::directory::{BorrowedAttributes, BorrowedRdns};
impl<'a> BorrowedApplicationEntityIdentity<'a> {
    pub(crate) fn from_owned(value: &'a crate::ApplicationEntityIdentity<'a>) -> Self {
        Self {
            ap_title: value.ap_title.as_ref().map(|title| match title {
                crate::ApplicationProcessTitle::Form1(name) => {
                    BorrowedApplicationProcessTitle::Form1(BorrowedDirectoryName {
                        rdns: BorrowedRdns::from_owned(&name.rdns),
                    })
                }
                crate::ApplicationProcessTitle::Form2(oid) => {
                    BorrowedApplicationProcessTitle::Form2(oid.as_borrowed())
                }
            }),
            ae_qualifier: value
                .ae_qualifier
                .as_ref()
                .map(|qualifier| match qualifier {
                    crate::ApplicationEntityQualifier::Form1(rdn) => {
                        BorrowedApplicationEntityQualifier::Form1(
                            BorrowedRelativeDistinguishedName {
                                attributes: BorrowedAttributes::from_owned(&rdn.attributes),
                            },
                        )
                    }
                    crate::ApplicationEntityQualifier::Form2(value) => {
                        BorrowedApplicationEntityQualifier::Form2(*value)
                    }
                }),
            ap_invocation_identifier: value.ap_invocation_identifier,
            ae_invocation_identifier: value.ae_invocation_identifier,
        }
    }
    /// Materialize the directory/OID storage of a validated identity.
    pub fn to_owned(self) -> crate::ApplicationEntityIdentity<'a> {
        crate::ApplicationEntityIdentity {
            ap_title: self.ap_title.map(|title| match title {
                BorrowedApplicationProcessTitle::Form1(name) => {
                    crate::ApplicationProcessTitle::Form1(name.to_owned())
                }
                BorrowedApplicationProcessTitle::Form2(oid) => {
                    crate::ApplicationProcessTitle::Form2(oid.to_owned())
                }
            }),
            ae_qualifier: self.ae_qualifier.map(|qualifier| match qualifier {
                BorrowedApplicationEntityQualifier::Form1(rdn) => {
                    crate::ApplicationEntityQualifier::Form1(rdn.to_owned())
                }
                BorrowedApplicationEntityQualifier::Form2(value) => {
                    crate::ApplicationEntityQualifier::Form2(value)
                }
            }),
            ap_invocation_identifier: self.ap_invocation_identifier,
            ae_invocation_identifier: self.ae_invocation_identifier,
        }
    }
}
impl<'a> BorrowedAuthentication<'a> {
    pub(crate) fn from_owned(value: crate::Authentication<'a>) -> Self {
        Self {
            mechanism: value.mechanism.as_borrowed(),
            value: match value.value {
                crate::AuthenticationValue::Charstring(bytes) => {
                    BorrowedAuthenticationValue::Charstring(bytes)
                }
                crate::AuthenticationValue::Bitstring(bits) => {
                    BorrowedAuthenticationValue::Bitstring(bits)
                }
                crate::AuthenticationValue::External(value) => {
                    BorrowedAuthenticationValue::External(BorrowedExternal::from_owned(value))
                }
                crate::AuthenticationValue::Other { mechanism, value } => {
                    BorrowedAuthenticationValue::Other {
                        mechanism: mechanism.as_borrowed(),
                        value,
                    }
                }
            },
        }
    }
    /// Materialize mechanism OIDs and EXTERNAL metadata of validated authentication.
    pub fn to_owned(self) -> crate::DecodedAuthentication<'a> {
        crate::DecodedAuthentication {
            mechanism: self.mechanism.to_owned(),
            value: match self.value {
                BorrowedAuthenticationValue::Charstring(bytes) => {
                    crate::DecodedAuthenticationValue::Charstring(bytes)
                }
                BorrowedAuthenticationValue::Bitstring(bits) => {
                    crate::DecodedAuthenticationValue::Bitstring(bits)
                }
                BorrowedAuthenticationValue::External(value) => {
                    crate::DecodedAuthenticationValue::External(value.to_owned())
                }
                BorrowedAuthenticationValue::Other { mechanism, value } => {
                    crate::DecodedAuthenticationValue::Other {
                        mechanism: mechanism.to_owned(),
                        value,
                    }
                }
            },
        }
    }
}
impl<'a> BorrowedAssociateRequest<'a> {
    pub(crate) fn from_owned(value: crate::AssociateRequest<'a>) -> Self {
        Self {
            application_context: value.application_context.as_borrowed(),
            called: value
                .called
                .map(BorrowedApplicationEntityIdentity::from_owned),
            calling: value
                .calling
                .map(BorrowedApplicationEntityIdentity::from_owned),
            authentication: value.authentication.map(BorrowedAuthentication::from_owned),
            application_context_names: BorrowedContextNames::from_owned(
                value.application_context_names,
            ),
            implementation_information: value.implementation_information,
            user_information: BorrowedExternals::from_owned(value.user_information),
        }
    }
}
impl<'a> DecodedBorrowedAssociateRequest<'a> {
    /// Allocate metadata after the complete APDU has passed validation.
    pub fn to_owned(self) -> crate::DecodedAssociateRequest<'a> {
        crate::DecodedAssociateRequest {
            application_context: self.application_context.to_owned(),
            called: self.called.to_owned(),
            calling: self.calling.to_owned(),
            authentication: self.authentication.map(BorrowedAuthentication::to_owned),
            application_context_names: self.application_context_names.to_owned(),
            implementation_information: self.implementation_information,
            user_information: self.user_information.to_owned(),
        }
    }
}
impl<'a> BorrowedAssociateResponse<'a> {
    pub(crate) fn from_owned(value: crate::AssociateResponse<'a>) -> Self {
        Self {
            application_context: value.application_context.as_borrowed(),
            responding: value
                .responding
                .map(BorrowedApplicationEntityIdentity::from_owned),
            result: value.result,
            diagnostic: value.diagnostic,
            authentication: value.authentication.map(BorrowedAuthentication::from_owned),
            application_context_names: BorrowedContextNames::from_owned(
                value.application_context_names,
            ),
            implementation_information: value.implementation_information,
            user_information: BorrowedExternals::from_owned(value.user_information),
        }
    }
}
impl<'a> DecodedBorrowedAssociateResponse<'a> {
    /// Allocate metadata after the complete APDU has passed validation.
    pub fn to_owned(self) -> crate::DecodedAssociateResponse<'a> {
        crate::DecodedAssociateResponse {
            application_context: self.application_context.to_owned(),
            responding: self.responding.to_owned(),
            result: self.result,
            diagnostic: self.diagnostic,
            authentication: self.authentication.map(BorrowedAuthentication::to_owned),
            application_context_names: self.application_context_names.to_owned(),
            implementation_information: self.implementation_information,
            user_information: self.user_information.to_owned(),
        }
    }
}
