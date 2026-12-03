//! Configured IPv4 multicast membership for the hosted routed-session profile.
use super::{
    ControlBlockKind, EngineeringDocument, EngineeringError, EngineeringWork, InputOwner,
    PublisherBindingLimits, PublisherInput, error,
};
use crate::{SourceSpan, XmlLimits};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};
use core::net::Ipv4Addr;

/// Stable identity used to look up authenticated group policy and revision floors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RoutedGroupId<'a> {
    /// SubNetwork carrying the stream.
    pub subnetwork: &'a str,
    /// Publisher IED.
    pub publisher: &'a str,
    /// Publisher access point.
    pub access_point: &'a str,
    /// Source logical device instance.
    pub logical_device: &'a str,
    /// Explicit SCL domain override when configured.
    pub logical_device_name: Option<&'a str>,
    /// Source logical node.
    pub logical_node: &'a str,
    /// Control name.
    pub control: &'a str,
    /// Configured DataSet.
    pub data_set: &'a str,
    /// Routed service.
    pub service: RoutedService,
    /// Explicit IP destination on this GSE or SMV endpoint.
    pub destination: Ipv4Addr,
}

/// Routed multicast service.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RoutedService {
    /// R-GOOSE.
    Goose,
    /// R-SV.
    SampledValues,
}

/// Engineering membership at IED granularity.
pub struct RoutedGroup<'a> {
    /// Full identity including publisher.
    pub id: RoutedGroupId<'a>,
    /// Explicit receiver IEDs, deduplicated across inputs.
    pub subscribers: BTreeSet<String>,
}

impl EngineeringDocument {
    /// Resolve groups with a multicast IPv4 P of type IP directly on the
    /// GSE/SMV address. A ConnectedAP IP alone never selects a routed stream.
    /// Subscribers come from direct IEDName declarations and resolved ExtRefs
    /// selecting members of the publisher's dataset.
    /// # Errors
    /// Invalid addresses, unresolved members, ambiguous routes, or exceeded work limits.
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    pub fn routed_groups(
        &self,
        limits: PublisherBindingLimits,
    ) -> Result<Vec<RoutedGroup<'_>>, EngineeringError> {
        let mut cancelled = || false;
        let mut work = EngineeringWork::new(limits.max_member_checks, &mut cancelled);
        let mut ieds = BTreeSet::new();
        for n in &self.nodes {
            work.checkpoint(n.span, 1)?;
            if n.parent == Some(0) && !n.opaque && n.name == "IED" {
                let name = Self::required(n, "name")?;
                if !ieds.insert(name) {
                    return Err(error(n.span, "SCL_DUPLICATE", "duplicate IED identity"));
                }
            }
        }
        let mut listed = BTreeSet::new();
        let mut groups = BTreeMap::new();
        for ep in &self.communication {
            for link in &ep.controls {
                work.checkpoint(ep.span, 1)?;
                let Some(ip) = link.address.get("IP") else {
                    continue;
                };
                let destination = ip
                    .parse::<Ipv4Addr>()
                    .ok()
                    .filter(Ipv4Addr::is_multicast)
                    .ok_or_else(|| {
                        error(
                            ep.span,
                            "SCL_ADDRESS",
                            "expected a multicast IPv4 control destination",
                        )
                    })?;
                let cb = &self.controls[link.control];
                let node = &self.nodes[cb.node];
                let service = match cb.kind {
                    ControlBlockKind::Goose
                        if node.attribute("type").is_none_or(|t| t == "GOOSE") =>
                    {
                        RoutedService::Goose
                    }
                    ControlBlockKind::SampledValue
                        if node.boolean_attribute("multicast")? != Some(false) =>
                    {
                        RoutedService::SampledValues
                    }
                    _ => {
                        return Err(error(
                            node.span,
                            "SCL_REFERENCE",
                            "incompatible routed control",
                        ));
                    }
                };
                let data_set = cb
                    .data_set
                    .as_deref()
                    .ok_or_else(|| error(node.span, "SCL_REFERENCE", "missing routed DataSet"))?;
                let id = RoutedGroupId {
                    subnetwork: &ep.subnetwork,
                    publisher: &cb.owner.ied,
                    access_point: &ep.access_point,
                    logical_device: &cb.owner.logical_device,
                    logical_device_name: cb.owner.logical_device_name.as_deref(),
                    logical_node: &cb.owner.logical_node,
                    control: &cb.name,
                    data_set,
                    service,
                    destination,
                };
                let mut subscribers = BTreeSet::new();
                for &child in &node.children {
                    let n = &self.nodes[child];
                    work.checkpoint(n.span, 1)?;
                    if !n.opaque && n.name == "IEDName" {
                        if !n.attributes.is_empty() {
                            return Err(error(
                                n.span,
                                "SCL_REFERENCE",
                                "qualified subscriber requires narrower policy",
                            ));
                        }
                        listed.insert(link.control);
                        let name = self.simple_text(child, XmlLimits::default(), &mut work)?;
                        if !ieds.contains(name.as_str()) {
                            return Err(error(n.span, "SCL_REFERENCE", "unknown subscriber IED"));
                        }
                        subscribers.insert(name);
                    }
                }
                if groups
                    .insert(link.control, RoutedGroup { id, subscribers })
                    .is_some()
                {
                    return Err(error(
                        ep.span,
                        "SCL_REFERENCE",
                        "ambiguous routed control destination",
                    ));
                }
            }
        }
        if !groups.is_empty() {
            for row in self.resolve_publisher_bindings(limits)? {
                let PublisherInput::Publisher(binding) = row else {
                    continue;
                };
                let Some(cb) = binding.input.control else {
                    continue;
                };
                if let Some(group) = groups.get_mut(&cb) {
                    let owner = &self.inputs[binding.input.input].owner;
                    let name = match owner {
                        InputOwner::Client(n) => &n.ied,
                        InputOwner::Server(n) => &n.ied,
                    };
                    if listed.contains(&cb) && !group.subscribers.contains(name) {
                        return Err(error(
                            self.nodes[self.inputs[binding.input.input].node].span,
                            "SCL_REFERENCE",
                            "ExtRef subscriber conflicts with publisher IEDName list",
                        ));
                    }
                    group.subscribers.insert(name.clone());
                }
            }
        }
        Ok(groups.into_values().collect())
    }

    /// Build the exact fixed-size membership array accepted by GroupKeyProvider::new.
    /// Select publisher or subscriber groups for this IED. Resolve floors by full
    /// identity; return zero explicitly only for newly commissioned groups.
    /// # Errors
    /// Resolution errors, missing trusted floor, or a size mismatch.
    pub fn routed_group_floors<'a, const N: usize>(
        &'a self,
        ied: &str,
        role: RoutedRole,
        limits: PublisherBindingLimits,
        mut floor: impl FnMut(&RoutedGroupId<'a>) -> Option<u64>,
    ) -> Result<[(RoutedGroupId<'a>, u64); N], EngineeringError> {
        let span = SourceSpan { start: 0, end: 0 };
        let mut result = Vec::new();
        for group in self.routed_groups(limits)? {
            let member = match role {
                RoutedRole::Publisher => group.id.publisher == ied,
                RoutedRole::Subscriber => group.subscribers.contains(ied),
            };
            if member {
                let revision = floor(&group.id).ok_or_else(|| {
                    error(span, "SCL_REFERENCE", "missing trusted revision floor")
                })?;
                result.push((group.id, revision));
            }
        }
        result
            .try_into()
            .map_err(|_| error(span, "SCL_LIMIT", "provider group count mismatch"))
    }
}
/// Select separate transmission and reception memberships.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutedRole {
    /// Groups published by this IED.
    Publisher,
    /// Groups explicitly received by this IED.
    Subscriber,
}
