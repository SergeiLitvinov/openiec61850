//! Edition-aware projection of service setting attributes.
use super::{EngineeringDocument, EngineeringError, ServiceCapabilities, SourceSpan, error};
use crate::version::SclFingerprint;
use alloc::{string::String, vec::Vec};
use core::num::NonZeroU32;

/// A sampling value advertised by SMVSettings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SmvSamplingValue {
    /// Edition 1 SmpRate, preserving the exact decimal spelling after XML trimming.
    Edition1Rate(String),
    /// Edition 2 SmpRate.
    SamplesPerPeriod(NonZeroU32),
    /// Edition 2 SamplesPerSec.
    SamplesPerSecond(NonZeroU32),
    /// Edition 2 SecPerSamples.
    SecondsPerSample(NonZeroU32),
}

fn nonnegative_decimal(text: &str) -> bool {
    let magnitude = text.strip_prefix(['+', '-']).unwrap_or(text);
    let negative = text.starts_with('-');
    let mut has_digit = false;
    let mut point = false;
    for byte in magnitude.bytes() {
        match byte {
            b'.' if !point => point = true,
            b'0'..=b'9' if !negative || byte == b'0' => has_digit = true,
            _ => return false,
        }
    }
    has_digit
}

/// Configuration mode declared for a service setting.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ServiceSettingMode {
    /// Fix, including the schema default for an omitted attribute.
    #[default]
    Fixed,
    /// Conf.
    Configurable,
    /// Dyn.
    Dynamic,
}

/// Effective report setting modes and explicitly declared service flags.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReportSettings {
    /// cbName.
    pub control_block_name: ServiceSettingMode,
    /// datSet.
    pub data_set: ServiceSettingMode,
    /// rptID.
    pub report_id: ServiceSettingMode,
    /// optFields.
    pub optional_fields: ServiceSettingMode,
    /// bufTime.
    pub buffer_time: ServiceSettingMode,
    /// trgOps.
    pub trigger_options: ServiceSettingMode,
    /// intgPd.
    pub integrity_period: ServiceSettingMode,
    /// Explicit resvTms flag.
    pub reservation_time: Option<bool>,
    /// Explicit owner flag.
    pub owner: Option<bool>,
}

/// Effective modes advertised in one Services/LogSettings declaration.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LogSettings {
    /// cbName.
    pub control_block_name: ServiceSettingMode,
    /// datSet.
    pub data_set: ServiceSettingMode,
    /// logEna.
    pub log_enable: ServiceSettingMode,
    /// trgOps.
    pub trigger_options: ServiceSettingMode,
    /// intgPd.
    pub integrity_period: ServiceSettingMode,
}

/// Attribute settings for a GSE publisher in one service scope.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GseSettings {
    /// cbName.
    pub control_block_name: ServiceSettingMode,
    /// datSet.
    pub data_set: ServiceSettingMode,
    /// appID.
    pub application_id: ServiceSettingMode,
    /// dataLabel.
    pub data_label: ServiceSettingMode,
    /// Explicit kdaParticipant flag.
    pub kda_participant: Option<bool>,
}

/// Attribute settings for an SV publisher in one service scope.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SmvSettings {
    /// cbName.
    pub control_block_name: ServiceSettingMode,
    /// datSet.
    pub data_set: ServiceSettingMode,
    /// svID.
    pub stream_id: ServiceSettingMode,
    /// optFields.
    pub optional_fields: ServiceSettingMode,
    /// smpRate.
    pub sample_rate: ServiceSettingMode,
    /// Effective nofASDU mode in editions that define the attribute.
    pub asdu_count: Option<ServiceSettingMode>,
    /// Explicit samplesPerSec flag.
    pub samples_per_second: Option<bool>,
    /// Explicit pdcTimeStamp flag.
    pub pdc_timestamp: Option<bool>,
    /// Explicit synchSrcId flag.
    pub synchronization_source_id: Option<bool>,
    /// Explicit kdaParticipant flag.
    pub kda_participant: Option<bool>,
}

struct SettingsNode<'a> {
    document: &'a EngineeringDocument,
    index: usize,
    node: &'a super::EngineeringNode,
    edition: SclFingerprint,
}

/// Limits and transport flags of a Services/GOOSE declaration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GooseCapabilities {
    /// Declared max.
    pub max: u32,
    /// Edition 1 client flag.
    pub client: Option<bool>,
    /// Effective fixedOffs from 2007B onward.
    pub fixed_offsets: Option<bool>,
    /// Effective goose flag from 2007B4 onward.
    pub goose: Option<bool>,
    /// Effective rGOOSE flag from 2007B4 onward.
    pub routed_goose: Option<bool>,
}

/// Delivery modes advertised by SMVsc.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmvDelivery {
    /// Multicast only.
    Multicast,
    /// Unicast only.
    Unicast,
    /// Both delivery modes.
    Both,
}

/// Limits and transport flags of a Services/SMVsc declaration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmvCapabilities {
    /// Declared max.
    pub max: u32,
    /// Effective delivery mode from 2007B onward.
    pub delivery: Option<SmvDelivery>,
    /// Effective deliveryConf from 2007B onward.
    pub delivery_configurable: Option<bool>,
    /// Effective sv flag from 2007B4 onward.
    pub sv: Option<bool>,
    /// Effective rSV flag from 2007B4 onward.
    pub routed_sv: Option<bool>,
}

/// Buffering modes advertised for configurable report controls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportBufferMode {
    /// Only unbuffered reports.
    Unbuffered,
    /// Only buffered reports.
    Buffered,
    /// Both report types.
    Both,
}

/// Effective ConfReportControl capabilities for the selected SCL edition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportControlCapacity {
    /// Required max attribute.
    pub max: u32,
    /// Effective bufMode, if specified or defaulted by this edition.
    pub buffer_mode: Option<ReportBufferMode>,
    /// Effective bufConf, absent in Edition 1.
    pub buffer_configurable: Option<bool>,
    /// Explicit maxBuf from 2007B4 onward.
    pub max_buffered: Option<u32>,
}

/// Capacity advertised by ConfDataSet or DynDataSet in one service scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataSetCapacity {
    /// Declared max, including an explicit zero.
    pub max: u32,
    /// Optional maxAttributes. None means no limit was specified here.
    pub max_attributes: Option<u32>,
}

/// Capacity and modification capability of configured data sets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfiguredDataSets {
    /// Declared max and maxAttributes.
    pub capacity: DataSetCapacity,
    /// Effective modify flag, default true.
    pub modify: bool,
}

/// Effective flags in a present TimeSyncProt declaration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeSyncProtocols {
    /// Simple Network Time Protocol, default true.
    pub sntp: bool,
    /// IEC 61850-9-3 profile, available from 2007B4.
    pub iec61850_9_3: Option<bool>,
    /// IEEE C37.238 profile.
    pub c37_238: bool,
    /// Other time synchronization protocols.
    pub other: bool,
}

/// TimeSyncProt declarations in one service scope.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimeSyncServices {
    /// Direct child of Services.
    pub server: Option<TimeSyncProtocols>,
    /// Child of ClientServices.
    pub client: Option<TimeSyncProtocols>,
}

/// Effective flags of a multicast security declaration in SCL.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MulticastSecurityFlags {
    /// The declaration advertises signature support.
    pub signature: bool,
    /// The declaration advertises encryption support.
    pub encryption: bool,
}

/// Multicast security declarations at one IED or access point.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MulticastSecurity {
    /// McSecurity under GSESettings.
    pub goose_publisher: Option<MulticastSecurityFlags>,
    /// McSecurity under SMVSettings.
    pub sv_publisher: Option<MulticastSecurityFlags>,
    /// The shared ClientServices/McSecurity in 2007B4.
    pub shared_client: Option<MulticastSecurityFlags>,
    /// ClientServices/GOOSEMcSecurity in 2007C5.
    pub goose_client: Option<MulticastSecurityFlags>,
    /// ClientServices/SVMcSecurity in 2007C5.
    pub sv_client: Option<MulticastSecurityFlags>,
}

impl SettingsNode<'_> {
    fn effective_flag(
        &self,
        name: &str,
        supported: bool,
        default: bool,
    ) -> Result<Option<bool>, EngineeringError> {
        let declared = self.flag(name, supported)?;
        Ok(supported.then_some(declared.unwrap_or(default)))
    }

    fn unsigned(&self, name: &str) -> Result<Option<u32>, EngineeringError> {
        self.node
            .unsigned_attribute(name)
            .map_err(|_| self.invalid(name))
    }

    fn required_max(&self) -> Result<u32, EngineeringError> {
        self.unsigned("max")?.ok_or_else(|| self.invalid("max"))
    }

    fn data_set_capacity(&self) -> Result<DataSetCapacity, EngineeringError> {
        let max = self.required_max()?;
        let max_attributes = self.unsigned("maxAttributes")?;
        if max_attributes == Some(0)
            && !matches!(
                self.edition,
                SclFingerprint::Edition1 | SclFingerprint::Edition2_0RevisionA
            )
        {
            return Err(self.invalid("maxAttributes"));
        }
        Ok(DataSetCapacity {
            max,
            max_attributes,
        })
    }
    fn time_sync(&self) -> Result<TimeSyncProtocols, EngineeringError> {
        if matches!(
            self.edition,
            SclFingerprint::Edition1 | SclFingerprint::Edition2_0RevisionA
        ) {
            return Err(error(self.node.opening, "SCL_PROFILE", "TimeSyncProt"));
        }
        let modern = matches!(
            self.edition,
            SclFingerprint::Edition2_1 | SclFingerprint::Edition2_2
        );
        let ptp = self.flag("iec61850_9_3", modern)?;
        Ok(TimeSyncProtocols {
            sntp: self.flag("sntp", true)?.unwrap_or(true),
            iec61850_9_3: modern.then_some(ptp.unwrap_or(false)),
            c37_238: self.flag("c37_238", true)?.unwrap_or(false),
            other: self.flag("other", true)?.unwrap_or(false),
        })
    }
    fn invalid(&self, name: &str) -> EngineeringError {
        error(
            self.document
                .attribute_value_span(self.index, name)
                .unwrap_or(self.node.opening),
            "SCL_ATTRIBUTE",
            name,
        )
    }

    fn mode(&self, name: &str) -> Result<ServiceSettingMode, EngineeringError> {
        match self
            .node
            .attribute(name)
            .map(|v| v.trim_matches(crate::lexical::XML_WHITESPACE))
        {
            None | Some("Fix") => Ok(ServiceSettingMode::Fixed),
            Some("Conf") => Ok(ServiceSettingMode::Configurable),
            Some("Dyn")
                if name != "cbName"
                    || matches!(
                        self.edition,
                        SclFingerprint::Edition1 | SclFingerprint::Edition2_0RevisionA
                    ) =>
            {
                Ok(ServiceSettingMode::Dynamic)
            }
            _ => Err(self.invalid(name)),
        }
    }

    fn flag(&self, name: &str, supported: bool) -> Result<Option<bool>, EngineeringError> {
        match self.node.boolean_attribute(name) {
            Ok(None) => Ok(None),
            Ok(value) if supported => Ok(value),
            _ => Err(self.invalid(name)),
        }
    }
}
impl ServiceCapabilities {
    #[cfg(feature = "nsd")]
    /// Resolve service facts advertised in this particular Services declaration.
    /// TimerActivatedControl supplies the fact used by MOoperTm. Other facts
    /// are left to their owning object or application.
    /// # Errors
    /// The indexed marker has an invalid owner or the SCL edition is unknown.
    pub fn nsd_service_fact(
        &self,
        document: &EngineeringDocument,
        fact: crate::nsd::NsdServiceFact<'_>,
    ) -> Result<Option<bool>, EngineeringError> {
        if fact == crate::nsd::NsdServiceFact::TimeActivatedOperation {
            return Ok(Some(
                self.settings(document, "TimerActivatedControl")?.is_some(),
            ));
        }
        Ok(None)
    }

    /// Read GOOSE limits and effective transport capabilities in this scope.
    /// # Errors
    /// Missing max, malformed attributes, or flags unavailable in the edition.
    pub fn goose_capabilities(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<GooseCapabilities>, EngineeringError> {
        let Some(node) = self.settings(document, "GOOSE")? else {
            return Ok(None);
        };
        let ed1 = node.edition == SclFingerprint::Edition1;
        let modern = matches!(
            node.edition,
            SclFingerprint::Edition2_1 | SclFingerprint::Edition2_2
        );
        Ok(Some(GooseCapabilities {
            max: node.required_max()?,
            client: node.effective_flag("client", ed1, true)?,
            fixed_offsets: node.effective_flag(
                "fixedOffs",
                !ed1 && node.edition != SclFingerprint::Edition2_0RevisionA,
                false,
            )?,
            goose: node.effective_flag("goose", modern, true)?,
            routed_goose: node.effective_flag("rGOOSE", modern, false)?,
        }))
    }

    /// Read sampled-value service limits and delivery modes in this scope.
    /// # Errors
    /// Invalid attributes or an SMVsc declaration in Edition 1.
    pub fn smv_capabilities(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<SmvCapabilities>, EngineeringError> {
        let Some(node) = self.settings(document, "SMVsc")? else {
            return Ok(None);
        };
        if node.edition == SclFingerprint::Edition1 {
            return Err(error(node.node.opening, "SCL_PROFILE", "SMVsc"));
        }
        let delivery_supported = node.edition != SclFingerprint::Edition2_0RevisionA;
        let modern = matches!(
            node.edition,
            SclFingerprint::Edition2_1 | SclFingerprint::Edition2_2
        );
        let delivery = match node
            .node
            .attribute("delivery")
            .map(|v| v.trim_matches(crate::lexical::XML_WHITESPACE))
        {
            None => delivery_supported.then_some(SmvDelivery::Multicast),
            Some("multicast") if delivery_supported => Some(SmvDelivery::Multicast),
            Some("unicast") if delivery_supported => Some(SmvDelivery::Unicast),
            Some("both") if delivery_supported => Some(SmvDelivery::Both),
            _ => return Err(node.invalid("delivery")),
        };
        Ok(Some(SmvCapabilities {
            max: node.required_max()?,
            delivery,
            delivery_configurable: node.effective_flag(
                "deliveryConf",
                delivery_supported,
                false,
            )?,
            sv: node.effective_flag("sv", modern, true)?,
            routed_sv: node.effective_flag("rSV", modern, false)?,
        }))
    }

    /// Read ConfReportControl at this IED or access point.
    /// # Errors
    /// Invalid scope, limit, buffering mode or attribute for this edition.
    pub fn report_control_capacity(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<ReportControlCapacity>, EngineeringError> {
        let Some(node) = self.settings(document, "ConfReportControl")? else {
            return Ok(None);
        };
        let ed2 = node.edition != SclFingerprint::Edition1;
        let modern = matches!(
            node.edition,
            SclFingerprint::Edition2_1 | SclFingerprint::Edition2_2
        );
        let mode = node
            .node
            .attribute("bufMode")
            .map(|v| v.trim_matches(crate::lexical::XML_WHITESPACE));
        let buffer_mode = match mode {
            None => modern.then_some(ReportBufferMode::Both),
            Some("both") if ed2 => Some(ReportBufferMode::Both),
            Some("buffered") if ed2 => Some(ReportBufferMode::Buffered),
            Some("unbuffered") if ed2 => Some(ReportBufferMode::Unbuffered),
            _ => return Err(node.invalid("bufMode")),
        };
        let configurable = node.flag("bufConf", ed2)?;
        let max_buffered = node.unsigned("maxBuf")?;
        if max_buffered.is_some() && !modern {
            return Err(node.invalid("maxBuf"));
        }
        Ok(Some(ReportControlCapacity {
            max: node.required_max()?,
            buffer_mode,
            buffer_configurable: ed2.then_some(configurable.unwrap_or(false)),
            max_buffered,
        }))
    }

    /// Read the declared maximum number of configurable log controls.
    /// # Errors
    /// Invalid scope or max, including zero from 2007B onward.
    pub fn log_control_capacity(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<u32>, EngineeringError> {
        let Some(node) = self.settings(document, "ConfLogControl")? else {
            return Ok(None);
        };
        let max = node.required_max()?;
        if max == 0
            && !matches!(
                node.edition,
                SclFingerprint::Edition1 | SclFingerprint::Edition2_0RevisionA
            )
        {
            return Err(node.invalid("max"));
        }
        Ok(Some(max))
    }

    /// Read ConfDataSet at this IED or access point.
    /// # Errors
    /// Missing max, invalid limits, boolean, owner or edition.
    pub fn configured_data_sets(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<ConfiguredDataSets>, EngineeringError> {
        let Some(node) = self.settings(document, "ConfDataSet")? else {
            return Ok(None);
        };
        Ok(Some(ConfiguredDataSets {
            capacity: node.data_set_capacity()?,
            modify: node.flag("modify", true)?.unwrap_or(true),
        }))
    }

    /// Read DynDataSet at this IED or access point.
    /// # Errors
    /// Missing max, invalid limits, unsupported modify attribute, owner or edition.
    pub fn dynamic_data_sets(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<DataSetCapacity>, EngineeringError> {
        let Some(node) = self.settings(document, "DynDataSet")? else {
            return Ok(None);
        };
        if node.node.attribute("modify").is_some() {
            return Err(node.invalid("modify"));
        }
        node.data_set_capacity().map(Some)
    }

    /// Read the server and client time synchronization declarations independently.
    /// # Errors
    /// Invalid owner, edition, flag or duplicate client declaration.
    pub fn time_sync_protocols(
        &self,
        document: &EngineeringDocument,
    ) -> Result<TimeSyncServices, EngineeringError> {
        let server = self
            .settings(document, "TimeSyncProt")?
            .map(|s| s.time_sync())
            .transpose()?;
        let mut client = None;
        if let Some(parent) = self.settings(document, "ClientServices")? {
            for &index in &parent.node.children {
                let node = &document.nodes[index];
                if node.opaque || node.name != "TimeSyncProt" {
                    continue;
                }
                if client.is_some() {
                    return Err(error(node.opening, "SCL_DUPLICATE", "TimeSyncProt"));
                }
                client = Some(
                    SettingsNode {
                        document,
                        index,
                        node,
                        edition: parent.edition,
                    }
                    .time_sync()?,
                );
            }
        }
        Ok(TimeSyncServices { server, client })
    }

    /// Inspect multicast security declarations in the selected service scope.
    ///
    /// # Errors
    /// Invalid owner, edition, boolean value or duplicate security declaration.
    pub fn multicast_security(
        &self,
        document: &EngineeringDocument,
    ) -> Result<MulticastSecurity, EngineeringError> {
        let mut result = MulticastSecurity::default();
        for parent in ["GSESettings", "SMVSettings", "ClientServices"] {
            let Some(settings) = self.settings(document, parent)? else {
                continue;
            };
            for &index in &settings.node.children {
                let node = &document.nodes[index];
                if node.opaque {
                    continue;
                }
                let name = node.name.as_str();
                use SclFingerprint::{Edition2_1, Edition2_2};
                let slot = match (parent, name, settings.edition) {
                    ("GSESettings", "McSecurity", Edition2_1 | Edition2_2) => {
                        &mut result.goose_publisher
                    }
                    ("SMVSettings", "McSecurity", Edition2_1 | Edition2_2) => {
                        &mut result.sv_publisher
                    }
                    ("ClientServices", "McSecurity", Edition2_1) => &mut result.shared_client,
                    ("ClientServices", "GOOSEMcSecurity", Edition2_2) => &mut result.goose_client,
                    ("ClientServices", "SVMcSecurity", Edition2_2) => &mut result.sv_client,
                    (_, "McSecurity" | "GOOSEMcSecurity" | "SVMcSecurity", _) => {
                        return Err(error(node.opening, "SCL_PROFILE", name));
                    }
                    _ => continue,
                };
                if slot.is_some() {
                    return Err(error(node.opening, "SCL_DUPLICATE", name));
                }
                *slot = Some(MulticastSecurityFlags {
                    signature: node.boolean_attribute("signature")?.unwrap_or(false),
                    encryption: node.boolean_attribute("encryption")?.unwrap_or(false),
                });
            }
        }
        Ok(result)
    }

    /// Read the advertised SV sampling choices in document order, retaining duplicates.
    /// Returns None when the selected service scope lacks SMVSettings.
    /// # Errors
    /// Missing sampling choices, a value outside its edition profile, malformed text,
    /// invalid owner, exhausted work budget or cancellation.
    pub fn smv_sampling_values(
        &self,
        document: &EngineeringDocument,
        limits: crate::XmlLimits,
        work: &mut super::EngineeringWork<'_>,
    ) -> Result<Option<Vec<SmvSamplingValue>>, EngineeringError> {
        let Some(settings) = self.settings(document, "SMVSettings")? else {
            return Ok(None);
        };
        let mut values = Vec::new();
        for &child in &settings.node.children {
            let node = &document.nodes[child];
            work.checkpoint(node.span, 1)?;
            if node.opaque
                || !matches!(
                    node.name.as_str(),
                    "SmpRate" | "SamplesPerSec" | "SecPerSamples"
                )
            {
                continue;
            }
            let invalid = || error(node.span, "SCL_SAMPLE_RATE", node.name.as_str());
            let text = document.simple_text(child, limits, work)?;
            let value = if settings.edition == SclFingerprint::Edition1 {
                if node.name != "SmpRate" || !nonnegative_decimal(&text) {
                    return Err(invalid());
                }
                SmvSamplingValue::Edition1Rate(text)
            } else {
                let number = crate::lexical::unsigned_int_attribute(&text)
                    .ok()
                    .and_then(NonZeroU32::new)
                    .ok_or_else(invalid)?;
                match node.name.as_str() {
                    "SmpRate" => SmvSamplingValue::SamplesPerPeriod(number),
                    "SamplesPerSec" => SmvSamplingValue::SamplesPerSecond(number),
                    _ => SmvSamplingValue::SecondsPerSample(number),
                }
            };
            values.push(value);
        }
        if values.is_empty() {
            return Err(error(
                settings.node.opening,
                "SCL_SAMPLE_RATE",
                "missing sampling choice",
            ));
        }
        Ok(Some(values))
    }

    /// Read the GSESettings attributes in this service scope.
    /// # Errors
    /// Invalid owner, edition fingerprint, mode or flag.
    pub fn gse_settings(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<GseSettings>, EngineeringError> {
        let Some(s) = self.settings(document, "GSESettings")? else {
            return Ok(None);
        };
        let security = matches!(
            s.edition,
            SclFingerprint::Edition2_1 | SclFingerprint::Edition2_2
        );
        Ok(Some(GseSettings {
            control_block_name: s.mode("cbName")?,
            data_set: s.mode("datSet")?,
            application_id: s.mode("appID")?,
            data_label: s.mode("dataLabel")?,
            kda_participant: s.flag("kdaParticipant", security)?,
        }))
    }

    /// Read the SMVSettings attributes in this service scope.
    /// # Errors
    /// Invalid owner, edition fingerprint, mode or flag.
    pub fn smv_settings(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<SmvSettings>, EngineeringError> {
        let Some(s) = self.settings(document, "SMVSettings")? else {
            return Ok(None);
        };
        let modern = matches!(
            s.edition,
            SclFingerprint::Edition2_1 | SclFingerprint::Edition2_2
        );
        let asdu_count = if modern {
            let mode = s.mode("nofASDU")?;
            if mode == ServiceSettingMode::Dynamic {
                return Err(s.invalid("nofASDU"));
            }
            Some(mode)
        } else {
            if s.node.attribute("nofASDU").is_some() {
                return Err(s.invalid("nofASDU"));
            }
            None
        };
        Ok(Some(SmvSettings {
            control_block_name: s.mode("cbName")?,
            data_set: s.mode("datSet")?,
            stream_id: s.mode("svID")?,
            optional_fields: s.mode("optFields")?,
            sample_rate: s.mode("smpRate")?,
            samples_per_second: s.flag("samplesPerSec", s.edition != SclFingerprint::Edition1)?,
            pdc_timestamp: s.flag(
                "pdcTimeStamp",
                modern || s.edition == SclFingerprint::Edition2_0,
            )?,
            synchronization_source_id: s.flag("synchSrcId", modern)?,
            kda_participant: s.flag("kdaParticipant", modern)?,
            asdu_count,
        }))
    }

    /// Read ReportSettings in this exact IED or access-point service scope.
    /// A missing element returns None. Omitted mode attributes default to Fixed.
    ///
    /// # Errors
    /// Invalid owner, unrecognized setting mode, or flag or mode outside the
    /// document's SCL edition profile.
    pub fn report_settings(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<ReportSettings>, EngineeringError> {
        let Some(settings) = self.settings(document, "ReportSettings")? else {
            return Ok(None);
        };
        Ok(Some(ReportSettings {
            control_block_name: settings.mode("cbName")?,
            data_set: settings.mode("datSet")?,
            report_id: settings.mode("rptID")?,
            optional_fields: settings.mode("optFields")?,
            buffer_time: settings.mode("bufTime")?,
            trigger_options: settings.mode("trgOps")?,
            integrity_period: settings.mode("intgPd")?,
            reservation_time: settings
                .flag("resvTms", settings.edition != SclFingerprint::Edition1)?,
            owner: settings.flag(
                "owner",
                !matches!(
                    settings.edition,
                    SclFingerprint::Edition1 | SclFingerprint::Edition2_0RevisionA
                ),
            )?,
        }))
    }

    /// Read the five LogSettings modes at this service scope.
    /// # Errors
    /// Invalid owner, edition fingerprint or setting mode.
    pub fn log_settings(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<LogSettings>, EngineeringError> {
        let Some(settings) = self.settings(document, "LogSettings")? else {
            return Ok(None);
        };
        Ok(Some(LogSettings {
            control_block_name: settings.mode("cbName")?,
            data_set: settings.mode("datSet")?,
            log_enable: settings.mode("logEna")?,
            trigger_options: settings.mode("trgOps")?,
            integrity_period: settings.mode("intgPd")?,
        }))
    }

    fn settings<'a>(
        &self,
        document: &'a EngineeringDocument,
        element: &str,
    ) -> Result<Option<SettingsNode<'a>>, EngineeringError> {
        let Some(&index) = self.capabilities.get(element) else {
            return Ok(None);
        };
        let node = document
            .nodes
            .get(index)
            .filter(|n| {
                !n.opaque
                    && n.name == element
                    && n.parent == Some(self.node)
                    && document
                        .service_owner(self.node)
                        .is_some_and(|(ied, _)| ied.attribute("name") == Some(self.ied.as_str()))
            })
            .ok_or_else(|| error(SourceSpan { start: 0, end: 0 }, "SCL_OWNER", element))?;
        let edition = document.scl_fingerprint(element)?;
        Ok(Some(SettingsNode {
            document,
            index,
            node,
            edition,
        }))
    }
}
