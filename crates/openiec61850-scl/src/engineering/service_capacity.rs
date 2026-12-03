//! Compare the configured model with the limits advertised in Services.
use super::{
    ControlBlockKind, EngineeringDocument, EngineeringError, EngineeringWork, NodeIdentity,
    ReportBufferMode, ServiceCapabilities, SourceSpan, error,
};

fn check(
    used: u64,
    limit: Option<u32>,
    span: SourceSpan,
    field: &str,
) -> Result<(), EngineeringError> {
    if limit.is_some_and(|max| used > u64::from(max)) {
        return Err(error(span, "SCL_SERVICE_CAPACITY", field));
    }
    Ok(())
}

impl ServiceCapabilities {
    /// Check configured DataSets and control blocks against this declaration's limits.
    /// IED limits cover the IED once. Access-point limits cover the resolved server.
    /// Omitted service declarations impose no limit in this check.
    /// # Errors
    /// Returns the first exceeded limit at the offending declaration, an invalid
    /// capability or reference, or the caller's cancellation or quota error.
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    pub fn validate_configured_capacity(
        &self,
        document: &EngineeringDocument,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        let (ied, ap) = document
            .service_owner(self.node)
            .filter(|(ied, _)| ied.attribute("name") == Some(self.ied.as_str()))
            .ok_or_else(|| error(SourceSpan { start: 0, end: 0 }, "SCL_OWNER", "Services"))?;
        work.checkpoint(ied.opening, 1)?;
        let sets = self.configured_data_sets(document)?.map(|s| s.capacity);
        let report = self.report_control_capacity(document)?;
        let logs = self.log_control_capacity(document)?;
        let goose = self.goose_capabilities(document)?.map(|s| s.max);
        let sv = self.smv_capabilities(document)?.map(|s| s.max);
        let access_point = match ap {
            None => None,
            Some(ap) => {
                let name = EngineeringDocument::required(ap, "name")?;
                let Some(server) = document.inspect_access_point_server(&self.ied, name, work)?
                else {
                    return Ok(());
                };
                Some(server.owner_name)
            }
        };
        let includes = |owner: &NodeIdentity| {
            owner.ied == self.ied && access_point.is_none_or(|ap| owner.access_point == ap)
        };
        if let Some(limits) = sets {
            let mut count = 0;
            for set in &document.data_sets {
                work.checkpoint(set.span, 1)?;
                if includes(&set.owner) {
                    count += 1;
                    check(count, Some(limits.max), set.span, "ConfDataSet.max")?;
                    check(
                        set.members.len() as u64,
                        limits.max_attributes,
                        set.span,
                        "ConfDataSet.maxAttributes",
                    )?;
                }
            }
        }
        let (mut reports, mut buffered, mut log_count, mut goose_count, mut sv_count) =
            (0, 0, 0, 0, 0);
        for control in &document.controls {
            work.checkpoint(ied.opening, 1)?;
            if !includes(&control.owner) {
                continue;
            }
            let node = document
                .nodes
                .get(control.node)
                .ok_or_else(|| error(ied.opening, "SCL_OWNER", "control"))?;
            let span = node.opening;
            match control.kind {
                ControlBlockKind::Report => {
                    let Some(limits) = report else { continue };
                    let mut instances = None;
                    for &index in &node.children {
                        work.checkpoint(span, 1)?;
                        let child = document
                            .nodes
                            .get(index)
                            .ok_or_else(|| error(span, "SCL_OWNER", "RptEnabled"))?;
                        if child.opaque || child.name != "RptEnabled" {
                            continue;
                        }
                        if instances.is_some() {
                            return Err(error(child.opening, "SCL_DUPLICATE", "RptEnabled"));
                        }
                        instances = Some(
                            child
                                .unsigned_attribute("max")
                                .map_err(|_| {
                                    error(child.opening, "SCL_ATTRIBUTE", "RptEnabled.max")
                                })?
                                .unwrap_or(1),
                        );
                    }
                    let count = u64::from(instances.unwrap_or(1));
                    reports += count;
                    check(reports, Some(limits.max), span, "ConfReportControl.max")?;
                    if matches!(
                        (control.buffered, limits.buffer_mode),
                        (true, Some(ReportBufferMode::Unbuffered))
                            | (false, Some(ReportBufferMode::Buffered))
                    ) {
                        return Err(error(
                            span,
                            "SCL_SERVICE_CAPACITY",
                            "ConfReportControl.bufMode",
                        ));
                    }
                    if control.buffered {
                        buffered += count;
                        check(
                            buffered,
                            limits.max_buffered,
                            span,
                            "ConfReportControl.maxBuf",
                        )?;
                    }
                }
                ControlBlockKind::Log => {
                    log_count += 1;
                    check(log_count, logs, span, "ConfLogControl.max")?;
                }
                ControlBlockKind::Goose
                    if node
                        .attribute("type")
                        .unwrap_or("GOOSE")
                        .trim_matches(crate::lexical::XML_WHITESPACE)
                        == "GOOSE" =>
                {
                    goose_count += 1;
                    check(goose_count, goose, span, "GOOSE.max")?;
                }
                ControlBlockKind::SampledValue => {
                    sv_count += 1;
                    check(sv_count, sv, span, "SMVsc.max")?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}
