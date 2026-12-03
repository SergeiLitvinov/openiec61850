//! Absolute scalar reporting thresholds; no retained event baselines or callbacks.
use super::{
    FixedMmsModel, FixedModelError, GeneratorLimits, Language, ObjectName, Source,
    StaticProcessError,
};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

/// Immutable scalar reporting policy, installed before reports/logs and clients.
#[derive(Clone, Copy, Debug)]
pub struct StaticDeadband<'a> {
    /// Existing variable domain, at most 256 bytes.
    pub domain: &'a [u8],
    /// Existing numeric scalar item, at most 256 bytes. Integer magnitudes must
    /// fit the MMS signed/unsigned 64-bit range; MMS IEEE single/double values must be finite.
    pub item: &'a [u8],
    /// Finite nonnegative absolute threshold; zero is valid.
    pub threshold: f64,
}
impl FixedMmsModel {
    /// Atomically install thresholds over existing numeric process seeds, before reports/logs.
    /// Values and preexisting policies survive rejection. No callbacks/events are generated.
    /// # Errors
    /// Invalid/duplicate/non-numeric targets, already configured target, invalid threshold,
    /// observers already installed, more than 1024 rows or budget outside 1..8 MiB.
    /// Budget includes Rust descriptors and identifier bytes. This API allocates.
    pub fn apply_static_deadbands(
        &mut self,
        rows: &[StaticDeadband<'_>],
        budget: usize,
    ) -> Result<(), FixedModelError> {
        if !(1..=8 * 1024 * 1024).contains(&budget) || rows.len() > 1024 {
            return Err(FixedModelError::ResourceLimit("static deadbands"));
        }
        if !self.reports.is_empty() || !self.logs.is_empty() {
            return Err(FixedModelError::AccessDenied);
        }
        let mut total = core::mem::size_of_val(rows);
        if total > budget {
            return Err(FixedModelError::ResourceLimit("static deadband bytes"));
        }
        let mut targets = BTreeSet::new();
        let mut staged = Vec::with_capacity(rows.len());
        for row in rows {
            super::validate(row.domain, 256)?;
            super::validate(row.item, 256)?;
            for bytes in [row.domain, row.item] {
                total = total
                    .checked_add(bytes.len())
                    .filter(|n| *n <= budget)
                    .ok_or(FixedModelError::ResourceLimit("static deadband bytes"))?;
            }
            let index = self
                .position(ObjectName::DomainSpecific {
                    domain_id: row.domain,
                    item_id: row.item,
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if !row.threshold.is_finite()
                || row.threshold < 0.0
                || super::super::process::numeric(self.effective_value(index)).is_none()
            {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            if !targets.insert(index) || self.deadbands[index].is_some() {
                return Err(FixedModelError::DuplicateVariable);
            }
            staged.push((index, row.threshold));
        }
        for (index, threshold) in staged {
            self.deadbands[index] = Some(threshold);
        }
        Ok(())
    }
    /// Export deterministic Rust/C threshold rows, excluding event baselines and session state.
    /// Rust uses exact f64 bits; C11/C++17 uses exact hexadecimal floating literals.
    /// # Errors
    /// Output quota, more than 1024 rows, invalid targets or invalid threshold.
    pub fn generate_static_deadband_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {Language::Rust=>"// Generated absolute reporting thresholds; no event baselines.\nuse openiec61850_server::fixed_model::StaticDeadband;\n",Language::C=>"/* Generated absolute reporting thresholds; no event baselines. */\n#include \"openiec61850.h\"\n"})?;
        let mut rows = Vec::new();
        for (index, threshold) in self.deadbands.iter().enumerate() {
            if let Some(threshold) = threshold {
                let v = &self.variables[index];
                super::validate(&v.domain, 256)?;
                super::validate(&v.item, 256)?;
                if !threshold.is_finite()
                    || *threshold < 0.0
                    || super::super::process::numeric(self.effective_value(index)).is_none()
                {
                    return Err(FixedModelError::InvalidComponentSchema.into());
                }
                rows.push((v, *threshold));
            }
        }
        if rows.len() > 1024 {
            return Err(FixedModelError::ResourceLimit("static deadbands").into());
        }
        rows.sort_by(|a, b| (&a.0.domain, &a.0.item).cmp(&(&b.0.domain, &b.0.item)));
        for (index, (v, _)) in rows.iter().enumerate() {
            source.blob(language, index, "deadband_domain", &v.domain)?;
            source.blob(language, index, "deadband_item", &v.item)?;
        }
        source.push(match language {
            Language::Rust => "pub static STATIC_DEADBANDS: &[StaticDeadband<'static>] = &[\n",
            Language::C => {
                "static const OpenIec61850StaticDeadband openiec61850_static_deadbands[] = {\n"
            }
        })?;
        if rows.is_empty() && language == Language::C {
            source.push("{ { NULL, 0 }, { NULL, 0 }, 0.0 },\n")?;
        }
        for (index, (v, threshold)) in rows.iter().enumerate() {
            match language {
                Language::Rust=>source.line(format_args!("StaticDeadband {{ domain: PROCESS_{index}_deadband_domain, item: PROCESS_{index}_deadband_item, threshold: f64::from_bits({}u64) }},",threshold.to_bits()))?,
                Language::C=> {
                    let bits=threshold.to_bits(); let exponent=(bits>>52)&0x7ff;
                    let mantissa=(bits&((1u64<<52)-1))|if exponent==0{0}else{1u64<<52};
                    let power=if exponent==0{-1074}else{i64::try_from(exponent).map_err(|_| FixedModelError::InvalidComponentSchema)?-1075};
                    let sign=if bits>>63==0{""}else{"-"};
                    source.line(format_args!("{{ {{ PROCESS_{index}_deadband_domain, {} }}, {{ PROCESS_{index}_deadband_item, {} }}, {sign}0x{mantissa:x}p{power} }},",v.domain.len(),v.item.len()))?;
                }
            }
        }
        source.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            source.line(format_args!(
                "static const size_t openiec61850_static_deadband_count = {};",
                rows.len()
            ))?;
        }
        Ok(source.text)
    }
}

#[cfg(test)]
mod tests;
