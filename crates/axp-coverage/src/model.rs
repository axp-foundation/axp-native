//! Schema-aligned data model matching `spec/coverage/coverage-report.schema.json` 1:1.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::math::pct;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Covered,
    Restricted,
    Partial,
    Uncovered,
    HumanOnly,
    Unknown,
    PolicyViolation,
    Internal,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceConfidence {
    Confirmed,
    StructurallyConfirmed,
    Declared,
    Candidate,
    Unknown,
    UnresolvedDynamic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectivePolicy {
    Expose,
    Restricted,
    HumanOnly,
    Internal,
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub symbol: String,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCounts {
    pub covered: u64,
    pub restricted: u64,
    pub partial: u64,
    pub uncovered: u64,
    pub human_only: u64,
    pub unknown: u64,
    pub policy_violation: u64,
    pub internal: u64,
    #[serde(default)]
    pub missing: u64,
}

impl StatusCounts {
    pub fn increment(&mut self, status: OperationStatus) {
        match status {
            OperationStatus::Covered => self.covered += 1,
            OperationStatus::Restricted => self.restricted += 1,
            OperationStatus::Partial => self.partial += 1,
            OperationStatus::Uncovered => self.uncovered += 1,
            OperationStatus::HumanOnly => self.human_only += 1,
            OperationStatus::Unknown => self.unknown += 1,
            OperationStatus::PolicyViolation => self.policy_violation += 1,
            OperationStatus::Internal => self.internal += 1,
            OperationStatus::Missing => self.missing += 1,
        }
    }

    #[must_use]
    pub fn covered_numerator(&self) -> u64 {
        self.covered + self.restricted
    }

    #[must_use]
    pub fn raw_denominator(&self) -> u64 {
        self.covered
            + self.restricted
            + self.partial
            + self.uncovered
            + self.human_only
            + self.unknown
            + self.policy_violation
    }

    #[must_use]
    pub fn intended_denominator(&self) -> u64 {
        self.raw_denominator()
            .saturating_sub(self.human_only)
            .saturating_sub(self.policy_violation)
    }

    #[must_use]
    pub fn total_exposed(&self) -> u64 {
        self.covered + self.restricted + self.partial + self.policy_violation
    }

    #[must_use]
    pub fn raw_coverage_pct(&self) -> Option<f64> {
        pct(self.covered_numerator(), self.raw_denominator())
    }

    #[must_use]
    pub fn intended_coverage_pct(&self) -> Option<f64> {
        pct(self.covered_numerator(), self.intended_denominator())
    }

    #[must_use]
    pub fn expected_implementation_pct(&self) -> Option<f64> {
        let raw = self.raw_denominator();
        pct(raw, raw + self.missing)
    }

    #[must_use]
    pub fn target_coverage_pct(&self, missing_intended: u64) -> Option<f64> {
        pct(
            self.covered_numerator(),
            self.intended_denominator() + missing_intended,
        )
    }

    #[must_use]
    pub fn analysis_confidence_pct(&self) -> Option<f64> {
        let raw = self.raw_denominator();
        pct(raw.saturating_sub(self.unknown), raw)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfo {
    pub org: String,
    pub name: String,
    pub commit_sha: Option<String>,
    pub dirty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzerInfo {
    pub name: String,
    pub version: String,
    pub mode: crate::policy::AnalysisMode,
    pub incremental: bool,
    pub fail_on_policy_violation: bool,
    pub languages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detectors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub counts: StatusCounts,
    pub raw_denominator: u64,
    pub intended_denominator: u64,
    pub raw_coverage_pct: Option<f64>,
    pub intended_coverage_pct: Option<f64>,
    pub analysis_confidence_pct: Option<f64>,
    pub declared_only_count: u64,
    pub policy_violations_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_implementation_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_coverage_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_inventory_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImplementationCoverage {
    pub reachable_symbols: u64,
    pub total_symbols: u64,
    pub pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaCoverage {
    pub with_schema: u64,
    pub total_exposed: u64,
    pub pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateCoverage {
    pub observable_via_axp: u64,
    pub total_discovered: u64,
    pub pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageMetrics {
    pub implementation_coverage: Option<ImplementationCoverage>,
    pub schema_coverage: SchemaCoverage,
    pub state_coverage: StateCoverage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleSummary {
    pub name: String,
    pub counts: StatusCounts,
    pub raw_coverage_pct: Option<f64>,
    pub intended_coverage_pct: Option<f64>,
    pub analysis_confidence_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationEntry {
    pub id: String,
    pub module: String,
    pub status: OperationStatus,
    pub confidence: EvidenceConfidence,
    pub policy: EffectivePolicy,
    pub app_entry_points: Vec<SourceLocation>,
    pub domain_handlers: Vec<SourceLocation>,
    pub axp_capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub operation_id: String,
    pub axp_capabilities: Vec<String>,
    pub policy_match: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffSummary {
    pub base_ref: String,
    pub added_operations: u64,
    pub removed_operations: u64,
    pub added_mappings: u64,
    pub removed_mappings: u64,
    pub new_uncovered: Vec<String>,
    pub removed_operation_ids: Vec<String>,
    pub raw_coverage_delta_pct: Option<f64>,
    pub intended_coverage_delta_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageReport {
    pub schema_version: String,
    pub standard_version: String,
    pub generated_at: String,
    pub app: AppInfo,
    pub analyzer: AnalyzerInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_path: Option<String>,
    pub summary: CoverageSummary,
    pub metrics: CoverageMetrics,
    pub modules: Vec<ModuleSummary>,
    pub operations: Vec<OperationEntry>,
    pub policy_violations: Vec<PolicyViolation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffSummary>,
    pub passed: bool,
}

/// Group counts by module name in deterministic alphabetical order.
pub fn build_module_summaries(entries: &[(String, OperationStatus)]) -> Vec<ModuleSummary> {
    let mut map: BTreeMap<String, StatusCounts> = BTreeMap::new();
    for (module, status) in entries {
        map.entry(module.clone()).or_default().increment(*status);
    }
    map.into_iter()
        .map(|(name, counts)| ModuleSummary {
            raw_coverage_pct: counts.raw_coverage_pct(),
            intended_coverage_pct: counts.intended_coverage_pct(),
            analysis_confidence_pct: counts.analysis_confidence_pct(),
            name,
            counts,
        })
        .collect()
}
