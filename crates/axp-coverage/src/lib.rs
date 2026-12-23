//! Core AXP Coverage 1.0 library — exact math, policy rules, and report engine.

pub mod engine;
pub mod math;
pub mod model;
pub mod policy;

pub use engine::{DiscoveredOperation, EvaluationInput, compute_diff, evaluate_coverage};
pub use math::{delta_pct, pct};
pub use model::{
    AnalyzerInfo, AppInfo, CoverageMetrics, CoverageReport, CoverageSummary, DiffSummary,
    EffectivePolicy, EvidenceConfidence, ImplementationCoverage, ModuleSummary, OperationEntry,
    OperationStatus, PolicyViolation, SchemaCoverage, SourceLocation, StateCoverage, StatusCounts,
};
pub use policy::{
    AnalysisMode, CoverageSection, ExpectedInventoryFile, ExpectedOperation,
    ExpectedOperationEntry, ExposurePolicy, ManifestOperation, ManifestSection, MatchedRule,
    OperationRule, PolicyError, RulePolicy, glob_match_segments, load_expected_inventory,
    specificity_key,
};
