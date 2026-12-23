//! Core evaluation engine converting discovered operations + exposure policy
//! into a strictly schema-compliant [`CoverageReport`].

use std::collections::{BTreeMap, BTreeSet};

use crate::math::{delta_pct, pct};
use crate::model::{
    AnalyzerInfo, AppInfo, CoverageMetrics, CoverageReport, CoverageSummary, DiffSummary,
    EffectivePolicy, EvidenceConfidence, ImplementationCoverage, OperationEntry, OperationStatus,
    PolicyViolation, SchemaCoverage, SourceLocation, StateCoverage, StatusCounts,
    build_module_summaries,
};
use crate::policy::{ExpectedOperation, ExposurePolicy, RulePolicy};

/// Raw discovered operation before policy classification.
#[derive(Debug, Clone)]
pub struct DiscoveredOperation {
    pub id: String,
    pub module: String,
    pub app_entry_points: Vec<SourceLocation>,
    pub domain_handlers: Vec<SourceLocation>,
    pub axp_capabilities: Vec<String>,
    pub has_schema: bool,
    pub is_partial: bool,
    pub confidence: EvidenceConfidence,
    /// Fallback policy from `manifest.operations[].exposure` when no explicit `operations[]` rule matches.
    pub manifest_policy: Option<(RulePolicy, Option<String>)>,
}

/// Inputs to [`evaluate_coverage`].
#[derive(Debug, Clone)]
pub struct EvaluationInput {
    pub app: AppInfo,
    pub analyzer: AnalyzerInfo,
    pub policy_path: Option<String>,
    pub generated_at: String,
    pub operations: Vec<DiscoveredOperation>,
    pub reachable_symbols: Option<(u64, u64)>,
    pub state_counts: (u64, u64),
    pub include_internal: bool,
    pub diff: Option<DiffSummary>,
    pub expected_operations: Vec<ExpectedOperation>,
    pub expected_inventory_path: Option<String>,
}

/// Evaluate discovered operations against an [`ExposurePolicy`] and build a schema-valid [`CoverageReport`].
#[must_use]
pub fn evaluate_coverage(input: EvaluationInput, policy: &ExposurePolicy) -> CoverageReport {
    let mut counts = StatusCounts::default();
    let mut module_pairs = Vec::with_capacity(input.operations.len());
    let mut operations = Vec::with_capacity(input.operations.len());
    let mut policy_violations = Vec::new();
    let mut declared_only_count = 0u64;
    let mut exposed_with_schema = 0u64;
    let mut discovered_ids = BTreeSet::new();
    let mut discovered_caps = BTreeSet::new();

    for mut op in input.operations {
        let is_confirmed = matches!(
            op.confidence,
            EvidenceConfidence::Confirmed | EvidenceConfidence::StructurallyConfirmed
        );
        let has_axp = !op.axp_capabilities.is_empty();

        let matched = policy.resolve_operation(&op.id);
        let (eff_policy, policy_match, policy_reason) = match matched {
            Some(m) => (rule_to_effective(m.policy), Some(m.pattern), m.reason),
            None => match op.manifest_policy.take() {
                Some((rp, reason)) => (rule_to_effective(rp), Some(op.id.clone()), reason),
                None => match policy.coverage.default_policy {
                    Some(dp) => (rule_to_effective(dp), None, None),
                    None => (EffectivePolicy::Default, None, None),
                },
            },
        };

        // Registration-only `Candidate` ops without a resolved domain handler MUST NOT
        // clear `expected_inventory` `missing` status (COVERAGE.md §3/§5, ANAS §12.2).
        if op.confidence != EvidenceConfidence::Candidate || !op.domain_handlers.is_empty() {
            discovered_ids.insert(op.id.clone());
        }
        if is_confirmed
            && has_axp
            && !matches!(
                eff_policy,
                EffectivePolicy::HumanOnly | EffectivePolicy::Internal
            )
        {
            for cap in &op.axp_capabilities {
                discovered_caps.insert(cap.clone());
            }
        }

        if op.confidence == EvidenceConfidence::Declared && has_axp {
            declared_only_count += 1;
        }

        let status = match eff_policy {
            EffectivePolicy::HumanOnly | EffectivePolicy::Internal => {
                if has_axp && is_confirmed {
                    policy_violations.push(PolicyViolation {
                        operation_id: op.id.clone(),
                        axp_capabilities: op.axp_capabilities.clone(),
                        policy_match: policy_match.unwrap_or_else(|| op.id.clone()),
                        reason: policy_reason
                            .clone()
                            .unwrap_or_else(|| "prohibited by exposure policy".into()),
                    });
                    OperationStatus::PolicyViolation
                } else {
                    op.axp_capabilities.clear();
                    if eff_policy == EffectivePolicy::HumanOnly {
                        OperationStatus::HumanOnly
                    } else {
                        OperationStatus::Internal
                    }
                }
            }
            EffectivePolicy::Restricted => {
                if has_axp && is_confirmed {
                    if op.is_partial {
                        OperationStatus::Partial
                    } else {
                        OperationStatus::Restricted
                    }
                } else {
                    let s = status_for_unconfirmed(op.confidence);
                    if s == OperationStatus::Uncovered {
                        op.axp_capabilities.clear();
                    }
                    s
                }
            }
            EffectivePolicy::Expose | EffectivePolicy::Default => {
                if has_axp && is_confirmed {
                    if op.is_partial {
                        OperationStatus::Partial
                    } else {
                        OperationStatus::Covered
                    }
                } else {
                    let s = status_for_unconfirmed(op.confidence);
                    if s == OperationStatus::Uncovered {
                        op.axp_capabilities.clear();
                    }
                    s
                }
            }
        };

        if matches!(
            status,
            OperationStatus::Covered
                | OperationStatus::Restricted
                | OperationStatus::Partial
                | OperationStatus::PolicyViolation
        ) && op.has_schema
        {
            exposed_with_schema += 1;
        }

        counts.increment(status);
        module_pairs.push((op.module.clone(), status));

        if status != OperationStatus::Internal || input.include_internal {
            operations.push(OperationEntry {
                id: op.id,
                module: op.module,
                status,
                confidence: op.confidence,
                policy: eff_policy,
                app_entry_points: op.app_entry_points,
                domain_handlers: op.domain_handlers,
                axp_capabilities: op.axp_capabilities,
                reason: policy_reason,
            });
        }
    }

    let has_expected_inventory =
        input.expected_inventory_path.is_some() || !input.expected_operations.is_empty();
    let mut missing_intended = 0u64;

    for exp in input.expected_operations {
        if discovered_ids.contains(&exp.id) || discovered_caps.contains(&exp.id) {
            continue;
        }
        let (eff_policy, policy_reason) = match policy.resolve_operation(&exp.id) {
            Some(m) => (rule_to_effective(m.policy), m.reason.or(exp.reason)),
            None => match exp.policy {
                Some(rp) => (rule_to_effective(rp), exp.reason),
                None => (EffectivePolicy::Default, exp.reason),
            },
        };
        if !matches!(
            eff_policy,
            EffectivePolicy::HumanOnly | EffectivePolicy::Internal
        ) {
            missing_intended += 1;
        }
        counts.increment(OperationStatus::Missing);
        module_pairs.push((exp.module.clone(), OperationStatus::Missing));
        operations.push(OperationEntry {
            id: exp.id,
            module: exp.module,
            status: OperationStatus::Missing,
            confidence: EvidenceConfidence::Declared,
            policy: eff_policy,
            app_entry_points: Vec::new(),
            domain_handlers: Vec::new(),
            axp_capabilities: Vec::new(),
            reason: policy_reason,
        });
    }

    let modules = build_module_summaries(&module_pairs);
    let raw_denominator = counts.raw_denominator();
    let intended_denominator = counts.intended_denominator();
    let total_exposed = counts.total_exposed();
    let policy_violations_count = policy_violations.len() as u64;

    let passed = !(input.analyzer.fail_on_policy_violation && policy_violations_count > 0);

    let implementation_coverage =
        input
            .reachable_symbols
            .map(|(reach, total)| ImplementationCoverage {
                reachable_symbols: reach,
                total_symbols: total,
                pct: pct(reach, total),
            });

    CoverageReport {
        schema_version: "1.0.0".to_string(),
        standard_version: "1.0.0".to_string(),
        generated_at: input.generated_at,
        app: input.app,
        analyzer: input.analyzer,
        policy_path: input.policy_path,
        summary: CoverageSummary {
            raw_coverage_pct: counts.raw_coverage_pct(),
            intended_coverage_pct: counts.intended_coverage_pct(),
            analysis_confidence_pct: counts.analysis_confidence_pct(),
            expected_implementation_pct: has_expected_inventory
                .then(|| counts.expected_implementation_pct())
                .flatten(),
            target_coverage_pct: has_expected_inventory
                .then(|| counts.target_coverage_pct(missing_intended))
                .flatten(),
            expected_inventory_path: has_expected_inventory
                .then_some(input.expected_inventory_path)
                .flatten(),
            counts,
            raw_denominator,
            intended_denominator,
            declared_only_count,
            policy_violations_count,
        },
        metrics: CoverageMetrics {
            implementation_coverage,
            schema_coverage: SchemaCoverage {
                with_schema: exposed_with_schema,
                total_exposed,
                pct: pct(exposed_with_schema, total_exposed),
            },
            state_coverage: StateCoverage {
                observable_via_axp: input.state_counts.0,
                total_discovered: input.state_counts.1,
                pct: pct(input.state_counts.0, input.state_counts.1),
            },
        },
        modules,
        operations,
        policy_violations,
        diff: input.diff,
        passed,
    }
}

fn rule_to_effective(rp: RulePolicy) -> EffectivePolicy {
    match rp {
        RulePolicy::Expose => EffectivePolicy::Expose,
        RulePolicy::Restricted => EffectivePolicy::Restricted,
        RulePolicy::HumanOnly => EffectivePolicy::HumanOnly,
        RulePolicy::Internal => EffectivePolicy::Internal,
    }
}

/// Compute a deterministic [`DiffSummary`] between a base and current [`CoverageReport`].
#[must_use]
pub fn compute_diff(
    base_ref: &str,
    base: &CoverageReport,
    current: &CoverageReport,
) -> DiffSummary {
    let base_ops: BTreeMap<&str, &OperationEntry> =
        base.operations.iter().map(|o| (o.id.as_str(), o)).collect();
    let curr_ops: BTreeMap<&str, &OperationEntry> = current
        .operations
        .iter()
        .map(|o| (o.id.as_str(), o))
        .collect();

    let mut added_operations = 0u64;
    let mut removed_operations = 0u64;
    let mut added_mappings = 0u64;
    let mut removed_mappings = 0u64;
    let mut new_uncovered = Vec::new();
    let mut removed_operation_ids = Vec::new();

    for (id, op) in &curr_ops {
        let curr_covered = matches!(
            op.status,
            OperationStatus::Covered | OperationStatus::Restricted
        );
        match base_ops.get(id) {
            None => {
                added_operations += 1;
                if curr_covered {
                    added_mappings += 1;
                } else if op.status == OperationStatus::Uncovered {
                    new_uncovered.push((*id).to_string());
                }
            }
            Some(prev) => {
                let prev_covered = matches!(
                    prev.status,
                    OperationStatus::Covered | OperationStatus::Restricted
                );
                if curr_covered && !prev_covered {
                    added_mappings += 1;
                } else if !curr_covered && prev_covered {
                    removed_mappings += 1;
                    if op.status == OperationStatus::Uncovered {
                        new_uncovered.push((*id).to_string());
                    }
                }
            }
        }
    }

    for (id, prev) in &base_ops {
        if !curr_ops.contains_key(id) {
            removed_operations += 1;
            removed_operation_ids.push((*id).to_string());
            if matches!(
                prev.status,
                OperationStatus::Covered | OperationStatus::Restricted
            ) {
                removed_mappings += 1;
            }
        }
    }

    DiffSummary {
        base_ref: base_ref.to_string(),
        added_operations,
        removed_operations,
        added_mappings,
        removed_mappings,
        new_uncovered,
        removed_operation_ids,
        raw_coverage_delta_pct: delta_pct(
            current.summary.raw_coverage_pct,
            base.summary.raw_coverage_pct,
        ),
        intended_coverage_delta_pct: delta_pct(
            current.summary.intended_coverage_pct,
            base.summary.intended_coverage_pct,
        ),
    }
}

fn status_for_unconfirmed(confidence: EvidenceConfidence) -> OperationStatus {
    match confidence {
        EvidenceConfidence::Unknown | EvidenceConfidence::UnresolvedDynamic => {
            OperationStatus::Unknown
        }
        EvidenceConfidence::Declared
        | EvidenceConfidence::Candidate
        | EvidenceConfidence::Confirmed
        | EvidenceConfidence::StructurallyConfirmed => OperationStatus::Uncovered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::AnalysisMode;

    #[test]
    fn policy_violation_sets_passed_false() {
        let policy = ExposurePolicy::from_toml_str(
            r#"
[coverage]
mode = "auto"
fail_on_policy_violation = true

[coverage.human_only]
"admin.*" = "admin action"
"#,
        )
        .unwrap();

        let report = evaluate_coverage(
            EvaluationInput {
                app: AppInfo {
                    org: "axp-foundation".into(),
                    name: "demo".into(),
                    commit_sha: None,
                    dirty: true,
                    version: None,
                },
                analyzer: AnalyzerInfo {
                    name: "axp-coverage".into(),
                    version: "0.1.0".into(),
                    mode: AnalysisMode::Auto,
                    incremental: false,
                    fail_on_policy_violation: true,
                    languages: vec!["rust".into()],
                    detectors: vec![],
                },
                policy_path: None,
                generated_at: "2026-12-22T00:00:00Z".into(),
                operations: vec![DiscoveredOperation {
                    id: "admin.reset".into(),
                    module: "admin".into(),
                    app_entry_points: vec![],
                    domain_handlers: vec![],
                    axp_capabilities: vec!["demo.admin.reset".into()],
                    has_schema: true,
                    is_partial: false,
                    confidence: EvidenceConfidence::Confirmed,
                    manifest_policy: None,
                }],
                reachable_symbols: None,
                state_counts: (0, 0),
                include_internal: false,
                diff: None,
                expected_operations: vec![],
                expected_inventory_path: None,
            },
            &policy,
        );

        assert!(!report.passed);
        assert_eq!(report.summary.policy_violations_count, 1);
        assert_eq!(report.summary.counts.policy_violation, 1);
        assert_eq!(report.summary.raw_coverage_pct, Some(0.0));
        assert_eq!(report.summary.intended_coverage_pct, None);
        assert_eq!(report.summary.expected_implementation_pct, None);
        assert_eq!(report.summary.target_coverage_pct, None);
        assert_eq!(report.summary.expected_inventory_path, None);
    }

    #[test]
    fn expected_inventory_emits_missing_and_computes_target_metrics() {
        let policy = ExposurePolicy::default();
        let report = evaluate_coverage(
            EvaluationInput {
                app: AppInfo {
                    org: "axp-foundation".into(),
                    name: "demo".into(),
                    commit_sha: None,
                    dirty: true,
                    version: None,
                },
                analyzer: AnalyzerInfo {
                    name: "axp-coverage".into(),
                    version: "0.1.0".into(),
                    mode: AnalysisMode::Auto,
                    incremental: false,
                    fail_on_policy_violation: true,
                    languages: vec!["rust".into()],
                    detectors: vec!["expected_inventory".into()],
                },
                policy_path: None,
                generated_at: "2026-12-22T00:00:00Z".into(),
                operations: vec![DiscoveredOperation {
                    id: "nav.goto".into(),
                    module: "nav".into(),
                    app_entry_points: vec![],
                    domain_handlers: vec![],
                    axp_capabilities: vec!["demo.nav.goto".into()],
                    has_schema: true,
                    is_partial: false,
                    confidence: EvidenceConfidence::Confirmed,
                    manifest_policy: None,
                }],
                reachable_symbols: None,
                state_counts: (0, 0),
                include_internal: false,
                diff: None,
                expected_operations: vec![
                    ExpectedOperation {
                        id: "nav.goto".into(),
                        module: "nav".into(),
                        policy: None,
                        reason: None,
                    },
                    ExpectedOperation {
                        id: "nav.back".into(),
                        module: "nav".into(),
                        policy: None,
                        reason: Some("missing impl".into()),
                    },
                ],
                expected_inventory_path: Some("inventories/nav.toml".into()),
            },
            &policy,
        );

        assert_eq!(report.summary.counts.missing, 1);
        assert_eq!(report.summary.expected_implementation_pct, Some(50.0));
        assert_eq!(report.summary.target_coverage_pct, Some(50.0));
        assert_eq!(
            report.summary.expected_inventory_path.as_deref(),
            Some("inventories/nav.toml")
        );
        let missing = report
            .operations
            .iter()
            .find(|o| o.id == "nav.back")
            .unwrap();
        assert_eq!(missing.status, OperationStatus::Missing);
        assert_eq!(missing.confidence, EvidenceConfidence::Declared);
    }

    #[test]
    fn missing_human_only_expected_op_does_not_lower_target_coverage() {
        let policy = ExposurePolicy::default();
        let report = evaluate_coverage(
            EvaluationInput {
                app: AppInfo {
                    org: "axp-foundation".into(),
                    name: "demo".into(),
                    commit_sha: None,
                    dirty: true,
                    version: None,
                },
                analyzer: AnalyzerInfo {
                    name: "axp-coverage".into(),
                    version: "0.1.0".into(),
                    mode: AnalysisMode::Auto,
                    incremental: false,
                    fail_on_policy_violation: true,
                    languages: vec!["rust".into()],
                    detectors: vec!["expected_inventory".into()],
                },
                policy_path: None,
                generated_at: "2026-12-22T00:00:00Z".into(),
                operations: vec![DiscoveredOperation {
                    id: "nav.goto".into(),
                    module: "nav".into(),
                    app_entry_points: vec![],
                    domain_handlers: vec![],
                    axp_capabilities: vec!["demo.nav.goto".into()],
                    has_schema: true,
                    is_partial: false,
                    confidence: EvidenceConfidence::Confirmed,
                    manifest_policy: None,
                }],
                reachable_symbols: None,
                state_counts: (0, 0),
                include_internal: false,
                diff: None,
                expected_operations: vec![
                    ExpectedOperation {
                        id: "nav.goto".into(),
                        module: "nav".into(),
                        policy: None,
                        reason: None,
                    },
                    ExpectedOperation {
                        id: "admin.nuke".into(),
                        module: "admin".into(),
                        policy: Some(RulePolicy::HumanOnly),
                        reason: Some("manual only".into()),
                    },
                ],
                expected_inventory_path: Some("inventories/nav.toml".into()),
            },
            &policy,
        );

        assert_eq!(report.summary.counts.missing, 1);
        assert_eq!(report.summary.expected_implementation_pct, Some(50.0));
        assert_eq!(report.summary.target_coverage_pct, Some(100.0));
    }

    #[test]
    fn expected_inventory_matches_discovered_capability_ids() {
        let policy = ExposurePolicy::from_toml_str(
            r#"
[coverage.restricted]
"items.delete" = "Destructive delete requires approval"
"#,
        )
        .unwrap();
        let report = evaluate_coverage(
            EvaluationInput {
                app: AppInfo {
                    org: "axp-foundation".into(),
                    name: "demo".into(),
                    commit_sha: None,
                    dirty: false,
                    version: None,
                },
                analyzer: AnalyzerInfo {
                    name: "axp-coverage".into(),
                    version: "0.1.0".into(),
                    mode: AnalysisMode::Auto,
                    incremental: false,
                    fail_on_policy_violation: true,
                    languages: vec!["rust".into()],
                    detectors: vec!["axp_registrations".into(), "expected_inventory".into()],
                },
                policy_path: None,
                generated_at: "2026-12-22T00:00:00Z".into(),
                operations: vec![
                    DiscoveredOperation {
                        id: "items.list".into(),
                        module: "items".into(),
                        app_entry_points: vec![],
                        domain_handlers: vec![],
                        axp_capabilities: vec!["demo.items.list".into()],
                        has_schema: true,
                        is_partial: false,
                        confidence: EvidenceConfidence::StructurallyConfirmed,
                        manifest_policy: None,
                    },
                    DiscoveredOperation {
                        id: "items.delete".into(),
                        module: "items".into(),
                        app_entry_points: vec![],
                        domain_handlers: vec![],
                        axp_capabilities: vec!["demo.items.delete".into()],
                        has_schema: true,
                        is_partial: false,
                        confidence: EvidenceConfidence::StructurallyConfirmed,
                        manifest_policy: None,
                    },
                ],
                reachable_symbols: None,
                state_counts: (0, 0),
                include_internal: false,
                diff: None,
                expected_operations: vec![
                    ExpectedOperation {
                        id: "demo.items.list".into(),
                        module: "items".into(),
                        policy: None,
                        reason: None,
                    },
                    ExpectedOperation {
                        id: "demo.items.delete".into(),
                        module: "items".into(),
                        policy: Some(RulePolicy::Restricted),
                        reason: None,
                    },
                ],
                expected_inventory_path: Some("inventories/items.toml".into()),
            },
            &policy,
        );

        assert_eq!(report.summary.counts.missing, 0);
        assert_eq!(report.summary.counts.covered, 1);
        assert_eq!(report.summary.counts.restricted, 1);
        assert_eq!(report.summary.expected_implementation_pct, Some(100.0));
        assert_eq!(report.summary.target_coverage_pct, Some(100.0));
        let list_op = report
            .operations
            .iter()
            .find(|o| o.id == "items.list")
            .unwrap();
        assert_eq!(list_op.status, OperationStatus::Covered);
        let delete_op = report
            .operations
            .iter()
            .find(|o| o.id == "items.delete")
            .unwrap();
        assert_eq!(delete_op.status, OperationStatus::Restricted);
    }

    #[test]
    fn registration_only_candidate_does_not_clear_expected_inventory_missing() {
        let policy = ExposurePolicy::default();
        let report = evaluate_coverage(
            EvaluationInput {
                app: AppInfo {
                    org: "axp-foundation".into(),
                    name: "demo".into(),
                    commit_sha: None,
                    dirty: false,
                    version: None,
                },
                analyzer: AnalyzerInfo {
                    name: "axp-coverage".into(),
                    version: "0.1.0".into(),
                    mode: AnalysisMode::Auto,
                    incremental: false,
                    fail_on_policy_violation: true,
                    languages: vec!["rust".into()],
                    detectors: vec!["axp_registrations".into(), "expected_inventory".into()],
                },
                policy_path: None,
                generated_at: "2026-12-23T00:00:00Z".into(),
                operations: vec![DiscoveredOperation {
                    id: "demo.items.stub".into(),
                    module: "items".into(),
                    app_entry_points: vec![],
                    domain_handlers: vec![],
                    axp_capabilities: vec!["demo.items.stub".into()],
                    has_schema: true,
                    is_partial: false,
                    confidence: EvidenceConfidence::Candidate,
                    manifest_policy: None,
                }],
                reachable_symbols: None,
                state_counts: (0, 0),
                include_internal: false,
                diff: None,
                expected_operations: vec![ExpectedOperation {
                    id: "demo.items.stub".into(),
                    module: "items".into(),
                    policy: None,
                    reason: None,
                }],
                expected_inventory_path: Some("inventories/items.toml".into()),
            },
            &policy,
        );

        assert_eq!(report.summary.counts.covered, 0);
        assert_eq!(report.summary.counts.uncovered, 1);
        assert_eq!(report.summary.counts.missing, 1);
        assert_eq!(report.summary.target_coverage_pct, Some(0.0));
    }
}
