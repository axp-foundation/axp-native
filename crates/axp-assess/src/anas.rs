//! Offline engineering guidance. Associations never feed scoring or integrity decisions.
use serde_json::{Value, json};

const INDEX: &str = include_str!("../../../spec/anas/requirements.json");

pub fn is_query(s: &str) -> bool {
    ["ANAS-", "AF-", "HI-", "surface:"]
        .iter()
        .any(|p| s.starts_with(p))
        || (s.starts_with('d') && s.contains('.') && !s.ends_with(".json"))
}

pub fn lookup(subject: &str) -> Result<Value, String> {
    let index: Value = serde_json::from_str(INDEX).map_err(|e| e.to_string())?;
    let rules = index["requirements"]
        .as_array()
        .ok_or("invalid ANAS registry")?;
    let surface = subject.strip_prefix("surface:");
    if let Some(name) = surface
        && !rules.iter().any(|r| r["surface"] == name)
    {
        return Err(format!("Unknown ANAS surface {name}"));
    }
    let mut matches = Vec::new();
    for r in rules {
        if r["id"] == subject
            || r["parent"] == subject
            || surface.is_some_and(|s| r["surface"] == s || r["surface"] == "all")
            || ["checks", "invariants", "failures"].iter().any(|k| {
                r[k].as_array()
                    .is_some_and(|xs| xs.iter().any(|x| x == subject))
            })
        {
            let mut rule = r.clone();
            rule["implementation"] =
                index["implementation"][r["id"].as_str().unwrap_or_default()].clone();
            matches.push(rule);
        }
    }
    let exception = &index["exceptions"][subject];
    if matches.is_empty() && exception.is_null() {
        return Err(format!("Unknown ANAS reference {subject}"));
    }
    let failure = index["failures"]
        .as_array()
        .and_then(|xs| xs.iter().find(|x| x["id"] == subject));
    Ok(json!({
        "status":index["status"], "subject":subject, "requirements":matches,
        "failure":failure, "exception":exception,
        "certification_consequence":"No automatic tier change. Apply mapped checks and invariant gates under the pinned rubric and Platinum rules. Missing applicable proof earns no credit.",
        "confidence":"Reference only. Related failures are hypotheses. No execution observed by lookup."
    }))
}

pub fn display(result: &Value, machine: bool) {
    if machine {
        println!("{result}");
        return;
    }
    println!(
        "ANAS Draft · {}",
        result["subject"].as_str().unwrap_or_default()
    );
    if let Some(exception) = result["exception"].as_str() {
        println!("{exception}");
    }
    let failure = &result["failure"];
    if !failure.is_null() {
        for k in [
            "symptom",
            "possible_cause",
            "challenge",
            "remediation",
            "evidence",
            "source",
        ] {
            println!("{k}  {}", failure[k].as_str().unwrap_or_default());
        }
    }
    for rule in result["requirements"].as_array().into_iter().flatten() {
        let field = |k: &str| rule[k].as_str().unwrap_or_default();
        println!(
            "{} {} · {} · {}\n  {}\n  Repair and retest  {}\n  Verification  {} {}\n  Insufficient  {}\n  Automation  {}\n  Related  {} {} {}\n  {}",
            field("id"),
            field("title"),
            field("strength"),
            field("applicability"),
            field("summary"),
            field("remediation"),
            field("required_evidence"),
            rule["evidence_classes"],
            field("insufficient_evidence"),
            rule["implementation"]["status"]
                .as_str()
                .unwrap_or_default(),
            rule["invariants"],
            rule["checks"],
            rule["failures"],
            field("source")
        );
    }
    println!(
        "{}\n{}",
        result["confidence"].as_str().unwrap_or_default(),
        result["certification_consequence"]
            .as_str()
            .unwrap_or_default()
    );
}

/// Invariants are stored by rubric name outside the dimension scoring trace.
pub fn invariant(report: &Value, check: Option<&str>) -> Result<Option<Value>, String> {
    let Some(code) = check.filter(|id| id.starts_with("HI-")) else {
        return Ok(None);
    };
    let rubric: Value = serde_json::from_str(crate::RUBRIC_JSON).map_err(|e| e.to_string())?;
    let rule = rubric["platinum_invariants"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|rule| rule["code"] == code)
        .ok_or_else(|| format!("Unknown invariant {code}"))?;
    let key = rule["id"].as_str().ok_or("Missing invariant name")?;
    let observation = report["platinum_invariants"]
        .get(key)
        .ok_or_else(|| format!("{code} absent from report"))?;
    Ok(Some(json!({
        "requirement_id":code,"expected":rule["summary"],"observed":observation,
        "evidence_ref":format!("/platinum_invariants/{key}"),
        "evidence_class":report["verification"]["evidence_class"],
        "consequence":"Applicable failure or missing proof blocks Platinum. See the recorded verdict for lower tiers."
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lookup_current_draft() {
        assert_eq!(lookup("ANAS-19.08").unwrap()["status"], "draft");
        assert_eq!(
            lookup("AF-003").unwrap()["requirements"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(lookup("surface:unknown").is_err());
        assert!(lookup("ANAS-19.99").is_err());
    }
}
