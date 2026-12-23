#![allow(dead_code)]

use jsonschema::{Resource, Validator};
use serde_json::Value;

pub const PROTOCOL_VERSION: &str = "1.0.0";
pub const PROTOCOL_SOURCE: &str = "ml-rust/axp@305a92aad42490790879c9c8c33784554941ffe4";

const COMMON_SCHEMA: &str = include_str!("../schemas/v1.0/common.json");
const ERROR_REASONS_SCHEMA: &str = include_str!("../schemas/v1.0/error-reasons.json");

const SESSION_OPEN_REQ: &str = include_str!("../schemas/v1.0/session.open.request.json");
const SESSION_OPEN_RES: &str = include_str!("../schemas/v1.0/session.open.response.json");
const SESSION_CLOSE_REQ: &str = include_str!("../schemas/v1.0/session.close.request.json");
const SESSION_CLOSE_RES: &str = include_str!("../schemas/v1.0/session.close.response.json");

const AXP_INDEX_REQ: &str = include_str!("../schemas/v1.0/axp.index.request.json");
const AXP_INDEX_RES: &str = include_str!("../schemas/v1.0/axp.index.response.json");
const AXP_DESCRIBE_REQ: &str = include_str!("../schemas/v1.0/axp.describe.request.json");
const AXP_DESCRIBE_RES: &str = include_str!("../schemas/v1.0/axp.describe.response.json");
const AXP_DESCRIBE_BATCH_REQ: &str =
    include_str!("../schemas/v1.0/axp.describe_batch.request.json");
const AXP_DESCRIBE_BATCH_RES: &str =
    include_str!("../schemas/v1.0/axp.describe_batch.response.json");

const STATE_LIST_REQ: &str = include_str!("../schemas/v1.0/state.list.request.json");
const STATE_LIST_RES: &str = include_str!("../schemas/v1.0/state.list.response.json");
const STATE_READ_REQ: &str = include_str!("../schemas/v1.0/state.read.request.json");
const STATE_READ_RES: &str = include_str!("../schemas/v1.0/state.read.response.json");
const STATE_READ_BATCH_REQ: &str = include_str!("../schemas/v1.0/state.read_batch.request.json");
const STATE_READ_BATCH_RES: &str = include_str!("../schemas/v1.0/state.read_batch.response.json");

const JOB_START_REQ: &str = include_str!("../schemas/v1.0/job.start.request.json");
const JOB_START_RES: &str = include_str!("../schemas/v1.0/job.start.response.json");
const JOB_STATUS_REQ: &str = include_str!("../schemas/v1.0/job.status.request.json");
const JOB_STATUS_RES: &str = include_str!("../schemas/v1.0/job.status.response.json");
const JOB_CANCEL_REQ: &str = include_str!("../schemas/v1.0/job.cancel.request.json");
const JOB_CANCEL_RES: &str = include_str!("../schemas/v1.0/job.cancel.response.json");
const JOB_RESPOND_REQ: &str = include_str!("../schemas/v1.0/job.respond.request.json");
const JOB_RESPOND_RES: &str = include_str!("../schemas/v1.0/job.respond.response.json");
const JOB_ATTACH_TICKET_REQ: &str = include_str!("../schemas/v1.0/job.attach_ticket.request.json");
const JOB_ATTACH_TICKET_RES: &str = include_str!("../schemas/v1.0/job.attach_ticket.response.json");

const SUPPORTED_METHODS: &[&str] = &[
    "session.open",
    "session.close",
    "axp.index",
    "axp.describe",
    "axp.describe_batch",
    "state.list",
    "state.read",
    "state.read_batch",
    "job.start",
    "job.status",
    "job.cancel",
    "job.respond",
    "job.attach_ticket",
];

pub fn supported_rpc_methods() -> &'static [&'static str] {
    SUPPORTED_METHODS
}

fn request_schema_str(method: &str) -> Option<&'static str> {
    match method {
        "session.open" => Some(SESSION_OPEN_REQ),
        "session.close" => Some(SESSION_CLOSE_REQ),
        "axp.index" => Some(AXP_INDEX_REQ),
        "axp.describe" => Some(AXP_DESCRIBE_REQ),
        "axp.describe_batch" => Some(AXP_DESCRIBE_BATCH_REQ),
        "state.list" => Some(STATE_LIST_REQ),
        "state.read" => Some(STATE_READ_REQ),
        "state.read_batch" => Some(STATE_READ_BATCH_REQ),
        "job.start" => Some(JOB_START_REQ),
        "job.status" => Some(JOB_STATUS_REQ),
        "job.cancel" => Some(JOB_CANCEL_REQ),
        "job.respond" => Some(JOB_RESPOND_REQ),
        "job.attach_ticket" => Some(JOB_ATTACH_TICKET_REQ),
        _ => None,
    }
}

fn response_schema_str(method: &str) -> Option<&'static str> {
    match method {
        "session.open" => Some(SESSION_OPEN_RES),
        "session.close" => Some(SESSION_CLOSE_RES),
        "axp.index" => Some(AXP_INDEX_RES),
        "axp.describe" => Some(AXP_DESCRIBE_RES),
        "axp.describe_batch" => Some(AXP_DESCRIBE_BATCH_RES),
        "state.list" => Some(STATE_LIST_RES),
        "state.read" => Some(STATE_READ_RES),
        "state.read_batch" => Some(STATE_READ_BATCH_RES),
        "job.start" => Some(JOB_START_RES),
        "job.status" => Some(JOB_STATUS_RES),
        "job.cancel" => Some(JOB_CANCEL_RES),
        "job.respond" => Some(JOB_RESPOND_RES),
        "job.attach_ticket" => Some(JOB_ATTACH_TICKET_RES),
        _ => None,
    }
}

fn compile_offline(schema_str: &str) -> Result<Validator, String> {
    let schema: Value = serde_json::from_str(schema_str)
        .map_err(|e| format!("failed to parse pinned schema: {e}"))?;
    let common: Value = serde_json::from_str(COMMON_SCHEMA)
        .map_err(|e| format!("failed to parse pinned common.json: {e}"))?;
    let error_reasons: Value = serde_json::from_str(ERROR_REASONS_SCHEMA)
        .map_err(|e| format!("failed to parse pinned error-reasons.json: {e}"))?;

    let common_res = Resource::from_contents(common)
        .map_err(|e| format!("invalid common.json resource: {e}"))?;
    let error_res = Resource::from_contents(error_reasons)
        .map_err(|e| format!("invalid error-reasons.json resource: {e}"))?;

    jsonschema::options()
        .with_resource("common.json", common_res.clone())
        .with_resource("https://axp.dev/schemas/v1.0/common.json", common_res)
        .with_resource("error-reasons.json", error_res.clone())
        .with_resource("https://axp.dev/schemas/v1.0/error-reasons.json", error_res)
        .build(&schema)
        .map_err(|e| format!("failed to compile pinned schema: {e}"))
}

pub fn validate_request_params(method: &str, params: &Value) -> Result<(), String> {
    let Some(schema_str) = request_schema_str(method) else {
        return Err(format!("unknown AXP RPC method: {method}"));
    };
    let validator = compile_offline(schema_str)?;
    if let Err(err) = validator.validate(params) {
        return Err(format!(
            "request params for {method} failed AXP 1.0 schema validation: {err}"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub enum RpcOutcome {
    Success(Value),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcValidationError {
    TransportError {
        http_status: u16,
        message: String,
    },
    ProtocolError {
        message: String,
    },
    ApplicationRejection {
        code: i64,
        message: String,
        reason: Option<String>,
    },
    AuthorizationDenial {
        code: i64,
        message: String,
        reason: Option<String>,
    },
    DomainFailure {
        code: i64,
        message: String,
        reason: Option<String>,
    },
}

impl std::fmt::Display for RpcValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TransportError {
                http_status,
                message,
            } => {
                write!(f, "transport error (HTTP {http_status}): {message}")
            }
            Self::ProtocolError { message } => write!(f, "protocol error: {message}"),
            Self::ApplicationRejection {
                code,
                message,
                reason,
            } => {
                write!(f, "application rejection ({code}, {reason:?}): {message}")
            }
            Self::AuthorizationDenial {
                code,
                message,
                reason,
            } => {
                write!(f, "authorization denial ({code}, {reason:?}): {message}")
            }
            Self::DomainFailure {
                code,
                message,
                reason,
            } => {
                write!(f, "domain failure ({code}, {reason:?}): {message}")
            }
        }
    }
}

impl std::error::Error for RpcValidationError {}

fn json_values_exact_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        _ => false,
    }
}

fn classify_rpc_error(error_obj: &Value) -> RpcValidationError {
    let code = error_obj.get("code").and_then(Value::as_i64).unwrap_or(0);
    let message = error_obj
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("unspecified RPC error")
        .to_string();
    let data = error_obj.get("data");
    let kind = data.and_then(|d| d.get("kind")).and_then(Value::as_str);
    let reason = data
        .and_then(|d| {
            d.get("details")
                .and_then(|dt| dt.get("reason"))
                .or_else(|| d.get("reason"))
        })
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let is_auth = matches!(kind, Some("unauthorized" | "forbidden"))
        || matches!(
            reason.as_deref(),
            Some(
                "unauthorized"
                    | "forbidden"
                    | "permission_denied"
                    | "cap_token_invalid"
                    | "cap_token_expired"
                    | "invalid_token"
                    | "auth_required"
            )
        );
    if is_auth {
        return RpcValidationError::AuthorizationDenial {
            code,
            message,
            reason,
        };
    }

    if (-32700..=-32600).contains(&code)
        || kind == Some("invalid_params")
        || reason.as_deref() == Some("unknown_field")
    {
        return RpcValidationError::ApplicationRejection {
            code,
            message,
            reason,
        };
    }

    RpcValidationError::DomainFailure {
        code,
        message,
        reason,
    }
}

pub fn validate_rpc_response(
    http_status: u16,
    expected_id: &Value,
    method: &str,
    expected_job_id: Option<&str>,
    raw_body: &str,
) -> Result<RpcOutcome, RpcValidationError> {
    if http_status != 200 {
        return Err(RpcValidationError::TransportError {
            http_status,
            message: format!("expected HTTP 200 for JSON-RPC response, got {http_status}"),
        });
    }

    let body: Value =
        serde_json::from_str(raw_body).map_err(|e| RpcValidationError::ProtocolError {
            message: format!("malformed JSON response body: {e}"),
        })?;

    let Some(obj) = body.as_object() else {
        return Err(RpcValidationError::ProtocolError {
            message: "JSON-RPC response must be a JSON object".to_string(),
        });
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(RpcValidationError::ProtocolError {
            message: "JSON-RPC response missing or invalid jsonrpc == \"2.0\"".to_string(),
        });
    }

    let Some(resp_id) = obj.get("id") else {
        return Err(RpcValidationError::ProtocolError {
            message: "JSON-RPC response missing required id field".to_string(),
        });
    };

    if !json_values_exact_eq(resp_id, expected_id) {
        return Err(RpcValidationError::ProtocolError {
            message: format!(
                "JSON-RPC response id {resp_id} does not match expected id {expected_id}"
            ),
        });
    }

    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if has_result == has_error {
        return Err(RpcValidationError::ProtocolError {
            message: "JSON-RPC response must contain exactly one of result or error".to_string(),
        });
    }

    if let Some(error_val) = obj.get("error") {
        return Err(classify_rpc_error(error_val));
    }

    let result = obj.get("result").cloned().unwrap_or(Value::Null);

    if let Some(schema_str) = response_schema_str(method) {
        let validator = compile_offline(schema_str)
            .map_err(|e| RpcValidationError::ProtocolError { message: e })?;
        if let Err(err) = validator.validate(&result) {
            return Err(RpcValidationError::ProtocolError {
                message: format!(
                    "response result for {method} failed AXP 1.0 schema validation: {err}"
                ),
            });
        }
    } else {
        return Err(RpcValidationError::ProtocolError {
            message: format!("unknown AXP RPC method: {method}"),
        });
    }

    if let Some(expected_jid) = expected_job_id {
        let got_jid = result.get("job_id").and_then(Value::as_str);
        match got_jid {
            Some(actual) if actual == expected_jid => {}
            Some(actual) => {
                return Err(RpcValidationError::ProtocolError {
                    message: format!(
                        "response job_id {actual:?} does not match expected {expected_jid:?}"
                    ),
                });
            }
            None => {
                return Err(RpcValidationError::ProtocolError {
                    message: format!(
                        "response missing required job_id matching expected {expected_jid:?}"
                    ),
                });
            }
        }
    }

    Ok(RpcOutcome::Success(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn valid_controls_for_all_13_methods() {
        let cases = vec![
            ("session.open", json!({ "protocol_version": "1.0" })),
            (
                "session.close",
                json!({ "session_id": "s1", "cap_token": "tok" }),
            ),
            (
                "axp.index",
                json!({ "session_id": "s1", "cap_token": "tok" }),
            ),
            (
                "axp.describe",
                json!({ "session_id": "s1", "cap_token": "tok", "name": "echo" }),
            ),
            (
                "axp.describe_batch",
                json!({ "session_id": "s1", "cap_token": "tok", "names": ["echo"] }),
            ),
            (
                "state.list",
                json!({ "session_id": "s1", "cap_token": "tok" }),
            ),
            (
                "state.read",
                json!({ "session_id": "s1", "cap_token": "tok", "uri": "state://host/presence" }),
            ),
            (
                "state.read_batch",
                json!({ "session_id": "s1", "cap_token": "tok", "uris": ["state://host/presence"] }),
            ),
            (
                "job.start",
                json!({ "session_id": "s1", "cap_token": "tok", "kind": "command", "command": "echo hi" }),
            ),
            (
                "job.start",
                json!({ "session_id": "s1", "cap_token": "tok", "kind": "capability", "name": "echo", "params": { "msg": "hi" } }),
            ),
            (
                "job.status",
                json!({ "session_id": "s1", "cap_token": "tok", "job_id": "j1" }),
            ),
            (
                "job.cancel",
                json!({ "session_id": "s1", "cap_token": "tok", "job_id": "j1" }),
            ),
            (
                "job.respond",
                json!({ "session_id": "s1", "cap_token": "tok", "job_id": "j1", "approval_id": "ap1", "decision": "reject" }),
            ),
            (
                "job.attach_ticket",
                json!({ "session_id": "s1", "cap_token": "tok", "kind": "job", "job_id": "j1" }),
            ),
        ];

        for (method, params) in cases {
            assert!(
                validate_request_params(method, &params).is_ok(),
                "expected {method} to pass with {params}, got {:?}",
                validate_request_params(method, &params)
            );
        }
    }

    #[test]
    fn rejects_legacy_job_respond_and_attach_ticket() {
        let old_respond_missing_approval = json!({
            "session_id": "s1",
            "cap_token": "tok",
            "job_id": "j1",
            "decision": "approve"
        });
        assert!(validate_request_params("job.respond", &old_respond_missing_approval).is_err());

        let old_respond_cancel = json!({
            "session_id": "s1",
            "cap_token": "tok",
            "job_id": "j1",
            "approval_id": "ap1",
            "decision": "cancel"
        });
        assert!(validate_request_params("job.respond", &old_respond_cancel).is_err());

        let old_attach_missing_kind = json!({
            "session_id": "s1",
            "cap_token": "tok",
            "job_id": "j1"
        });
        assert!(validate_request_params("job.attach_ticket", &old_attach_missing_kind).is_err());
    }

    #[test]
    fn rejects_unknown_method_and_invalid_job_start() {
        assert!(validate_request_params("unknown.method", &json!({})).is_err());

        let preview_code = json!({
            "session_id": "s1",
            "cap_token": "tok",
            "kind": "code",
            "code": "print(1)"
        });
        assert!(validate_request_params("job.start", &preview_code).is_err());

        let missing_cap_params = json!({
            "session_id": "s1",
            "cap_token": "tok",
            "kind": "capability",
            "name": "echo"
        });
        assert!(validate_request_params("job.start", &missing_cap_params).is_err());

        let wrong_type = json!({
            "session_id": "s1",
            "cap_token": "tok",
            "kind": "command",
            "command": 123
        });
        assert!(validate_request_params("job.start", &wrong_type).is_err());

        let unexpected_field = json!({
            "session_id": "s1",
            "cap_token": "tok",
            "kind": "command",
            "command": "echo hi",
            "code": "nope"
        });
        assert!(validate_request_params("job.start", &unexpected_field).is_err());
    }

    #[test]
    fn validates_rpc_response_envelope_and_ids() {
        let valid =
            r#"{"jsonrpc":"2.0","id":1,"result":{"job_id":"j1","status":{"status":"pending"}}}"#;
        assert!(validate_rpc_response(200, &json!(1), "job.start", Some("j1"), valid).is_ok());

        // Wrong non-null ID
        assert!(matches!(
            validate_rpc_response(200, &json!(2), "job.start", Some("j1"), valid),
            Err(RpcValidationError::ProtocolError { .. })
        ));

        // String ID vs numeric ID
        let str_id =
            r#"{"jsonrpc":"2.0","id":"1","result":{"job_id":"j1","status":{"status":"pending"}}}"#;
        assert!(matches!(
            validate_rpc_response(200, &json!(1), "job.start", Some("j1"), str_id),
            Err(RpcValidationError::ProtocolError { .. })
        ));

        // Missing ID
        let missing_id =
            r#"{"jsonrpc":"2.0","result":{"job_id":"j1","status":{"status":"pending"}}}"#;
        assert!(matches!(
            validate_rpc_response(200, &json!(1), "job.start", Some("j1"), missing_id),
            Err(RpcValidationError::ProtocolError { .. })
        ));

        // Missing job_id where required
        let missing_job_id = r#"{"jsonrpc":"2.0","id":1,"result":{"status":{"status":"pending"}}}"#;
        assert!(matches!(
            validate_rpc_response(200, &json!(1), "job.start", None, missing_job_id),
            Err(RpcValidationError::ProtocolError { .. })
        ));

        // Wrong job_id
        assert!(matches!(
            validate_rpc_response(200, &json!(1), "job.start", Some("j2"), valid),
            Err(RpcValidationError::ProtocolError { .. })
        ));

        // Both result and error present
        let both = r#"{"jsonrpc":"2.0","id":1,"result":{"job_id":"j1"},"error":{"code":-32600,"message":"bad"}}"#;
        assert!(matches!(
            validate_rpc_response(200, &json!(1), "job.start", None, both),
            Err(RpcValidationError::ProtocolError { .. })
        ));

        // Neither result nor error present
        let neither = r#"{"jsonrpc":"2.0","id":1}"#;
        assert!(matches!(
            validate_rpc_response(200, &json!(1), "job.start", None, neither),
            Err(RpcValidationError::ProtocolError { .. })
        ));

        // HTTP 200 with JSON-RPC error
        let rpc_err =
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid params"}}"#;
        assert!(matches!(
            validate_rpc_response(200, &json!(1), "job.start", None, rpc_err),
            Err(RpcValidationError::ApplicationRejection { .. })
        ));

        // HTTP 500 with plausible JSON
        assert!(matches!(
            validate_rpc_response(500, &json!(1), "job.start", None, valid),
            Err(RpcValidationError::TransportError {
                http_status: 500,
                ..
            })
        ));

        // Malformed JSON
        assert!(matches!(
            validate_rpc_response(200, &json!(1), "job.start", None, "{bad json"),
            Err(RpcValidationError::ProtocolError { .. })
        ));
    }
}
