mod scanner;
mod vault;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

#[derive(Debug, Deserialize)]
struct RpcRequest {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: Option<String>,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Serialize)]
struct RpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcError>,
}

impl RpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ScanSecretsParams {
    text: String,
    #[serde(default)]
    base_dir: Option<String>,
    #[serde(default)]
    sensitive_patterns: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ValidateSafePathParams {
    base_dir: String,
    target_path: String,
    #[serde(default)]
    allow_root: bool,
}

#[derive(Debug, Deserialize)]
struct VerifyVaultChainParams {
    run_dir: String,
    #[serde(default)]
    manifest_path: Option<String>,
}

fn dispatch_method(method: &str, params: Value) -> Result<Value, (i64, String)> {
    match method {
        "health" => Ok(json!({
            "status": "ok",
            "engine": "rust",
            "version": env!("CARGO_PKG_VERSION"),
            "methods": [
                "health",
                "scan_secrets",
                "validate_safe_path",
                "verify_vault_chain"
            ]
        })),
        "scan_secrets" => {
            let parsed: ScanSecretsParams = serde_json::from_value(params)
                .map_err(|e| (JSONRPC_INVALID_PARAMS, format!("Invalid scan_secrets params: {e}")))?;
            let result = scanner::scan_secrets(
                &parsed.text,
                parsed.base_dir.as_deref(),
                &parsed.sensitive_patterns,
            );
            serde_json::to_value(result)
                .map_err(|e| (-32603, format!("Serialization error: {e}")))
        }
        "validate_safe_path" => {
            let parsed: ValidateSafePathParams = serde_json::from_value(params).map_err(|e| {
                (
                    JSONRPC_INVALID_PARAMS,
                    format!("Invalid validate_safe_path params: {e}"),
                )
            })?;
            match scanner::validate_safe_path(
                &parsed.base_dir,
                &parsed.target_path,
                parsed.allow_root,
            ) {
                Ok(resolved) => Ok(json!({
                    "valid": true,
                    "resolved_path": resolved.to_string_lossy()
                })),
                Err(violation) => Ok(json!({
                    "valid": false,
                    "error": violation.to_string()
                })),
            }
        }
        "verify_vault_chain" => {
            let parsed: VerifyVaultChainParams = serde_json::from_value(params).map_err(|e| {
                (
                    JSONRPC_INVALID_PARAMS,
                    format!("Invalid verify_vault_chain params: {e}"),
                )
            })?;
            let result =
                vault::verify_vault_chain(&parsed.run_dir, parsed.manifest_path.as_deref());
            serde_json::to_value(result)
                .map_err(|e| (-32603, format!("Serialization error: {e}")))
        }
        "tool_call" => {
            let obj = params.as_object().ok_or_else(|| {
                (
                    JSONRPC_INVALID_PARAMS,
                    "tool_call params must be an object".to_string(),
                )
            })?;
            let name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    (
                        JSONRPC_INVALID_PARAMS,
                        "tool_call requires string 'name'".to_string(),
                    )
                })?;
            let args = obj
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
            dispatch_method(name, args)
        }
        _ => Err((
            JSONRPC_METHOD_NOT_FOUND,
            format!("Method not found: {method}"),
        )),
    }
}

fn handle_line(line: &str) -> Option<RpcResponse> {
    let req: RpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(err) => {
            return Some(RpcResponse::err(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("Parse error: {err}"),
            ));
        }
    };

    // Notifications (requests without `id`) do not receive a response per JSON-RPC 2.0,
    // unless malformed.
    let id = match req.id {
        Some(id) => id,
        None => {
            if let Some(method) = req.method {
                let _ = dispatch_method(&method, req.params);
            }
            return None;
        }
    };

    if req.jsonrpc.as_deref() != Some("2.0") {
        return Some(RpcResponse::err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: jsonrpc must be '2.0'",
        ));
    }

    let method = match req.method {
        Some(m) if !m.trim().is_empty() => m,
        _ => {
            return Some(RpcResponse::err(
                id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: missing method",
            ));
        }
    };

    let params = if req.params.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        req.params
    };

    match dispatch_method(&method, params) {
        Ok(res) => Some(RpcResponse::ok(id, res)),
        Err((code, msg)) => Some(RpcResponse::err(id, code, msg)),
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(err) => {
                eprintln!("[rust-sec] stdin read error: {err}");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_line(trimmed) {
            match serde_json::to_string(&resp) {
                Ok(json_line) => {
                    if let Err(err) = writeln!(out, "{json_line}").and_then(|_| out.flush()) {
                        eprintln!("[rust-sec] stdout write error: {err}");
                        break;
                    }
                }
                Err(err) => {
                    eprintln!("[rust-sec] response serialization error: {err}");
                }
            }
        }
    }
}
