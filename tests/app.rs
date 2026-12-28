//! Contrato de la API (DA-07): respuestas tipadas, serializables y con `api_version: 1`.

use std::path::PathBuf;

use debtune::app::{self, ErrorResponse, ValidateRequest, ValidateResponse};
use debtune::model::ErrorCode;
use serde_json::json;

fn request(name: &str) -> ValidateRequest {
    ValidateRequest {
        file: PathBuf::from(format!(
            "{}/tests/fixtures/recipes/{name}",
            env!("CARGO_MANIFEST_DIR")
        )),
    }
}

#[test]
fn validate_response_is_versioned_json() {
    let response = app::validate(&request("v1.yaml")).unwrap();
    let value = serde_json::to_value(&response).unwrap();
    assert_eq!(value, json!({"api_version": 1, "schema_version": 1}));
    let back: ValidateResponse = serde_json::from_value(value).unwrap();
    assert_eq!(back, response);
}

#[test]
fn recipe_errors_carry_code_path_and_position() {
    let error = app::validate(&request("null-hostname.yaml")).unwrap_err();
    let value = serde_json::to_value(&error).unwrap();
    assert_eq!(
        value,
        json!({
            "api_version": 1,
            "error": {
                "code": "INVALID_RECIPE",
                "message": "null is not allowed: omit the field to leave it unmanaged",
                "path": "system.hostname",
                "line": 3,
                "column": 3
            }
        })
    );
    let back: ErrorResponse = serde_json::from_value(value).unwrap();
    assert_eq!(back, error);
}

#[test]
fn a_future_schema_version_has_its_own_code() {
    let error = app::validate(&request("schema-v2.yaml")).unwrap_err();
    assert_eq!(error.error.code, Some(ErrorCode::UnsupportedSchemaVersion));
    assert_eq!(error.error.path.as_deref(), Some("schema_version"));
}

#[test]
fn a_read_failure_has_no_code_and_no_position() {
    let error = app::validate(&request("does-not-exist.yaml")).unwrap_err();
    let value = serde_json::to_value(&error).unwrap();
    let detail = value["error"].as_object().unwrap();
    let keys: Vec<&str> = detail.keys().map(String::as_str).collect();
    assert_eq!(keys, ["message"], "{value}");
    assert_eq!(value["api_version"], 1);
}
