use axum::{
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde_json::json;
use thiserror::Error;

/// adp-server's own error type. Wraps `adp_core::AdpError` and `sqlx::Error` (which
/// can't get a blanket `IntoResponse` impl directly due to the orphan rule) and maps
/// each variant to the HTTP status codes defined in ADP-01.md's endpoint tables.
#[derive(Debug, Error)]
pub enum ApiError {
    #[error(transparent)]
    Protocol(#[from] adp_core::AdpError),

    #[error("storage error: {0}")]
    Storage(#[from] sqlx::Error),

    #[error(transparent)]
    Persistence(#[from] crate::storage::PersistenceError),

    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    PayloadTooLarge(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("{0}")]
    PaymentRequired(String),

    #[error("{0}")]
    Conflict(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Forbidden(String),

    /// HTTP 451 — server is not an authorized distributor for this listing.
    /// Distinct from `Forbidden` (403, ownership failure) per ADP-01.md.
    #[error("{0}")]
    DistributionUnauthorized(String),

    #[error("{0}")]
    ServiceUnavailable(String),

    #[error("internal error: {0}")]
    Internal(String),

    /// An error with a machine-readable `code` and extra JSON fields, so
    /// clients can act on it (for example, which listing revision the server
    /// considers current). The body is `{"error", "code", ...details}`.
    #[error("{message}")]
    Structured {
        status: StatusCode,
        code: &'static str,
        message: String,
        details: serde_json::Map<String, serde_json::Value>,
    },
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ApiError::Structured {
            status,
            code,
            message,
            details,
        } = self
        {
            let mut body = details;
            body.insert("error".into(), json!(message));
            body.insert("code".into(), json!(code));
            return (status, Json(serde_json::Value::Object(body))).into_response();
        }
        let (status, message) = match &self {
            ApiError::Protocol(e) => match e {
                adp_core::AdpError::Nip98(_) => (StatusCode::UNAUTHORIZED, e.to_string()),
                adp_core::AdpError::Encryption(_)
                | adp_core::AdpError::Nostr(_)
                | adp_core::AdpError::Serde(_) => {
                    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                }
                _ => (StatusCode::BAD_REQUEST, e.to_string()),
            },
            ApiError::Storage(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            ApiError::Persistence(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            ApiError::PayloadTooLarge(m) => (StatusCode::PAYLOAD_TOO_LARGE, m.clone()),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m.clone()),
            ApiError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m.clone()),
            ApiError::PaymentRequired(m) => (StatusCode::PAYMENT_REQUIRED, m.clone()),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m.clone()),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m.clone()),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m.clone()),
            ApiError::DistributionUnauthorized(m) => {
                (StatusCode::from_u16(451).unwrap(), m.clone())
            }
            ApiError::ServiceUnavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m.clone()),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m.clone()),
            ApiError::Structured {
                status, message, ..
            } => (*status, message.clone()),
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
