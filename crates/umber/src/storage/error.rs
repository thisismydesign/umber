//! Storage's own error shape: the real status is in the body, and HTTP says 400.

use axum::Json;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug, PartialEq, Eq)]
pub struct StorageError {
    pub http: StatusCode,
    pub status: u16,
    pub error: &'static str,
    pub code: &'static str,
    pub message: String,
}

impl StorageError {
    fn new(
        status: u16,
        error: &'static str,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self { http: StatusCode::BAD_REQUEST, status, error, code, message: message.into() }
    }

    pub fn no_route(method: &Method, path: &str) -> Self {
        let message = format!("Route {method}:{path} not found");
        Self {
            http: StatusCode::NOT_FOUND,
            ..Self::new(404, "Not Found", "InvalidRequest", message)
        }
    }

    /// One of the S3 protocol's own, which says `error` with its code.
    pub fn s3(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self::new(status, code, code, message)
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "Error", "InvalidRequest", message)
    }

    pub fn invalid_key(name: &str) -> Self {
        Self::new(400, "InvalidKey", "InvalidKey", format!("Invalid key: {name}"))
    }

    pub fn busy() -> Self {
        let message = "Too many images are waiting to be read";
        Self {
            http: StatusCode::SERVICE_UNAVAILABLE,
            ..Self::new(503, "SlowDown", "SlowDown", message)
        }
    }

    pub fn invalid_parameter(name: &str) -> Self {
        let message = format!("Invalid Parameter {name}");
        Self::new(400, "InvalidParameter", "InvalidParameter", message)
    }

    pub fn missing(parameter: &str) -> Self {
        let message = format!("Missing Required Parameter {parameter}");
        Self::new(400, "MissingParameter", "MissingParameter", message)
    }

    pub fn robots(problem: &str) -> Self {
        let message = format!("Invalid X-Robots-Tag header: {problem}");
        Self::new(400, "invalid_x_robots_tag", "InvalidRequest", message)
    }

    /// An image that cannot be shown another way.
    pub fn image(message: impl Into<String>) -> Self {
        Self::new(400, "InvalidRequest", "InvalidRequest", message)
    }

    pub fn invalid_token(message: impl Into<String>) -> Self {
        Self::new(400, "InvalidJWT", "InvalidJWT", message)
    }

    pub fn invalid_signature() -> Self {
        Self::new(400, "InvalidSignature", "InvalidSignature", "Invalid signature")
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(403, "Unauthorized", "AccessDenied", message)
    }

    pub fn no_bucket() -> Self {
        Self::new(404, "Bucket not found", "NoSuchBucket", "Bucket not found")
    }

    pub fn no_object() -> Self {
        Self::new(404, "not_found", "NoSuchKey", "Object not found")
    }

    pub fn duplicate(code: &'static str) -> Self {
        Self::new(409, "Duplicate", code, "The resource already exists")
    }

    pub fn precondition() -> Self {
        let message = "At least one of the pre-conditions you specified did not hold";
        Self::s3(412, "PreconditionFailed", message)
    }

    pub fn not_empty() -> Self {
        let message = "The bucket you tried to delete is not empty";
        Self::new(409, "ResourceNotEmpty", "ResourceNotEmpty", message)
    }

    pub fn too_large() -> Self {
        let message = "The object exceeded the maximum allowed size";
        Self::new(413, "Payload too large", "EntityTooLarge", message)
    }

    pub fn mime(mime: &str) -> Self {
        let message = format!("mime type {mime} is not supported");
        Self::new(415, "invalid_mime_type", "InvalidMimeType", message)
    }

    pub fn unsupported(what: &str) -> Self {
        Self {
            http: StatusCode::NOT_IMPLEMENTED,
            ..Self::new(
                501,
                "not_supported",
                "NotSupported",
                format!("{what} is not supported by Umber"),
            )
        }
    }

    pub fn not_purged(problem: &str) -> Self {
        Self { message: "Error purging cache".into(), ..Self::internal(&problem) }
    }

    fn internal(cause: &dyn std::fmt::Debug) -> Self {
        tracing::error!(?cause, "storage failed");
        Self {
            http: StatusCode::INTERNAL_SERVER_ERROR,
            ..Self::new(500, "Internal", "InternalError", "Internal server error")
        }
    }
}

impl From<sqlx::Error> for StorageError {
    fn from(error: sqlx::Error) -> Self {
        let database = error.as_database_error();
        match database.and_then(|e| e.code()).as_deref() {
            Some("22P05") => Self::invalid("metadata holds a character PostgreSQL cannot store"),
            Some("23505") => Self::duplicate("KeyAlreadyExists"),
            Some("42501") => Self::denied(
                database
                    .map(|e| e.message().split(" for table").next().unwrap_or_default())
                    .unwrap_or_default(),
            ),
            _ => Self::internal(&error),
        }
    }
}

impl From<std::io::Error> for StorageError {
    fn from(error: std::io::Error) -> Self {
        Self::internal(&error)
    }
}

impl IntoResponse for StorageError {
    fn into_response(self) -> Response {
        let body = json!({
            "statusCode": self.status.to_string(),
            "error": self.error,
            "message": self.message,
            "code": self.code,
        });
        (self.http, Json(body)).into_response()
    }
}
