// SPDX-License-Identifier: MPL-2.0
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};

#[derive(Debug, Copy, Clone)]
pub struct Error(pub u16);

pub type Result<T> = std::result::Result<T, Error>;

pub fn ensure(ok: bool, code: u16) -> Result<()> {
    if ok { Ok(()) } else { Err(Error(code)) }
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        if matches!(&error, rusqlite::Error::SqliteFailure(_, Some(message)) if message == "sync storage limit")
        {
            return Error(429);
        }
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Error(503)
            }
            Some(rusqlite::ErrorCode::ConstraintViolation) => Error(409),
            _ => Error(500),
        }
    }
}

impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Error(400)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = status.into_response();
        if self.0 == 429 || self.0 == 503 {
            response
                .headers_mut()
                .insert("retry-after", "5".parse().unwrap());
        }
        response
    }
}
