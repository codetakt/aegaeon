use super::{error_response, management_internal_error, Response, StatusCode};
use crate::hosted_brand_asset::InvalidPng;
use std::sync::{Arc, LazyLock};
use tokio::sync::Semaphore;

pub(in crate::web::management) fn slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(2))
}

pub(in crate::web::management) static PROCESS_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(slots);

pub(in crate::web::management) async fn run(
    slots: &Arc<Semaphore>,
    id: &str,
    normalize: impl FnOnce() -> Result<Vec<u8>, InvalidPng> + Send + 'static,
) -> Result<Vec<u8>, Response> {
    let permit = slots.clone().try_acquire_owned().map_err(|_| {
        error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "Image processing capacity is busy",
            None,
            Some(id),
        )
    })?;
    tokio::task::spawn_blocking(move || {
        // A disconnected caller can drop its future while the worker is still running.
        let _permit = permit;
        normalize()
    })
    .await
    .map_err(|_| management_internal_error(id, "Failed to process the image"))?
    .map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_png",
            "Upload one standard base64-encoded PNG within the size limits",
            None,
            Some(id),
        )
    })
}
