use super::*;
use axum::{middleware, routing::get, Router};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tower::ServiceExt;

#[tokio::test]
async fn asset_admission_rejects_before_dispatch_for_every_digest() {
    let now = Instant::now();
    let budget = Arc::new(budget::Budget::new(now));
    let reads = Arc::new(AtomicUsize::new(0));
    let dispatch = Arc::clone(&reads);
    let router = Router::new()
        .fallback(get(
            move |Extension(AssetRead(_)): Extension<AssetRead>| async move {
                dispatch.fetch_add(1, Ordering::Relaxed);
                refusal(StatusCode::NOT_FOUND)
            },
        ))
        .layer(middleware::from_fn(move |req, next| {
            let budget = Arc::clone(&budget);
            async move { admit_at(&budget, now, req, next).await }
        }));
    let request = |method: Method, path: String| {
        router.clone().oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
    };
    let path = |index: usize| format!("/assets/branding/{index:064x}.png");
    for incomplete in [
        "/assets/branding",
        "/assets/branding/",
        "/assets/branding/missing.png",
    ] {
        assert_eq!(
            request(Method::GET, incomplete.into())
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        request(Method::GET, format!("{}?v=1", path(0)))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(Method::HEAD, path(0)).await.unwrap().status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    for index in 0..64 {
        let response = request(Method::GET, path(index)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
    let denied = request(Method::GET, path(64)).await.unwrap();
    assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(denied.headers()[header::RETRY_AFTER], "1");
    assert_eq!(denied.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(reads.load(Ordering::Relaxed), 64);
}
