use axum::{
    body::Body,
    http::{HeaderMap, Request},
    middleware::Next,
    response::Response,
};
use std::time::Instant;
use tracing::Instrument;

//#region request_id_for_request
fn request_id_for_request(_request: &Request<Body>) -> String {
    uuid::Uuid::new_v4().to_string()
}
//#endregion

//#region http_logger
pub async fn http_logger(request: Request<Body>, next: Next) -> Response {
    let request_id = request_id_for_request(&request);
    let start = Instant::now();
    let method = request.method().clone();

    // Tworzymy Span - od tego momentu WSZYSTKIE logi z wewnątrz tego żądania będą miały doklejony request_id
    let span = tracing::info_span!(
        "http-request",
        request_id = %request_id,
        method = %method,
    );

    async move {
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(
                request_summary = %format_debug_request(
                    method.as_str(),
                    request.headers(),
                ),
                "incoming HTTP request (payload and header values omitted)"
            );
        }
        let response = next.run(request).await;
        tracing::info!(
            status = response.status().as_u16(),
            latency_ms = start.elapsed().as_millis(),
            "finished processing request"
        );
        response
    }
    .instrument(span)
    .await
}
//#endregion

//#region formatters
fn format_debug_request(method: &str, headers: &HeaderMap) -> String {
    format!("{method} header_count={}", headers.len())
}
//#endregion

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request};

    #[test]
    fn request_id_ignores_client_header() {
        let request = Request::builder()
            .uri("/ping")
            .header("x-request-id", "req-123")
            .body(Body::empty())
            .unwrap();

        let request_id = request_id_for_request(&request);
        assert_ne!(request_id, "req-123");
        assert_eq!(request_id.len(), 36);
    }

    #[test]
    fn request_id_is_generated_when_header_missing() {
        let request = Request::builder().uri("/ping").body(Body::empty()).unwrap();

        let request_id = request_id_for_request(&request);
        assert!(!request_id.trim().is_empty());
        assert_eq!(request_id.len(), 36);
    }

    #[test]
    fn debug_request_formatting_omits_header_values_and_body() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer hidden-secret".parse().unwrap());

        let formatted = format_debug_request("POST", &headers);

        assert!(formatted.contains("POST"));
        assert!(formatted.contains("header_count=1"));
        assert!(!formatted.contains("authorization"));
        assert!(!formatted.contains("Bearer"));
    }
}
