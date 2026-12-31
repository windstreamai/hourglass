use opendal::{services::S3, Operator};
use std::sync::{Arc, Mutex};
use wiremock::{
    matchers::{header_exists, method, path_regex},
    Mock, MockServer, Request, ResponseTemplate,
};

// Minimal S3 wire fixture. Accept one object and simulate a failure at the
// boundary between an upstream PUT and the local publication transaction.
type Object = Arc<Mutex<Option<(String, Vec<u8>)>>>;

pub async fn setup(
    fail_writes: bool,
    on_io: impl Fn(&str) + Send + Sync + 'static,
) -> (MockServer, Operator) {
    opendal::install_default();
    let server = MockServer::start().await;
    let builder = S3::default()
        .bucket("test-bucket")
        .endpoint(&server.uri())
        .region("us-east-1")
        .access_key_id("test-access")
        .secret_access_key("test-secret")
        .disable_config_load()
        .disable_ec2_metadata();
    let operator = Operator::new(builder).expect("S3 operator");
    let object: Object = Arc::new(Mutex::new(None));
    let stored = Arc::clone(&object);
    let on_get = Arc::new(on_io);
    let on_put = Arc::clone(&on_get);
    let put = Mock::given(method("PUT"))
        .and(path_regex("^/test-bucket/.+"))
        .and(header_exists("authorization"))
        .respond_with(move |request: &Request| {
            if fail_writes {
                return ResponseTemplate::new(503)
                    .set_body_string("<Error><Code>ServiceUnavailable</Code></Error>");
            }
            let mut object = stored.lock().unwrap();
            if object.is_some() {
                return ResponseTemplate::new(409);
            }
            *object = Some((request.url.path().to_owned(), request.body.clone()));
            on_put("PUT");
            ResponseTemplate::new(200).insert_header("ETag", "\"test-etag\"")
        });
    if fail_writes {
        put.expect(1..).mount(&server).await;
    } else {
        put.expect(1).mount(&server).await;
    }
    if !fail_writes {
        Mock::given(method("GET"))
            .and(path_regex("^/test-bucket/.+"))
            .and(header_exists("authorization"))
            .respond_with(move |request: &Request| {
                on_get("GET");
                match &*object.lock().unwrap() {
                    Some((path, bytes)) if path == request.url.path() => ResponseTemplate::new(200)
                        .insert_header("ETag", "\"test-etag\"")
                        .set_body_bytes(bytes.clone()),
                    _ => ResponseTemplate::new(404),
                }
            })
            .expect(0..=1)
            .mount(&server)
            .await;
    }
    (server, operator)
}
