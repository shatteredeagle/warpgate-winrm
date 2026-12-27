//! The Negotiate target leg against an in-process WinRM stand-in that does
//! real NTLM (sspi's server side) and the real `multipart/encrypted` framing
//! over plain HTTP, so it runs everywhere, without Windows.
//!
//! What it proves: every message is sealed and every answer unsealed in wire
//! order on one connection, a plaintext answer to a sealed request is refused,
//! a connection whose exchange failed or was abandoned is never reused (the
//! strict NTLM sequence numbers would not survive it), and a wrong password
//! fails cleanly.

use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use secrecy::SecretString;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, DataRepresentation, EncryptionFlags,
    Negotiate, NegotiateConfig, SecurityBuffer, SecurityBufferRef, SecurityStatus,
    ServerRequestFlags, Sspi, SspiImpl as _, Username,
};
use tokio::net::TcpListener;
use warpgate_common::TargetWinRmOptions;
use warpgate_protocol_winrm::client::{UpstreamClient, UpstreamRequest, WinRmClientError};
use warpgate_winrm_seal::{
    Protocol, SealContext, is_encrypted_content_type, seal_body, unseal_body,
};

const USER: &str = "svc@example.test";
const PASSWORD: &str = "Correct-Horse-1";

#[derive(Default)]
struct Knobs {
    /// Close the connection after unsealing a request, without answering
    drop_after_unseal: AtomicBool,
    /// Answer sealed requests in plaintext
    answer_plain: AtomicBool,
    /// Hold the answer to a sealed request for a long time
    stall: AtomicBool,
    /// Answer with 204 and nothing else
    no_content: AtomicBool,
    /// Answer with this status, in plaintext, with a SOAP fault as its body (0: off)
    plain_fault_status: AtomicUsize,
    /// Answer in pieces: a keepalive message, then (when `gate` is
    /// notified) the real one
    keepalive_stream: AtomicBool,
    /// Pad the answer to a sealed request with this many bytes
    pad_answer: AtomicUsize,
}

#[derive(Default)]
struct Seen {
    /// Plaintext of every sealed request, in arrival order
    requests: Mutex<Vec<String>>,
    /// Content type of every sealed request
    content_types: Mutex<Vec<String>>,
    handshakes: AtomicUsize,
    connections: AtomicUsize,
    unsealed_requests: AtomicUsize,
    knobs: Knobs,
    gate: tokio::sync::Notify,
}

struct Wire {
    server: Negotiate,
    credentials: <Negotiate as sspi::SspiImpl>::CredentialsHandle,
    established: bool,
}

struct Seal<'a>(&'a mut Negotiate);

impl SealContext for Seal<'_> {
    type Error = String;

    fn seal(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let sizes = self.0.query_context_sizes().map_err(|e| e.to_string())?;
        let mut token = vec![0u8; sizes.security_trailer as usize];
        let mut data = plaintext.to_vec();
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut token),
            SecurityBufferRef::data_buf(&mut data),
        ];
        self.0
            .encrypt_message(EncryptionFlags::empty(), &mut buffers)
            .map_err(|e| e.to_string())?;
        Ok((token, data))
    }

    fn unseal(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let mut token = token.to_vec();
        let mut data = ciphertext.to_vec();
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut token),
            SecurityBufferRef::data_buf(&mut data),
        ];
        self.0
            .decrypt_message(&mut buffers)
            .map_err(|e| e.to_string())?;
        Ok(data)
    }
}

fn new_wire() -> Wire {
    let identity = AuthIdentity {
        username: Username::parse(USER).unwrap(),
        password: SecretString::from(PASSWORD.to_owned()),
    };
    let credentials: Credentials = identity.into();
    let config = NegotiateConfig::new(
        Box::new(NtlmConfig {
            client_computer_name: Some("FAKE".to_owned()),
        }),
        Some("ntlm,!kerberos".to_owned()),
        "FAKE".to_owned(),
    );
    let mut server =
        Negotiate::new_server(config, vec![credentials.to_auth_identity().unwrap()]).unwrap();
    let handle = server
        .acquire_credentials_handle()
        .with_credential_use(CredentialUse::Inbound)
        .with_auth_data(&credentials)
        .execute(&mut server)
        .unwrap()
        .credentials_handle;
    Wire {
        server,
        credentials: handle,
        established: false,
    }
}

fn accept(wire: &mut Wire, token: &[u8]) -> Result<(Vec<u8>, bool), String> {
    let mut input = [SecurityBuffer::new(token.to_vec(), BufferType::Token)];
    let mut output = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
    let builder = wire
        .server
        .accept_security_context()
        .with_credentials_handle(&mut wire.credentials)
        .with_context_requirements(
            ServerRequestFlags::MUTUAL_AUTH
                | ServerRequestFlags::INTEGRITY
                | ServerRequestFlags::CONFIDENTIALITY
                | ServerRequestFlags::ALLOCATE_MEMORY,
        )
        .with_target_data_representation(DataRepresentation::Native)
        .with_input(&mut input)
        .with_output(&mut output);
    let status = wire
        .server
        .accept_security_context_impl(builder)
        .and_then(|mut generator| generator.resolve_to_result())
        .map_err(|e| e.to_string())?
        .status;
    let token = std::mem::take(&mut output[0].buffer);
    Ok((token, status == SecurityStatus::Ok))
}

type Reply = http::Response<BoxBody<Bytes, Infallible>>;

fn full(bytes: Bytes) -> BoxBody<Bytes, Infallible> {
    Full::new(bytes).boxed()
}

fn reply(status: u16) -> http::response::Builder {
    http::Response::builder().status(status)
}

async fn handle(
    seen: Arc<Seen>,
    wire: Arc<Mutex<Wire>>,
    request: http::Request<Incoming>,
) -> Result<Reply, Infallible> {
    let (parts, body) = request.into_parts();
    let body = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let authorization = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();

    let established = wire.lock().unwrap().established;
    if !established {
        let Some(token) = authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Negotiate "))
        else {
            return Ok(reply(401)
                .header(header::WWW_AUTHENTICATE, "Negotiate")
                .body(full(Bytes::new()))
                .unwrap());
        };
        let token = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(token)
                .unwrap_or_default()
        };
        seen.handshakes.fetch_add(1, Ordering::SeqCst);
        let mut wire = wire.lock().unwrap();
        return Ok(match accept(&mut wire, &token) {
            Ok((out, done)) => {
                use base64::Engine as _;
                wire.established = done;
                let mut builder = reply(if done { 200 } else { 401 });
                if !out.is_empty() {
                    builder = builder.header(
                        header::WWW_AUTHENTICATE,
                        format!(
                            "Negotiate {}",
                            base64::engine::general_purpose::STANDARD.encode(out)
                        ),
                    );
                }
                builder.body(full(Bytes::new())).unwrap()
            }
            Err(_) => reply(401)
                .header(header::WWW_AUTHENTICATE, "Negotiate")
                .body(full(Bytes::new()))
                .unwrap(),
        });
    }

    if !is_encrypted_content_type(&content_type) {
        seen.unsealed_requests.fetch_add(1, Ordering::SeqCst);
        return Ok(reply(400).body(full(Bytes::new())).unwrap());
    }
    let plain = {
        let mut wire = wire.lock().unwrap();
        unseal_body(&mut Seal(&mut wire.server), &content_type, &body)
    };
    let Ok(plain) = plain else {
        return Ok(reply(400).body(full(Bytes::new())).unwrap());
    };
    let text = String::from_utf8_lossy(&plain).into_owned();
    seen.requests.lock().unwrap().push(text.clone());
    seen.content_types.lock().unwrap().push(format!(
        "{content_type} te={}",
        parts
            .headers
            .get(header::TRANSFER_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    ));

    if seen.knobs.drop_after_unseal.swap(false, Ordering::SeqCst) {
        // No answer: the connection dies. The client has sealed one message
        // more than the server will ever answer.
        std::future::pending::<()>().await;
    }
    if seen.knobs.stall.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
    let fault_status = seen.knobs.plain_fault_status.load(Ordering::SeqCst);
    if fault_status != 0 {
        return Ok(reply(u16::try_from(fault_status).unwrap())
            .header(header::CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            .body(full(Bytes::from_static(b"<forged-fault/>")))
            .unwrap());
    }
    if seen.knobs.no_content.load(Ordering::SeqCst) {
        // What Windows answers to a Cancel: nothing, and so nothing sealed
        return Ok(reply(204).body(full(Bytes::new())).unwrap());
    }
    if seen.knobs.keepalive_stream.load(Ordering::SeqCst) {
        // A long answer held open: a keepalive message now, the answer when
        // the test says so, then the end. Each is a complete sealed message,
        // sent as a chunk of its own.
        let seal = |wire: &Arc<Mutex<Wire>>, xml: &str| {
            let mut wire = wire.lock().unwrap();
            seal_body(
                &mut Seal(&mut wire.server),
                Protocol::Spnego,
                xml.as_bytes(),
            )
            .unwrap()
        };
        let (content_type, keepalive) = seal(&wire, "<keepalive/>");
        let gate = seen.clone();
        let wire = wire.clone();
        let stream = futures::stream::unfold(0, move |step| {
            let gate = gate.clone();
            let wire = wire.clone();
            let keepalive = keepalive.clone();
            async move {
                match step {
                    0 => Some((
                        Ok::<_, Infallible>(http_body::Frame::data(Bytes::from(keepalive))),
                        1,
                    )),
                    1 => {
                        gate.gate.notified().await;
                        let (_, answer) = {
                            let mut wire = wire.lock().unwrap();
                            seal_body(
                                &mut Seal(&mut wire.server),
                                Protocol::Spnego,
                                b"<the-answer/>",
                            )
                            .unwrap()
                        };
                        Some((Ok(http_body::Frame::data(Bytes::from(answer))), 2))
                    }
                    _ => None,
                }
            }
        });
        return Ok(reply(200)
            .header(
                header::CONTENT_TYPE,
                HeaderValue::from_str(&content_type).unwrap(),
            )
            .body(http_body_util::StreamBody::new(stream).boxed())
            .unwrap());
    }
    let pad = seen.knobs.pad_answer.load(Ordering::SeqCst);
    let answer = if pad == 0 {
        format!("<reply of=\"{}\"/>", text.len())
    } else {
        format!("<reply of=\"{}\">{}</reply>", text.len(), "p".repeat(pad))
    };
    if seen.knobs.answer_plain.load(Ordering::SeqCst) {
        return Ok(reply(200)
            .header(header::CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            .body(full(Bytes::from(answer)))
            .unwrap());
    }
    let (content_type, sealed) = {
        let mut wire = wire.lock().unwrap();
        seal_body(
            &mut Seal(&mut wire.server),
            Protocol::Spnego,
            answer.as_bytes(),
        )
        .unwrap()
    };
    Ok(reply(200)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_str(&content_type).unwrap(),
        )
        .body(full(Bytes::from(sealed)))
        .unwrap())
}

async fn start() -> (u16, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let shared = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = shared.clone();
            seen.connections.fetch_add(1, Ordering::SeqCst);
            let wire = Arc::new(Mutex::new(new_wire()));
            tokio::spawn(async move {
                let service =
                    service_fn(move |request| handle(seen.clone(), wire.clone(), request));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (port, seen)
}

fn options(port: u16) -> TargetWinRmOptions {
    serde_json::from_value(serde_json::json!({
        "host": "127.0.0.1",
        "port": port,
        "username": "svc",
        "domain": "example.test",
        "tls": {"mode": "disabled", "verify": false},
        "auth": {"kind": "negotiate", "password": ""},
    }))
    .unwrap()
}

async fn send(
    client: &mut UpstreamClient,
    xml: &str,
) -> Result<(u16, String, Option<String>), WinRmClientError> {
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from(xml.to_owned()),
        })
        .await?;
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Ok((
        status,
        String::from_utf8_lossy(&body).into_owned(),
        content_type,
    ))
}

#[tokio::test]
async fn messages_are_sealed_in_order_and_answers_unsealed() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    for n in 0..6 {
        let xml = format!("<request n=\"{n}\">{}</request>", "x".repeat(n * 1000));
        let (status, body, content_type) = send(&mut client, &xml).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, format!("<reply of=\"{}\"/>", xml.len()));
        assert_eq!(
            content_type.as_deref(),
            Some("application/soap+xml;charset=UTF-8")
        );
    }
    let requests = seen.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 6);
    assert!(requests[3].starts_with("<request n=\"3\">"));
    // One TCP connection, one handshake, nothing in the clear
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    assert_eq!(seen.unsealed_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_wrong_password_is_refused_without_a_panic() {
    let (port, seen) = start().await;
    let error = UpstreamClient::connect_with_password(&options(port), "not the password")
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            error,
            WinRmClientError::AuthRefused | WinRmClientError::Negotiate(_)
        ),
        "{error}"
    );
    assert!(seen.requests.lock().unwrap().is_empty());
}

/// The target never sends plaintext data on a sealed connection; if it does
/// the client must not pass it on as if it were protected.
#[tokio::test]
async fn a_plaintext_answer_to_a_sealed_request_is_refused() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    seen.knobs.answer_plain.store(true, Ordering::SeqCst);
    let error = send(&mut client, "<a/>").await.unwrap_err();
    assert!(
        matches!(error, WinRmClientError::BadSealedResponse(_)),
        "{error}"
    );
    // The connection is not trusted afterwards: the next request starts over
    seen.knobs.answer_plain.store(false, Ordering::SeqCst);
    let (status, body, _) = send(&mut client, "<b/>").await.unwrap();
    assert_eq!((status, body.as_str()), (200, "<reply of=\"4\"/>"));
    assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
}

/// A request whose answer never came leaves the sequence numbers out of step
/// (NTLM checks them strictly): the next request must use a new connection.
#[tokio::test]
async fn a_failed_exchange_is_followed_by_a_new_authenticated_connection() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    assert_eq!(send(&mut client, "<one/>").await.unwrap().0, 200);

    seen.knobs.drop_after_unseal.store(true, Ordering::SeqCst);
    // Abandoned like an admin kill or a client that left, but only once the
    // target has taken the request (it clears the knob when it does): a fixed
    // delay is too short on a loaded machine and the request would never
    // have arrived.
    {
        let request = send(&mut client, "<two/>");
        tokio::pin!(request);
        let taken = async {
            while seen.knobs.drop_after_unseal.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            waited = tokio::time::timeout(Duration::from_secs(60), taken) => {
                assert!(waited.is_ok(), "the target never took the request");
            }
            answer = &mut request => panic!("the target never answers, got {answer:?}"),
        }
    }

    let (status, body, _) = send(&mut client, "<three/>").await.unwrap();
    assert_eq!((status, body.as_str()), (200, "<reply of=\"8\"/>"));
    assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
    // Two accepted tokens per NTLM handshake, two connections
    assert_eq!(seen.handshakes.load(Ordering::SeqCst), 4);
    // The abandoned message was seen once, the replacement is a new context
    let requests = seen.requests.lock().unwrap().clone();
    assert_eq!(requests, ["<one/>", "<two/>", "<three/>"]);
}

/// A request that is still waiting when the client is dropped does not leave
/// a half used context behind for anyone: the client is per connection.
#[tokio::test]
async fn a_stalled_answer_can_be_abandoned() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    seen.knobs.stall.store(true, Ordering::SeqCst);
    let stalled =
        tokio::time::timeout(Duration::from_millis(300), send(&mut client, "<slow/>")).await;
    assert!(stalled.is_err());
    seen.knobs.stall.store(false, Ordering::SeqCst);
    assert_eq!(send(&mut client, "<fast/>").await.unwrap().0, 200);
}

#[tokio::test]
async fn a_cancel_and_end_pair_is_sealed_and_sent_as_chunks() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    let envelope = |action: &str| {
        format!("<s:Envelope xmlns:s=\"x\"><s:Header>{action}</s:Header></s:Envelope>")
    };
    let ordinary = envelope("Receive");
    send(&mut client, &ordinary).await.unwrap();
    let pair = format!("{}{}", envelope("Cancel"), envelope("End"));
    let (status, body, _) = send(&mut client, &pair).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, format!("<reply of=\"{}\"/>", pair.len()));
    let content_types = seen.content_types.lock().unwrap().clone();
    assert!(content_types[0].ends_with("te="), "{content_types:?}");
    assert!(
        content_types[1].ends_with("te=chunked"),
        "the two documents must travel as chunks of their own: {content_types:?}"
    );
    assert_eq!(seen.requests.lock().unwrap()[1], pair);
}

fn envelope(action: &str) -> String {
    format!("<s:Envelope xmlns:s=\"x\"><s:Header>{action}</s:Header></s:Envelope>")
}

/// What Windows answers to the Cancel and End pair of a duplex operation is no content at
/// all, sealed or not. It is neither an error nor a reason to start over: the sequence
/// numbers are still in step.
#[tokio::test]
async fn an_empty_answer_to_a_cancel_and_end_pair_is_no_failure_and_keeps_the_connection() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    assert_eq!(send(&mut client, "<one/>").await.unwrap().0, 200);

    seen.knobs.no_content.store(true, Ordering::SeqCst);
    let pair = format!("{}{}", envelope("Cancel"), envelope("End"));
    let (status, body, _) = send(&mut client, &pair).await.unwrap();
    assert_eq!((status, body.as_str()), (204, ""));
    seen.knobs.no_content.store(false, Ordering::SeqCst);

    // The same connection, the same context: the next sealed message opens
    let (status, body, _) = send(&mut client, "<three/>").await.unwrap();
    assert_eq!((status, body.as_str()), (200, "<reply of=\"8\"/>"));
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    assert_eq!(seen.handshakes.load(Ordering::SeqCst), 2, "one handshake");
}

/// Anyone on the link can answer a sealed request with an empty 2xx. For a request that has an
/// answer (a Delete, a Send) that is not the target's reply, and the relay would record the
/// shell as closed. Only the Cancel and End pair is answered that way.
#[tokio::test]
async fn an_empty_answer_to_any_other_sealed_request_is_refused() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    for request in [envelope("Delete"), envelope("Send"), "<one/>".to_owned()] {
        seen.knobs.no_content.store(true, Ordering::SeqCst);
        let error = send(&mut client, &request).await.unwrap_err();
        assert!(
            matches!(error, WinRmClientError::BadSealedResponse(_)),
            "{request}: {error}"
        );
        seen.knobs.no_content.store(false, Ordering::SeqCst);
        // the connection is not trusted afterwards
        assert_eq!(send(&mut client, "<next/>").await.unwrap().0, 200);
    }
    assert_eq!(seen.connections.load(Ordering::SeqCst), 4);
}

/// A `Cancel` or an `End` that travels alone (no pair of documents) is a request like any
/// other: when the target answers it with a sealed reply it is passed on, and an empty 2xx is
/// refused like any empty answer on the sealed link. Windows is known to answer only the
/// pair with no content; whether a real target answers a lone one empty is not known, so the
/// rule stays strict until a lab run shows it (a refusal desynchronises nothing: the
/// connection is not used again).
#[tokio::test]
async fn a_lone_cancel_or_end_is_answered_sealed_and_an_empty_answer_to_it_is_refused() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    for request in [envelope("Cancel"), envelope("End")] {
        let (status, body, _) = send(&mut client, &request).await.unwrap();
        assert_eq!(status, 200, "{request}");
        assert_eq!(body, format!("<reply of=\"{}\"/>", request.len()));
        seen.knobs.no_content.store(true, Ordering::SeqCst);
        let error = send(&mut client, &request).await.unwrap_err();
        assert!(
            matches!(error, WinRmClientError::BadSealedResponse(_)),
            "{request}: {error}"
        );
        seen.knobs.no_content.store(false, Ordering::SeqCst);
        assert_eq!(send(&mut client, "<next/>").await.unwrap().0, 200);
    }
}

/// A plaintext fault (or any body) from the link is not the target's: whatever status the HTTP
/// stack of the target might legitimately answer with is passed on, its body is not.
#[tokio::test]
async fn a_plaintext_body_on_an_error_status_is_not_passed_on() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    seen.knobs.plain_fault_status.store(400, Ordering::SeqCst);
    let (status, body, _) = send(&mut client, "<a/>").await.unwrap();
    assert_eq!((status, body.as_str()), (400, ""));
    seen.knobs.plain_fault_status.store(0, Ordering::SeqCst);
    // not used again
    assert_eq!(send(&mut client, "<b/>").await.unwrap().0, 200);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
}

/// The target holds a long `Receive` answer open and sends keepalives in it.
/// Each complete message must reach the caller as it arrives, not when the
/// answer ends: a client that hears nothing for about a minute gives up.
#[tokio::test]
async fn a_held_open_sealed_answer_is_handed_on_message_by_message() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    seen.knobs.keepalive_stream.store(true, Ordering::SeqCst);
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client.send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from_static(b"<receive/>"),
        }),
    )
    .await
    .expect("the headers come with the first message")
    .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let mut body = response.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("the keepalive is handed on at once")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(&first[..], b"<keepalive/>");
    // the answer is not there yet, and nothing is made up
    assert!(
        tokio::time::timeout(Duration::from_millis(300), body.frame())
            .await
            .is_err()
    );
    seen.gate.notify_one();
    let second = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(&second[..], b"<the-answer/>");
    assert!(body.frame().await.is_none());
    seen.knobs.keepalive_stream.store(false, Ordering::SeqCst);

    // Read to the end in step: the connection is used again
    let (status, _, _) = send(&mut client, "<next/>").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
}

/// An answer given up on half way (the client left) leaves a context that
/// may be out of step: the next request starts a new connection.
#[tokio::test]
async fn a_sealed_answer_dropped_half_way_is_followed_by_a_new_connection() {
    let (port, seen) = start().await;
    let mut client = UpstreamClient::connect_with_password(&options(port), PASSWORD)
        .await
        .unwrap();
    seen.knobs.keepalive_stream.store(true, Ordering::SeqCst);
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from_static(b"<receive/>"),
        })
        .await
        .unwrap();
    let mut body = response.into_body();
    assert!(body.frame().await.is_some());
    drop(body);
    seen.knobs.keepalive_stream.store(false, Ordering::SeqCst);

    let (status, _, _) = send(&mut client, "<next/>").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
}
