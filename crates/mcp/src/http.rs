//! `isopod-mcp --http`: the same tools over streamable HTTP, for a client that
//! cannot spawn the server as a child process (a web UI in a container, an
//! agent on another machine).
//!
//! # What changes when the client is not the parent process
//!
//! Over stdio the caller is, by construction, a process the operator started on
//! this machine. Over a socket the caller is whoever can connect, and every
//! caller can run code in a VM on this host. So the transport is built to be
//! hard to expose by accident:
//!
//! | Rule | Why |
//! |---|---|
//! | A bearer token is required, and the server refuses to start without one. | An unauthenticated code-execution endpoint is one port-forward from being public. |
//! | The socket binds loopback only. | There is no TLS here; the token would cross the network in clear. Remote clients come in through an SSH tunnel or a TLS reverse proxy, both of which terminate on loopback. |
//! | `Host` must be a loopback name or one passed with `--http-host`. | Blocks DNS rebinding from a browser on this machine. |
//! | `stdin_file` and `copy_out` are off unless `ISOPOD_MCP_HOST_IO=on`. | They name paths on *this* host, which a remote caller is not on. See [`crate::hostio`]. |
//!
//! Credential injection needs no extra rule: an alias is usable from MCP only
//! if the operator marked it `"mcp": true`, whichever transport asks.
//!
//! Requests are served statelessly. Each POST carries one JSON-RPC message and
//! gets its answer as JSON, or as an event stream when the tool emits progress
//! first, so there is no session table to fill and nothing to resume.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context as _};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;

use crate::Isopod;

/// The one path the server answers on.
pub const PATH: &str = "/mcp";
/// The environment variable holding the bearer token, when no file is given.
pub const TOKEN_ENV: &str = "ISOPOD_MCP_HTTP_TOKEN";
/// Shortest token accepted. 32 characters of base64 or hex is at least 128
/// bits, which is the point: this token is all that stands between the socket
/// and code execution.
const MIN_TOKEN_LEN: usize = 32;
/// Connections served at once. Each tool call holds one for its duration, and
/// the VM slots (a dozen by default) run out long before this does; the cap
/// only stops a local process from exhausting file descriptors.
const MAX_CONNECTIONS: usize = 64;
/// How long a client may take to send its request head.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

type Body = BoxBody<Bytes, Infallible>;
type Service = StreamableHttpService<Isopod, NeverSessionManager>;

/// The bearer token. Never printed: `Debug` is redacted, and nothing logs it.
#[derive(Clone)]
pub struct Token(Arc<[u8]>);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

impl Token {
    /// Load the token from `file` if given, else from [`TOKEN_ENV`].
    ///
    /// A file is the better home: an environment variable is readable by every
    /// process of the same user through `/proc`, and tends to end up in shell
    /// history and unit files.
    pub fn load(file: Option<&Path>) -> anyhow::Result<Self> {
        let raw = match file {
            Some(path) => {
                let meta = std::fs::metadata(path)
                    .with_context(|| format!("token file {}", path.display()))?;
                if !meta.is_file() {
                    bail!("token file {} is not a regular file", path.display());
                }
                // A token other users can read is not a secret. Refuse rather
                // than warn: the fix is one `chmod 600`.
                if meta.permissions().mode() & 0o077 != 0 {
                    bail!(
                        "token file {} is readable by other users (mode {:o}); run `chmod 600` on it",
                        path.display(),
                        meta.permissions().mode() & 0o777
                    );
                }
                std::fs::read_to_string(path)
                    .with_context(|| format!("token file {}", path.display()))?
            }
            None => match std::env::var(TOKEN_ENV) {
                Ok(v) => v,
                Err(_) => bail!(
                    "--http needs a bearer token: every caller can run code in a VM on this \
                     host. Generate one with `openssl rand -base64 32`, then pass \
                     `--token-file <path>` (mode 600) or set {TOKEN_ENV}."
                ),
            },
        };
        Self::parse(&raw)
    }

    /// Validate a token string. Surrounding whitespace (a file's trailing
    /// newline) is dropped.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let token = raw.trim();
        if token.len() < MIN_TOKEN_LEN {
            bail!(
                "the bearer token is {} characters; at least {MIN_TOKEN_LEN} are required \
                 (`openssl rand -base64 32` makes one)",
                token.len()
            );
        }
        // What can travel in an `Authorization` header without quoting. This
        // also refuses a file that holds two lines, or a pasted `Bearer ` prefix.
        if !token.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("the bearer token must be printable ASCII with no spaces");
        }
        Ok(Self(token.as_bytes().into()))
    }

    /// Whether an `Authorization` header value presents this token.
    fn matches(&self, header: Option<&HeaderValue>) -> bool {
        let Some(value) = header else { return false };
        let bytes = value.as_bytes();
        let Some((scheme, presented)) = bytes.split_at_checked(7) else {
            return false;
        };
        // The comparison takes the same time wherever the first difference is.
        // It does reveal the token's length, which is not what protects it.
        scheme.eq_ignore_ascii_case(b"Bearer ") && bool::from(presented.ct_eq(&self.0))
    }
}

/// Bind the listening socket, refusing any address that is not loopback.
pub async fn bind(addr: SocketAddr) -> anyhow::Result<TcpListener> {
    if !addr.ip().is_loopback() {
        bail!(
            "--http {addr}: only loopback addresses are served (127.0.0.1 or [::1]). This \
             transport has no TLS, so the token would cross the network in clear. To reach \
             it from another machine, forward a port to it over SSH or put a TLS reverse \
             proxy in front, and name the proxy's hostname with --http-host."
        );
    }
    TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {addr}"))
}

/// Resolves on SIGINT or SIGTERM.
pub async fn interrupted() {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(term) => term,
        Err(e) => {
            tracing::warn!("cannot watch for SIGTERM ({e}); only Ctrl-C stops the server");
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

/// Serve `server` on `listener` until `shutdown` resolves.
///
/// `extra_hosts` are `Host` values accepted in addition to the loopback names.
pub async fn serve(
    listener: TcpListener,
    server: Isopod,
    extra_hosts: Vec<String>,
    token: Token,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let addr = listener.local_addr().context("listener address")?;
    let mut hosts: Vec<String> = ["localhost", "127.0.0.1", "::1"]
        .into_iter()
        .map(String::from)
        .collect();
    hosts.extend(extra_hosts);
    tracing::info!(
        "serving MCP at http://{addr}{PATH} (bearer token required; accepted Host values: {})",
        hosts.join(", ")
    );

    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts(hosts);
    let cancel = config.cancellation_token.clone();
    // One server value, cloned per request: the run counter behind the periodic
    // sweep and the host-I/O policy resolved at startup are shared, not rebuilt.
    let service: Service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(NeverSessionManager::default()),
        config,
    );

    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => accepted,
        };
        let stream = match accepted {
            Ok((stream, _peer)) => stream,
            Err(e) => {
                // Usually EMFILE. Back off instead of spinning on the error.
                tracing::warn!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            tracing::warn!("refusing a connection: {MAX_CONNECTIONS} are already open");
            continue;
        };
        let service = service.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let handler = hyper::service::service_fn(move |request| {
                let service = service.clone();
                let token = token.clone();
                async move { Ok::<_, Infallible>(respond(&service, &token, request).await) }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), handler);
            if let Err(e) = connection.await {
                tracing::debug!("connection ended: {e}");
            }
        });
    }
    tracing::info!("isopod-mcp shutting down");
    cancel.cancel();
    Ok(())
}

/// Answer one request: the token first, then the path, then MCP.
///
/// The token is checked before anything else is looked at, so a caller without
/// it learns nothing about the server — not which paths exist, not whether its
/// `Host` would have been accepted.
async fn respond(service: &Service, token: &Token, request: Request<Incoming>) -> Response<Body> {
    if !token.matches(request.headers().get(AUTHORIZATION)) {
        let mut response = plain(
            StatusCode::UNAUTHORIZED,
            "a bearer token is required: send `Authorization: Bearer <token>`\n",
        );
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return response;
    }
    if request.uri().path() != PATH {
        return plain(StatusCode::NOT_FOUND, "the MCP endpoint is /mcp\n");
    }
    service.handle(request).await
}

fn plain(status: StatusCode, text: &'static str) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from_static(text.as_bytes())).boxed());
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostio::HostIo;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef-test";

    #[test]
    fn a_token_must_be_long_and_header_safe() {
        assert!(Token::parse(TOKEN).is_ok());
        assert!(
            Token::parse(&format!("  {TOKEN}\n")).is_ok(),
            "file newline"
        );
        let short = Token::parse("hunter2").expect_err("too short");
        assert!(short.to_string().contains("at least 32"), "{short}");
        assert!(Token::parse("").is_err());
        assert!(Token::parse(&format!("Bearer {TOKEN}")).is_err(), "a space");
        assert!(Token::parse(&format!("{TOKEN}\n{TOKEN}")).is_err(), "lines");
        assert_eq!(
            format!("{:?}", Token::parse(TOKEN).unwrap()),
            "Token(<redacted>)"
        );
    }

    #[test]
    fn only_the_exact_bearer_token_matches() {
        let token = Token::parse(TOKEN).unwrap();
        let header = |s: &str| HeaderValue::from_str(s).unwrap();
        assert!(token.matches(Some(&header(&format!("Bearer {TOKEN}")))));
        assert!(token.matches(Some(&header(&format!("bearer {TOKEN}")))));
        assert!(!token.matches(None));
        assert!(!token.matches(Some(&header(""))));
        assert!(!token.matches(Some(&header("Bearer "))));
        assert!(!token.matches(Some(&header(TOKEN))), "no scheme");
        assert!(!token.matches(Some(&header(&format!("Basic {TOKEN}")))));
        assert!(!token.matches(Some(&header(&format!("Bearer {TOKEN}x")))));
        assert!(!token.matches(Some(&header(&format!("Bearer {}", &TOKEN[1..])))));
        assert!(!token.matches(Some(&header(&format!("Bearer  {TOKEN}")))));
    }

    #[test]
    fn a_token_file_other_users_can_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = Token::load(Some(&path)).expect_err("world-readable");
        assert!(err.to_string().contains("chmod 600"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Token::load(Some(&path)).is_ok());
        assert!(Token::load(Some(dir.path())).is_err(), "a directory");
    }

    #[tokio::test]
    async fn a_non_loopback_address_is_not_bound() {
        for addr in ["0.0.0.0:0", "192.0.2.1:0", "[::]:0"] {
            let err = bind(addr.parse().unwrap()).await.expect_err(addr);
            assert!(err.to_string().contains("only loopback"), "{err}");
        }
        assert!(bind("127.0.0.1:0".parse().unwrap()).await.is_ok());
    }

    /// One HTTP/1.1 exchange over a fresh connection; returns status and body.
    async fn exchange(addr: SocketAddr, head: &[&str], body: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut request = String::from("POST ");
        request.push_str(head[0]);
        request.push_str(" HTTP/1.1\r\nConnection: close\r\n");
        for line in &head[1..] {
            request.push_str(line);
            request.push_str("\r\n");
        }
        request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("no status line in {text:?}"));
        let body = text
            .split_once("\r\n\r\n")
            .map_or("", |(_, b)| b)
            .to_string();
        (status, body)
    }

    /// The whole transport, end to end, against a real socket: who gets in, and
    /// that the tools on the other side are the stdio server's.
    #[tokio::test]
    async fn the_socket_serves_mcp_only_to_the_token_holder() {
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = Isopod::with_host_io(HostIo::from_env_remote());
        let task = tokio::spawn(serve(
            listener,
            server,
            vec!["sandbox.internal:8765".to_string()],
            Token::parse(TOKEN).unwrap(),
            async {
                let _ = stopped.await;
            },
        ));

        let auth = format!("Authorization: Bearer {TOKEN}");
        let host = format!("Host: 127.0.0.1:{}", addr.port());
        let json = "Content-Type: application/json";
        let accept = "Accept: application/json, text/event-stream";
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;

        // No token, a wrong token, and a token on a path that does not exist.
        let (status, body) = exchange(addr, &[PATH, &host, json, accept], list).await;
        assert_eq!(status, 401, "{body}");
        assert!(!body.contains("sandbox_run"), "nothing leaks: {body}");
        let wrong = format!("Authorization: Bearer {}", TOKEN.replace('0', "1"));
        let (status, _) = exchange(addr, &[PATH, &host, &wrong, json, accept], list).await;
        assert_eq!(status, 401);
        let (status, _) = exchange(addr, &["/", &host, json, accept], list).await;
        assert_eq!(
            status, 401,
            "an unauthenticated caller cannot map the paths"
        );
        let (status, _) = exchange(addr, &["/", &host, &auth, json, accept], list).await;
        assert_eq!(status, 404);

        // The right token under a name nobody allowed: the rebinding case.
        let (status, body) = exchange(
            addr,
            &[PATH, "Host: evil.example", &auth, json, accept],
            list,
        )
        .await;
        assert_eq!(status, 403, "{body}");

        // The right token: by loopback name, and by the name the operator added.
        for host in [host.as_str(), "Host: sandbox.internal:8765"] {
            let (status, body) = exchange(addr, &[PATH, host, &auth, json, accept], list).await;
            assert_eq!(status, 200, "{host}: {body}");
            assert!(body.contains("\"sandbox_run\""), "{host}: {body}");
            assert!(body.contains("\"stage_list\""), "{host}: {body}");
        }

        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}
