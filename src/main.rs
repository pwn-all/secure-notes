use std::{env, io, net::IpAddr, net::SocketAddr, path::PathBuf, time::Duration};

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header, uri::Authority},
    response::{IntoResponse, Redirect},
};
use axum_server::{Handle, accept::NoDelayAcceptor, tls_rustls::RustlsConfig};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
use hyper_util::{
    rt::{TokioExecutor, TokioTimer},
    server::conn::auto::Builder as HttpBuilder,
};
use rand::RngExt;
use secure_notes::{
    AppConfig, AppState, InstancePassport, RamOnlyReport, build_router, hardening,
    spawn_cleanup_task,
};
use tokio::signal;
use tracing::{info, warn};

/// Time a new connection has for its request headers.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
struct RedirectState {
    https_port: u16,
    /// Complete redirect authority from `PUBLIC_HOST`, port included where it is needed.
    public_host: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Before any secret is loaded: no core dumps, no ptrace from peers, memory pinned when
    // the memlock limit allows it. The outcome is published through the signed /info.
    let hardening = hardening::harden_process();
    // Changes the environment, so it must happen before the runtime starts its threads.
    let dotenv = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "secure_notes=info".into()),
        )
        .init();

    if let Err(error) = dotenv {
        check_dotenv(error)?;
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve(hardening))
}

/// A `.env` that is absent, or readable only by the service manager that loaded it, is fine.
/// One that breaks off halfway would start the server with part of its settings.
fn check_dotenv(error: dotenvy::Error) -> Result<(), Box<dyn std::error::Error>> {
    match error {
        dotenvy::Error::Io(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        dotenvy::Error::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            warn!(".env is not readable; using only the process environment");
            Ok(())
        }
        // The line may hold the signing seed, so it is not shown.
        dotenvy::Error::LineParse(..) => Err(".env contains a line that does not parse".into()),
        error => Err(format!("cannot load .env: {error}").into()),
    }
}

async fn serve(hardening: RamOnlyReport) -> Result<(), Box<dyn std::error::Error>> {
    let passport = InstancePassport::collect(hardening);
    info!(
        version = passport.version,
        binary_sha256 = passport.binary_sha256.as_deref().unwrap_or("unavailable"),
        dumpable = ?passport.ram_only.dumpable,
        core_dump_limit_zero = ?passport.ram_only.core_dump_limit_zero,
        memory_locked = ?passport.ram_only.memory_locked,
        memory_lock_detail = passport.ram_only.memory_lock_detail.unwrap_or("-"),
        swap_present = ?passport.ram_only.swap_present,
        "Instance passport collected"
    );

    let config = AppConfig::from_env()?;
    let settings_path = setting("RUNTIME_CONFIG_PATH").map(PathBuf::from);
    let signing_key = load_or_generate_signing_key()?;
    let state = AppState::with_passport(config, Some(signing_key), passport);
    if let Some(path) = &settings_path {
        load_runtime_settings(state.clone(), path.clone()).await?;
    }
    let config = state.active_config();
    info!(
        bits_create = config.pow_bits_create,
        bits_create_max = config.pow_bits_create_max,
        rounds_create = config.pow_rounds_create,
        bits_view = config.pow_bits_view,
        bits_view_max = config.pow_bits_view_max,
        rounds_view = config.pow_rounds_view,
        m_kib = config.pow_argon2_m_kib,
        t = config.pow_argon2_t,
        verify_concurrency = config.pow_verify_concurrency,
        "Argon2id proof-of-work configured"
    );
    if config.max_file_bytes > 0 {
        info!(
            max_file_bytes = config.max_file_bytes,
            max_blob_bytes = config.effective_max_blob_bytes(),
            upload_timeout_secs = config.upload_timeout_secs,
            "Encrypted file attachments enabled"
        );
    }
    if config.max_note_storage_bytes < config.effective_max_blob_bytes() {
        warn!(
            max_note_storage_bytes = config.max_note_storage_bytes,
            max_blob_bytes = config.effective_max_blob_bytes(),
            "MAX_NOTE_STORAGE_BYTES is smaller than one maximum-size note; such notes will be refused"
        );
    }
    let http_bind_addr = setting("HTTP_BIND_ADDR").unwrap_or_else(|| "0.0.0.0:80".to_owned());
    let https_bind_addr = setting("HTTPS_BIND_ADDR")
        .or_else(|| setting("BIND_ADDR"))
        .unwrap_or_else(|| "0.0.0.0:443".to_owned());
    let tls_cert_path = setting("TLS_CERT_PATH")
        .unwrap_or_else(|| "/etc/letsencrypt/live/localhost/fullchain.pem".to_owned());
    let tls_key_path = setting("TLS_KEY_PATH")
        .unwrap_or_else(|| "/etc/letsencrypt/live/localhost/privkey.pem".to_owned());
    let http_addr: SocketAddr = http_bind_addr.parse()?;
    let https_addr: SocketAddr = https_bind_addr.parse()?;
    let https_port = https_addr.port();
    let public_host = match setting("PUBLIC_HOST") {
        Some(value) => Some(public_authority(&value, https_port).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "PUBLIC_HOST is not a valid host",
            )
        })?),
        None => None,
    };
    let tls_config = RustlsConfig::from_pem_file(&tls_cert_path, &tls_key_path).await?;
    #[cfg(unix)]
    let _reload_handle = spawn_reload_task(
        tls_config.clone(),
        tls_cert_path,
        tls_key_path,
        state.clone(),
        settings_path,
    )?;

    let _cleanup_handle = spawn_cleanup_task(state.clone());

    let app = build_router(state);

    let redirect_app = Router::new()
        .fallback(redirect_http_to_https)
        .with_state(RedirectState {
            https_port,
            public_host,
        });

    let handle = Handle::new();
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_handle.graceful_shutdown(Some(Duration::from_secs(10)));
    });

    info!("HTTP redirect listening on {}", http_addr);
    info!("HTTPS listening on {}", https_addr);

    let mut http_listener = axum_server::bind(http_addr)
        .handle(handle.clone())
        .first_request_timeout(REQUEST_HEAD_TIMEOUT);
    configure_http(http_listener.http_builder());
    let http_server = http_listener.serve(redirect_app.into_make_service());

    // A note leaves in several writes; with Nagle's algorithm the last one waits about 40 ms.
    let mut https_listener = axum_server::bind_rustls(https_addr, tls_config)
        .map(|tls| tls.acceptor(NoDelayAcceptor::new()))
        .handle(handle)
        .first_request_timeout(REQUEST_HEAD_TIMEOUT);
    configure_http(https_listener.http_builder());
    let https_server =
        https_listener.serve(app.into_make_service_with_connect_info::<SocketAddr>());

    tokio::try_join!(http_server, https_server)?;

    Ok(())
}

fn configure_http(builder: &mut HttpBuilder<TokioExecutor>) {
    // Hyper's default header deadline is inactive unless a timer is installed.
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_HEAD_TIMEOUT)
        .max_buf_size(32 * 1024)
        .max_headers(64);

    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(64)
        .max_header_list_size(16 * 1024)
        .max_send_buf_size(64 * 1024)
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10));
}

async fn load_runtime_settings(state: AppState, path: PathBuf) -> io::Result<()> {
    tokio::task::spawn_blocking(move || {
        state
            .reload_settings(&path)
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
    })
    .await?
}

#[cfg(unix)]
fn spawn_reload_task(
    config: RustlsConfig,
    cert_path: String,
    key_path: String,
    state: AppState,
    settings_path: Option<PathBuf>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let mut hangup = signal::unix::signal(signal::unix::SignalKind::hangup())?;
    Ok(tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            match config.reload_from_pem_file(&cert_path, &key_path).await {
                Ok(()) => info!("TLS certificate reloaded without restarting the server"),
                Err(error) => tracing::warn!(
                    error_kind = ?error.kind(),
                    "TLS certificate reload failed; keeping previous TLS configuration"
                ),
            }
            if let Some(path) = &settings_path {
                match load_runtime_settings(state.clone(), path.clone()).await {
                    Ok(()) => info!("Runtime settings reloaded without restarting the server"),
                    Err(error) => {
                        warn!(%error, "Runtime settings reload failed; keeping previous settings")
                    }
                }
            }
        }
    }))
}

async fn redirect_http_to_https(
    State(config): State<RedirectState>,
    headers: HeaderMap,
    uri: Uri,
) -> impl IntoResponse {
    // HTTP/2 names the host in the request URI and need not send a Host header.
    let requested_host = uri
        .authority()
        .map(Authority::as_str)
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()));
    let Some(authority) = authority_for_https(requested_host, &config) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let path_and_query = uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
    let mut response =
        Redirect::permanent(&format!("https://{}{}", authority, path_and_query)).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    response
}

fn authority_for_https(requested_host: Option<&str>, config: &RedirectState) -> Option<String> {
    if let Some(public_host) = &config.public_host {
        return Some(public_host.clone());
    }
    Some(with_https_port(
        normalize_redirect_host(requested_host?)?,
        config.https_port,
    ))
}

/// `PUBLIC_HOST` may name the public HTTPS port where it differs from the listener's.
fn public_authority(raw: &str, https_port: u16) -> Option<String> {
    let host = normalize_redirect_host(raw)?;
    let port = raw.trim().parse::<Authority>().ok()?.port_u16();
    Some(with_https_port(host, port.unwrap_or(https_port)))
}

fn with_https_port(host: String, port: u16) -> String {
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

fn normalize_redirect_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 300 || raw.contains('@') || raw.contains('/') {
        return None;
    }

    let authority = raw.parse::<Authority>().ok()?;
    let authority = authority.as_str();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let host = host_without_port(authority)?;
    if !is_valid_host(host) {
        return None;
    }

    Some(host.to_ascii_lowercase())
}

fn host_without_port(authority: &str) -> Option<&str> {
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = &authority[..=end];
        let suffix = &authority[end + 1..];
        if suffix.is_empty() || valid_port_suffix(suffix) {
            return Some(host);
        }
        return None;
    }

    if authority.matches(':').count() > 1 {
        return None;
    }

    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && is_valid_port(port) => Some(host),
        Some(_) => None,
        None => Some(authority),
    }
}

fn valid_port_suffix(suffix: &str) -> bool {
    suffix.strip_prefix(':').is_some_and(is_valid_port)
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.parse::<u16>().is_ok()
}

fn is_valid_host(host: &str) -> bool {
    if host.starts_with('[') && host.ends_with(']') {
        return host[1..host.len() - 1]
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_ipv6());
    }

    if host.parse::<IpAddr>().is_ok() {
        return true;
    }

    let dns = host.trim_end_matches('.');
    if dns.is_empty() || dns.len() > 253 || !dns.is_ascii() {
        return false;
    }

    dns.split('.').all(is_valid_dns_label)
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// An empty variable counts as unset, as compose files pass `${NAME}` through.
fn setting(name: &str) -> Option<String> {
    let value = env::var_os(name)?.to_string_lossy().into_owned();
    (!value.trim().is_empty()).then_some(value)
}

fn load_or_generate_signing_key() -> Result<SigningKey, Box<dyn std::error::Error>> {
    if let Some(raw) = setting("SIGNING_KEY") {
        let key_bytes: [u8; 32] = URL_SAFE_NO_PAD
            .decode(raw.trim())
            .map_err(|_| "SIGNING_KEY is not valid base64url")?
            .try_into()
            .map_err(|_| "SIGNING_KEY must be exactly 32 bytes")?;
        let key = SigningKey::from_bytes(&key_bytes);
        let pubkey = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
        info!("Loaded signing key from SIGNING_KEY. Public key: {pubkey}");
        info!("Configure clients with: <api-url>|{pubkey}");
        return Ok(key);
    }

    let mut key_bytes = [0u8; 32];
    rand::rng().fill(&mut key_bytes);
    let key = SigningKey::from_bytes(&key_bytes);
    let pubkey = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
    info!("Generated ephemeral signing key (SIGNING_KEY not set). Key is in-memory only.");
    info!("Configure clients with: <api-url>|{pubkey}");
    Ok(key)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper_util::{rt::TokioIo, service::TowerToHyperService};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn public_host_overrides_untrusted_redirect_host() {
        let config = RedirectState {
            https_port: 8443,
            public_host: public_authority("notes.example.com", 8443),
        };
        assert_eq!(
            authority_for_https(Some("attacker.example"), &config),
            Some("notes.example.com:8443".to_owned())
        );
        assert_eq!(
            authority_for_https(None, &config),
            Some("notes.example.com:8443".to_owned())
        );
    }

    #[tokio::test]
    async fn a_redirect_follows_the_host_of_http1_and_http2_requests() {
        let config = RedirectState {
            https_port: 443,
            public_host: None,
        };
        let mut host = HeaderMap::new();
        host.insert(header::HOST, HeaderValue::from_static("notes.example"));
        for (headers, uri) in [
            (host, "/?p=1"),
            (HeaderMap::new(), "http://notes.example/?p=1"),
        ] {
            let response =
                redirect_http_to_https(State(config.clone()), headers, uri.parse().unwrap())
                    .await
                    .into_response();
            assert_eq!(
                response.headers()[header::LOCATION],
                "https://notes.example/?p=1"
            );
        }
    }

    #[test]
    fn public_host_may_name_the_public_https_port() {
        for (raw, authority) in [
            ("notes.example.com:443", "notes.example.com"),
            ("notes.example.com:9443", "notes.example.com:9443"),
            ("[::1]:443", "[::1]"),
            ("[::1]", "[::1]:8443"),
        ] {
            assert_eq!(public_authority(raw, 8443).as_deref(), Some(authority));
        }
        assert_eq!(public_authority("notes.example.com:none", 8443), None);
    }

    #[test]
    fn a_broken_env_file_stops_the_server_without_showing_the_line() {
        let secret = "SIGNING_KEY=do not print";
        let error = check_dotenv(dotenvy::Error::LineParse(secret.to_owned(), 3)).unwrap_err();
        assert!(!error.to_string().contains("print"), "{error}");
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            assert!(check_dotenv(dotenvy::Error::Io(kind.into())).is_ok());
        }
        assert!(check_dotenv(dotenvy::Error::Io(io::ErrorKind::InvalidData.into())).is_err());
    }

    #[test]
    fn redirect_host_validation_rejects_ambiguous_authorities() {
        for host in [
            "",
            "user@notes.example.com",
            "notes.example.com/path",
            "notes.example.com\\attacker.example",
            "notes.example.com:65536",
            "notes.example.com:invalid",
            "notes.example.com#fragment",
            "notes.example.com?query",
            "-notes.example.com",
            "notes..example.com",
            "[localhost]",
        ] {
            assert_eq!(normalize_redirect_host(host), None, "accepted {host}");
        }
        assert_eq!(
            normalize_redirect_host("NOTES.Example.com:80"),
            Some("notes.example.com".to_owned())
        );
        assert_eq!(
            normalize_redirect_host("[::1]:80"),
            Some("[::1]".to_owned())
        );
    }

    #[tokio::test]
    async fn incomplete_http_headers_are_closed_before_reaching_the_router() {
        let (mut stream, server_stream) = tokio::io::duplex(1024);
        let mut builder = HttpBuilder::new(TokioExecutor::new());
        configure_http(&mut builder);
        let service = TowerToHyperService::new(
            Router::new().fallback(|| async { "unexpected router response" }),
        );
        let task = tokio::spawn(async move {
            builder
                .serve_connection(TokioIo::new(server_stream), service)
                .await
        });
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: ")
            .await
            .unwrap();
        let mut response = Vec::new();
        let outcome =
            tokio::time::timeout(Duration::from_secs(12), stream.read_to_end(&mut response)).await;
        task.abort();
        assert!(outcome.is_ok(), "incomplete headers remained open");
        assert!(
            !String::from_utf8_lossy(&response).contains("unexpected router response"),
            "incomplete request reached the router"
        );
    }
}
