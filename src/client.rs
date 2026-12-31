//! Miniserver WebSocket client: connect, authenticate, load the structure,
//! subscribe to status updates and feed the [`Store`]. Reconnects forever.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{Instant, sleep_until};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::{interval, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::crypto::{CryptoProvider, ring};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, info, warn};

use crate::auth::{self, HashAlg, LlResponse, Token};
use crate::config::Config;
use crate::protocol::{Framer, Incoming};
use crate::store::Store;
use crate::structure;

const STEP_TIMEOUT: Duration = Duration::from_secs(15);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const STABLE_SESSION: Duration = Duration::from_secs(300);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Loxone locks users out after repeated bad logins, so back off hard on auth errors.
const AUTH_BACKOFF: Duration = Duration::from_secs(300);
/// 2009-01-01T00:00:00Z, the origin of Miniserver token timestamps.
const LOXONE_EPOCH: i64 = 1_230_768_000;
/// The lower bound also keeps a wrong clock on either side from causing a refresh storm.
const MIN_TOKEN_REFRESH: Duration = Duration::from_secs(300);
const MAX_TOKEN_REFRESH: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, Copy)]
pub struct Timings {
    pub keepalive: Duration,
    pub poll: Duration,
    pub idle: Duration,
}

impl Timings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            keepalive: Duration::from_secs(30),
            poll: Duration::from_secs(cfg.structure_poll_secs),
            idle: Duration::from_secs(120),
        }
    }
}

#[derive(Debug)]
pub struct AuthError(pub String);

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "authentication failed: {}", self.0)
    }
}
impl std::error::Error for AuthError {}

/// Only a rejection (4xx) risks a lockout. Anything else, such as 503 while the
/// Miniserver boots, is retried with the normal backoff.
fn login_error(step: &str, code: i64) -> anyhow::Error {
    let msg = format!("{step} returned code {code}");
    if (400..500).contains(&code) { AuthError(msg).into() } else { anyhow!("login failed: {msg}") }
}

/// Only a sustained subscription clears previous failures. Jitter never compounds.
fn retry_delay(backoff: &mut Duration, subscribed_for: Duration, auth_failed: bool) -> Duration {
    if subscribed_for >= STABLE_SESSION {
        info!("subscription was stable for {}s, resetting reconnect backoff", subscribed_for.as_secs());
        *backoff = INITIAL_BACKOFF;
    }
    let base = *backoff;
    *backoff = (base * 2).min(MAX_BACKOFF);
    if auth_failed {
        return AUTH_BACKOFF;
    }
    rand::random_range(base..=(base + base / 5).min(MAX_BACKOFF))
}

/// Refresh halfway through the remaining lifetime, at least daily.
fn refresh_delay(token: &Token, unix_now: i64) -> Duration {
    let remaining = token.valid_until.saturating_add(LOXONE_EPOCH).saturating_sub(unix_now).max(0);
    Duration::from_secs(remaining as u64 / 2).clamp(MIN_TOKEN_REFRESH, MAX_TOKEN_REFRESH)
}

fn next_refresh(token: &Token) -> Instant {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    Instant::now() + refresh_delay(token, now)
}

/// Run forever: connect, serve events, reconnect with backoff.
pub async fn run(cfg: Arc<Config>, store: Arc<Store>) {
    let mut backoff = INITIAL_BACKOFF;
    loop {
        let mut subscribed_at = None;
        let result = async {
            let ws = timeout(STEP_TIMEOUT, connect(&cfg)).await.context("connect timed out")??;
            session(ws, &cfg, &store, Timings::from_config(&cfg), &mut subscribed_at).await
        }
        .await;

        store.set_connected(false);
        store.inc_reconnects();
        let err = result.expect_err("session only ends with an error");
        let subscribed_for = subscribed_at.map(|t| t.elapsed()).unwrap_or_default();
        let auth_failed = err.downcast_ref::<AuthError>().is_some();
        if auth_failed {
            store.inc_auth_failures();
        }
        let wait = retry_delay(&mut backoff, subscribed_for, auth_failed);
        warn!("connection ended after {:.1}s subscribed: {err:#}; retrying in {:.3}s",
            subscribed_for.as_secs_f64(), wait.as_secs_f64());
        tokio::time::sleep(wait).await;
    }
}

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

async fn connect(cfg: &Config) -> Result<WebSocketStream<Tls>> {
    let tcp = TcpStream::connect((cfg.host.as_str(), cfg.port))
        .await
        .with_context(|| format!("TCP connect to {}:{}", cfg.host, cfg.port))?;
    tcp.set_nodelay(true).ok();
    let name = cfg.tls_server_name.clone().unwrap_or_else(|| cfg.host.clone());
    let server_name = ServerName::try_from(name.clone()).with_context(|| format!("invalid TLS server name {name}"))?;
    let tls = TlsConnector::from(Arc::new(tls_config(cfg.tls_insecure)))
        .connect(server_name, tcp)
        .await
        .context("TLS handshake")?;
    let mut req = format!("wss://{}:{}/ws/rfc6455", cfg.host, cfg.port).into_client_request()?;
    req.headers_mut().insert("Sec-WebSocket-Protocol", "remotecontrol".parse()?);
    let (ws, _) = tokio_tungstenite::client_async(req, tls).await.context("WebSocket handshake")?;
    Ok(ws)
}

fn tls_config(insecure: bool) -> ClientConfig {
    let provider = Arc::new(ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions");
    if insecure {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider))).with_no_client_auth()
    } else {
        let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        builder.with_root_certificates(roots).with_no_client_auth()
    }
}

#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        tokio_rustls::rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        tokio_rustls::rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The Miniserver reports lockouts through the close code, not a command response.
fn close_error(frame: Option<&CloseFrame>) -> anyhow::Error {
    let Some(frame) = frame else { return anyhow!("server closed the connection") };
    let code = u16::from(frame.code);
    let meaning = match code {
        4003 => "blocked after too many failed logins",
        4006 => "user is disabled",
        _ => return anyhow!("server closed the connection (code {code}: {:?})", frame.reason.as_str()),
    };
    AuthError(format!("{meaning} (close code {code}: {:?})", frame.reason.as_str())).into()
}

struct Rx<S> {
    stream: SplitStream<WebSocketStream<S>>,
    framer: Framer,
}

type Tx<S> = SplitSink<WebSocketStream<S>, Message>;

impl<S: AsyncRead + AsyncWrite + Unpin> Rx<S> {
    /// Cancel-safe: all state lives in `self`, the only await is `stream.next()`.
    async fn recv(&mut self) -> Result<Incoming> {
        loop {
            match self.stream.next().await {
                None => bail!("connection closed"),
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(Message::Text(t))) => {
                    if let Some(i) = self.framer.push_text(t.to_string()) {
                        return Ok(i);
                    }
                }
                Some(Ok(Message::Binary(b))) => {
                    if let Some(i) = self.framer.push_binary(&b)? {
                        return Ok(i);
                    }
                }
                Some(Ok(Message::Close(frame))) => return Err(close_error(frame.as_ref())),
                Some(Ok(_)) => {}
            }
        }
    }

    /// Wait for the JSON response to the command whose echoed `control` contains `expect`.
    async fn response(&mut self, expect: &str) -> Result<LlResponse> {
        loop {
            if let Incoming::Text(t) = self.recv().await?
                && let Ok(r) = auth::parse_ll(&t)
                && r.control.contains(expect)
            {
                return Ok(r);
            }
        }
    }

    async fn file(&mut self) -> Result<Vec<u8>> {
        loop {
            let msg = self.recv().await?;
            debug!("while waiting for the structure file got: {}", describe(&msg));
            match msg {
                Incoming::File(f) => return Ok(f),
                Incoming::OutOfService => bail!("miniserver reports out-of-service"),
                _ => {}
            }
        }
    }
}

fn describe(m: &Incoming) -> String {
    match m {
        Incoming::Text(t) => format!("text {:?}", t.chars().take(120).collect::<String>()),
        Incoming::File(f) => format!("file of {} bytes", f.len()),
        Incoming::Values(v) => format!("{} value events", v.len()),
        other => format!("{other:?}"),
    }
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(tx: &mut Tx<S>, cmd: &str) -> Result<()> {
    let secret = ["jdev/sys/getjwt/", "jdev/sys/refreshjwt/"].into_iter().find(|p| cmd.starts_with(p));
    debug!("-> {}", secret.map_or(cmd.to_string(), |p| format!("{p}…")));
    timeout(STEP_TIMEOUT, tx.send(Message::text(cmd)))
        .await
        .context("WebSocket write timed out")?
        .context("send")
}

/// Returns the token, if the response held a usable one, and the user's hash algorithm.
async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    rx: &mut Rx<S>,
    tx: &mut Tx<S>,
    cfg: &Config,
) -> Result<(Option<Token>, HashAlg)> {
    let user = auth::encode_segment(&cfg.user);
    send(tx, &format!("jdev/sys/getkey2/{user}")).await?;
    let r = rx.response("getkey2").await?;
    if r.code != 200 {
        return Err(login_error("getkey2", r.code));
    }
    let key2 = auth::parse_key2(&r).context("parsing getkey2 response")?;
    let hash = auth::auth_hash(&cfg.user, &cfg.password, &key2);
    let client_uuid = &cfg.client_uuid;
    // permission 2 = "web" token: short-lived, so `session` refreshes it.
    send(tx, &format!("jdev/sys/getjwt/{hash}/{user}/2/{client_uuid}/loxprom")).await?;
    let r = rx.response("getjwt").await?;
    if r.code != 200 {
        return Err(login_error("getjwt", r.code));
    }
    let token = auth::parse_token(&r)
        .inspect_err(|e| warn!("cannot keep the login token alive: {e:#}"))
        .ok();
    Ok((token, key2.alg))
}

async fn subscribe<S: AsyncRead + AsyncWrite + Unpin>(
    rx: &mut Rx<S>,
    tx: &mut Tx<S>,
    store: &Store,
) -> Result<()> {
    store.set_connected(false);
    let result = timeout(STEP_TIMEOUT, async {
        send(tx, "jdev/sps/enablebinstatusupdate").await?;
        loop {
            match rx.recv().await? {
                Incoming::Values(v) => store.apply_values(v),
                Incoming::OutOfService => bail!("miniserver reports out-of-service"),
                Incoming::Text(t) => {
                    if let Ok(r) = auth::parse_ll(&t)
                        && r.control.ends_with("/enablebinstatusupdate")
                    {
                        if r.code != 200 {
                            bail!("subscription rejected with code {}", r.code);
                        }
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
    })
    .await
    .context("subscription timed out")
    .and_then(|r| r);
    if result.is_ok() {
        store.set_connected(true);
    } else {
        store.inc_subscription_failures();
    }
    result
}

enum Pending {
    Version,
    File(String),
    RefreshKey,
    Refresh,
}

/// Drive one connection until it fails. Always returns an error.
pub async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    ws: WebSocketStream<S>,
    cfg: &Config,
    store: &Store,
    timings: Timings,
    subscribed_at: &mut Option<Instant>,
) -> Result<()> {
    let (mut tx, stream) = ws.split();
    let mut rx = Rx { stream, framer: Framer::default() };

    let (mut token, hash_alg) =
        timeout(STEP_TIMEOUT, authenticate(&mut rx, &mut tx, cfg)).await.context("authentication timed out")??;
    info!("authenticated as {}", cfg.user);

    send(&mut tx, "data/LoxAPP3.json").await?;
    let raw = timeout(STEP_TIMEOUT, rx.file()).await.context("structure download timed out")??;
    let loaded = structure::parse(&raw, cfg.timezone)?;
    info!("loaded structure: {} states ({} bytes)", loaded.states.len(), raw.len());
    let mut known_version = loaded.version.clone();
    store.set_structure(loaded);

    subscribe(&mut rx, &mut tx, store).await?;
    *subscribed_at = Some(Instant::now());

    let mut keepalive = interval(timings.keepalive);
    let mut poll = interval(timings.poll);
    keepalive.tick().await;
    poll.tick().await;
    let mut last_rx = Instant::now();
    let mut pending = None;
    let mut deadline = Instant::now();
    let mut refresh_at = token.as_ref().map_or_else(Instant::now, next_refresh);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                last_rx = Instant::now();
                match msg? {
                    Incoming::Values(v) => store.apply_values(v),
                    Incoming::OutOfService => bail!("miniserver reports out-of-service"),
                    Incoming::File(raw) => {
                        let Some(Pending::File(version)) = &pending else { continue };
                        match structure::parse(&raw, cfg.timezone) {
                            Ok(s) => {
                                info!("structure reloaded: {} states", s.states.len());
                                known_version = Some(s.version.as_ref().unwrap_or(version).clone());
                                store.set_structure(s);
                                subscribe(&mut rx, &mut tx, store).await?;
                            }
                            Err(e) => {
                                store.inc_reload_failures();
                                warn!("ignoring unparsable structure file: {e:#}");
                            }
                        }
                        pending = None;
                    }
                    Incoming::Text(t) if matches!(pending, Some(Pending::Version)) => {
                        let Ok(r) = auth::parse_ll(&t) else { continue };
                        if !r.control.ends_with("/LoxAPPversion3") { continue; }
                        pending = None;
                        match r.value.as_str() {
                            Some(v) if r.code == 200 && !v.is_empty() => {
                                if known_version.as_deref() != Some(v) {
                                    info!("structure changed ({v}); reloading");
                                    send(&mut tx, "data/LoxAPP3.json").await?;
                                    pending = Some(Pending::File(v.to_owned()));
                                    deadline = Instant::now() + STEP_TIMEOUT;
                                }
                            }
                            _ => {
                                store.inc_reload_failures();
                                warn!("invalid version response (code {})", r.code);
                            }
                        }
                    }
                    Incoming::Text(t) if matches!(pending, Some(Pending::RefreshKey)) => {
                        let Ok(r) = auth::parse_ll(&t) else { continue };
                        if !r.control.ends_with("/getkey") { continue; }
                        pending = None;
                        let key = r.value.as_str().filter(|_| r.code == 200).and_then(|k| hex::decode(k).ok());
                        if let (Some(key), Some(current)) = (key, &token) {
                            let hash = auth::token_hash(&current.token, &key, hash_alg);
                            let user = auth::encode_segment(&cfg.user);
                            send(&mut tx, &format!("jdev/sys/refreshjwt/{hash}/{user}")).await?;
                            pending = Some(Pending::Refresh);
                            deadline = Instant::now() + STEP_TIMEOUT;
                        } else {
                            refresh_at = Instant::now() + MIN_TOKEN_REFRESH;
                            warn!("no key for the token refresh (code {}); retrying later", r.code);
                        }
                    }
                    Incoming::Text(t) if matches!(pending, Some(Pending::Refresh)) => {
                        let Ok(r) = auth::parse_ll(&t) else { continue };
                        if !r.control.contains("/refreshjwt") { continue; }
                        pending = None;
                        let refreshed = if r.code == 200 { auth::parse_token(&r) } else { Err(anyhow!("code {}", r.code)) };
                        // Never repeat a rejected refresh: it could count as a failed login. The
                        // session stays usable; if the token expires, reconnecting logs in again.
                        token = refreshed
                            .inspect_err(|e| warn!("token refresh failed, not retrying on this connection: {e:#}"))
                            .ok();
                        if let Some(t) = &token {
                            refresh_at = next_refresh(t);
                            debug!("token refreshed");
                        }
                    }
                    _ => {}
                }
            }
            _ = sleep_until(deadline), if pending.is_some() => {
                if matches!(pending, Some(Pending::RefreshKey | Pending::Refresh)) {
                    refresh_at = Instant::now() + MIN_TOKEN_REFRESH;
                    warn!("token refresh timed out; retrying later");
                } else {
                    store.inc_reload_failures();
                    warn!("structure check timed out; retrying next poll");
                }
                pending = None;
            }
            _ = sleep_until(refresh_at), if pending.is_none() && token.is_some() => {
                send(&mut tx, "jdev/sys/getkey").await?;
                pending = Some(Pending::RefreshKey);
                deadline = Instant::now() + STEP_TIMEOUT;
            }
            _ = keepalive.tick() => {
                if last_rx.elapsed() > timings.idle {
                    bail!("no data from the miniserver for {}s", last_rx.elapsed().as_secs());
                }
                send(&mut tx, "keepalive").await?;
            }
            _ = poll.tick() => if pending.is_none() {
                send(&mut tx, "jdev/sps/LoxAPPversion3").await?;
                pending = Some(Pending::Version);
                deadline = Instant::now() + STEP_TIMEOUT;
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::encode;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    const A: &str = "aaaaaaaa-0000-0000-0000000000000001";
    const B: &str = "aaaaaaaa-0000-0000-0000000000000002";
    const C: &str = "aaaaaaaa-0000-0000-0000000000000003";
    const KEY: &str = "4142434445464748494a4b4c4d4e4f50";

    fn structure_json(version: &str, control: &str, uuids: &[(&str, &str)]) -> String {
        let states: Vec<String> = uuids.iter().map(|(n, u)| format!("\"{n}\":\"{u}\"")).collect();
        format!(
            r#"{{"lastModified":"{version}","rooms":{{"r":{{"name":"Kitchen"}}}},"cats":{{}},
               "controls":{{"c":{{"name":"{control}","type":"Test","room":"r","states":{{{}}}}}}}}}"#,
            states.join(",")
        )
    }

    async fn reply_text<S: AsyncRead + AsyncWrite + Unpin>(ws: &mut WebSocketStream<S>, text: String) {
        ws.send(Message::binary(encode::header(0, false, text.len() as u32))).await.unwrap();
        ws.send(Message::text(text)).await.unwrap();
    }

    /// A tiny fake Miniserver speaking just enough of the protocol.
    async fn fake_miniserver(listener: TcpListener, password: &'static str, current: Arc<Mutex<(String, String)>>) {
        let (tcp, _) = listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        serve_fake(ws, password, current).await;
    }

    async fn serve_fake<S: AsyncRead + AsyncWrite + Unpin>(
        mut ws: WebSocketStream<S>,
        password: &str,
        current: Arc<Mutex<(String, String)>>,
    ) {
        let k2 = auth::Key2 { key: hex::decode(KEY).unwrap(), salt: "SALT123".into(), alg: auth::HashAlg::Sha256 };
        while let Some(Ok(msg)) = ws.next().await {
            let Message::Text(cmd) = msg else { continue };
            let cmd = cmd.to_string();
            if cmd.starts_with("jdev/sys/getkey2/") {
                reply_text(&mut ws, format!(
                    r#"{{"LL":{{"control":"dev/sys/getkey2/prom","value":{{"key":"{KEY}","salt":"SALT123","hashAlg":"SHA256"}},"Code":"200"}}}}"#
                )).await;
            } else if let Some(rest) = cmd.strip_prefix("jdev/sys/getjwt/") {
                let ok = rest.split('/').next() == Some(auth::auth_hash("prom", password, &k2).as_str());
                let code = if ok { "200" } else { "401" };
                reply_text(&mut ws, format!(r#"{{"LL":{{"control":"dev/sys/getjwt","value":"{{}}","Code":"{code}"}}}}"#)).await;
            } else if cmd == "data/LoxAPP3.json" {
                let body = current.lock().unwrap().1.clone();
                // As seen on a real Gen 2 Miniserver: two file headers, then the JSON
                // as a text message.
                ws.send(Message::binary(encode::header(1, false, body.len() as u32 + 1000))).await.unwrap();
                ws.send(Message::binary(encode::header(1, false, body.len() as u32))).await.unwrap();
                ws.send(Message::text(body)).await.unwrap();
            } else if cmd == "jdev/sps/enablebinstatusupdate" {
                reply_text(&mut ws, r#"{"LL":{"control":"dev/sps/enablebinstatusupdate","value":"1","Code":"200"}}"#.into()).await;
                let vals = encode::value_table(&[(A, 21.5), (C, 40.0)]);
                ws.send(Message::binary(encode::header(2, false, vals.len() as u32))).await.unwrap();
                ws.send(Message::binary(vals)).await.unwrap();
                let txt = encode::text_table(&[(B, "Door open")]);
                ws.send(Message::binary(encode::header(3, false, txt.len() as u32))).await.unwrap();
                ws.send(Message::binary(txt)).await.unwrap();
            } else if cmd == "jdev/sps/LoxAPPversion3" {
                let v = current.lock().unwrap().0.clone();
                if v.is_empty() {
                    reply_text(&mut ws, r#"{"LL":{"control":"dev/sps/LoxAPPversion3","value":"error","Code":"500"}}"#.into()).await;
                    continue;
                }
                reply_text(&mut ws, format!(r#"{{"LL":{{"control":"dev/sps/LoxAPPversion3","value":"{v}","Code":"200"}}}}"#)).await;
                // Push a change independently of the subscription snapshot.
                let vals = encode::value_table(&[(A, 22.5)]);
                ws.send(Message::binary(encode::header(2, false, vals.len() as u32)))
                    .await
                    .unwrap();
                ws.send(Message::binary(vals)).await.unwrap();
            } else if cmd == "keepalive" {
                ws.send(Message::binary(encode::header(6, false, 0))).await.unwrap();
            }
        }
    }

    fn test_config(port: u16, password: &str) -> Config {
        Config {
            host: "127.0.0.1".into(), port, user: "prom".into(), password: password.into(),
            listen: "127.0.0.1:0".into(), tls_server_name: None, tls_insecure: false, structure_poll_secs: 1,
            timezone: chrono_tz::UTC, client_uuid: "11111111-2222-3333-4444555566667777".into(),
        }
    }

    async fn connect_plain(port: u16) -> WebSocketStream<TcpStream> {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tokio_tungstenite::client_async(format!("ws://127.0.0.1:{port}/ws"), tcp).await.unwrap().0
    }

    const FAST: Timings = Timings {
        keepalive: Duration::from_millis(100),
        poll: Duration::from_millis(100),
        idle: Duration::from_secs(5),
    };

    async fn wait_for(store: &Store, needle: &str) -> String {
        for _ in 0..100 {
            let out = store.render();
            if out.contains(needle) {
                return out;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {needle:?}; last output:\n{}", store.render());
    }

    #[tokio::test]
    async fn end_to_end_values_and_structure_reload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let v1 = structure_json("2024-05-02 10:00:00", "Thermo", &[("temp", A), ("door", B)]);
        let current = Arc::new(Mutex::new(("2024-05-02 10:00:00".to_string(), v1)));
        tokio::spawn(fake_miniserver(listener, "secret", current.clone()));

        let store = Arc::new(Store::new());
        let cfg = test_config(port, "secret");
        let ws = connect_plain(port).await;
        let s2 = store.clone();
        let task = tokio::spawn(async move {
            let mut subscribed_at = None;
            session(ws, &cfg, &s2, FAST, &mut subscribed_at).await
        });

        let out = wait_for(&store, "} 21.5\n").await;
        assert!(out.contains("loxone_connected 1\n"));
        assert!(out.contains(r#"loxone_value_thermo{state="temp",room="Kitchen",category="",type="Test"} 21.5"#));
        assert!(out.contains("loxone_skipped_events_total 1\n"), "uuid C is not in v1:\n{out}");
        assert!(out.contains("loxone_structure_last_modified_timestamp_seconds 1714644000\n"));

        let out = wait_for(&store, "} 22.5\n").await;
        assert!(!out.contains("loxone_text_") && !out.contains("Door open"));
        *current.lock().unwrap() = (
            String::new(),
            structure_json("error", "Invalid", &[("temp", A)]),
        );
        let out = wait_for(&store, "loxone_structure_reload_failures_total 1").await;
        assert!(out.contains("loxone_value_thermo{"));
        *current.lock().unwrap() = ("2024-05-02 11:00:00".into(), "{}".into());
        let retained = wait_for(&store, "loxone_structure_reload_failures_total 2").await;
        assert!(retained.contains("} 22.5\n"));
        assert!(retained.contains("loxone_connected 1"));
        // The Loxone config changes: the poll notices, reloads, and re-subscribes.
        let v2 = structure_json("2024-05-02 11:00:00", "Humidity", &[("hum", C)]);
        *current.lock().unwrap() = ("2024-05-02 11:00:00".to_string(), v2);
        let out = wait_for(&store, "loxone_value_humidity{").await;
        assert!(out.contains("} 40\n"));
        assert!(!out.contains("loxone_value_thermo"), "old series must be dropped:\n{out}");
        assert!(!out.contains("Door open"));

        task.abort();
    }

    #[tokio::test]
    async fn wrong_password_is_an_auth_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let current = Arc::new(Mutex::new((String::new(), "{}".to_string())));
        tokio::spawn(fake_miniserver(listener, "secret", current));

        let store = Store::new();
        let cfg = test_config(port, "wrong");
        let mut subscribed_at = None;
        let err = session(connect_plain(port).await, &cfg, &store, FAST, &mut subscribed_at).await.unwrap_err();
        assert!(err.downcast_ref::<AuthError>().is_some(), "got {err:#}");
        assert!(subscribed_at.is_none());
        assert!(store.render().contains("loxone_connected 0\n"));
    }

    #[tokio::test]
    async fn only_rejected_logins_are_auth_errors() {
        for step in ["getkey2", "getjwt"] {
            for (code, is_auth) in [(401, true), (403, true), (423, true), (477, true), (500, false), (503, false)] {
                let (client, server) = tokio::io::duplex(4096);
                let mut peer = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
                let ws = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
                let (cfg, store, mut subscribed_at) = (test_config(0, "secret"), Store::new(), None);
                let (result, ()) = tokio::join!(session(ws, &cfg, &store, FAST, &mut subscribed_at), async {
                    if step == "getjwt" {
                        peer.next().await.unwrap().unwrap();
                        reply_text(&mut peer, format!(
                            r#"{{"LL":{{"control":"dev/sys/getkey2/prom","value":{{"key":"{KEY}","salt":"S"}},"Code":"200"}}}}"#
                        )).await;
                    }
                    peer.next().await.unwrap().unwrap();
                    reply_text(&mut peer, format!(r#"{{"LL":{{"control":"dev/sys/{step}","value":"","Code":"{code}"}}}}"#)).await;
                });
                let err = result.unwrap_err();
                assert!(format!("{err:#}").contains(&format!("{step} returned code {code}")), "{err:#}");
                assert_eq!(err.downcast_ref::<AuthError>().is_some(), is_auth, "{err:#}");
            }
        }
    }

    #[tokio::test]
    async fn dropped_connection_ends_session_but_keeps_values() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let v1 = structure_json("2024-05-02 10:00:00", "Thermo", &[("temp", A), ("door", B)]);
        let current = Arc::new(Mutex::new(("2024-05-02 10:00:00".to_string(), v1)));
        let server = tokio::spawn(fake_miniserver(listener, "secret", current));

        let store = Arc::new(Store::new());
        let cfg = test_config(port, "secret");
        let ws = connect_plain(port).await;
        let s2 = store.clone();
        let task = tokio::spawn(async move {
            let mut subscribed_at = None;
            session(ws, &cfg, &s2, FAST, &mut subscribed_at).await
        });
        wait_for(&store, "} 21.5\n").await;
        server.abort();
        let res = timeout(Duration::from_secs(5), task).await.expect("session must end").unwrap();
        assert!(res.is_err());
        store.set_connected(false); // done by `run`
        let out = store.render();
        assert!(out.contains("loxone_connected 0\n") && out.contains("} 21.5\n"));
    }

    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test(start_paused = true)]
    async fn lockout_close_codes_are_auth_errors() {
        for (code, is_auth) in [(Some(4003), true), (Some(4006), true), (Some(4007), false), (Some(1000), false), (None, false)] {
            let (client, server) = tokio::io::duplex(4096);
            let mut peer = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
            let ws = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
            let frame = code.map(|c: u16| CloseFrame { code: c.into(), reason: "why (42)".into() });
            let (cfg, store, mut subscribed_at) = (test_config(0, "secret"), Store::new(), None);
            let (result, ()) = tokio::join!(session(ws, &cfg, &store, FAST, &mut subscribed_at), async {
                peer.next().await.unwrap().unwrap();
                peer.close(frame).await.unwrap();
            });
            let err = result.unwrap_err();
            assert_eq!(err.downcast_ref::<AuthError>().is_some(), is_auth, "{code:?}: {err:#}");
            if let Some(code) = code {
                let msg = format!("{err:#}");
                assert!(msg.contains(&code.to_string()) && msg.contains("why (42)"), "{msg}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_write_times_out() {
        let (client, _peer) = tokio::io::duplex(1);
        let (mut tx, _) = WebSocketStream::from_raw_socket(client, Role::Client, None)
            .await
            .split();
        assert!(
            send(&mut tx, "keepalive")
                .await
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn subscription_requires_confirmation_and_preserves_early_events() {
        for code in [None, Some(403), Some(200)] {
            let (client, server) = tokio::io::duplex(4096);
            let mut peer = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
            let (mut tx, stream) = WebSocketStream::from_raw_socket(client, Role::Client, None)
                .await
                .split();
            let mut rx = Rx {
                stream,
                framer: Framer::default(),
            };
            let store = Store::new();
            store.set_structure(
                structure::parse(
                    structure_json("2024-05-02 10:00:00", "Air", &[("temp", A)]).as_bytes(),
                    chrono_tz::UTC,
                )
                .unwrap(),
            );
            let respond = async {
                assert_eq!(
                    peer.next().await.unwrap().unwrap(),
                    Message::text("jdev/sps/enablebinstatusupdate")
                );
                for v in [21.5, 22.0] {
                    peer.send(Message::binary(encode::header(2, false, 24)))
                        .await
                        .unwrap();
                    peer.send(Message::binary(encode::value_table(&[(A, v)])))
                        .await
                        .unwrap();
                }
                assert!(store.render().contains("loxone_connected 0"));
                if let Some(code) = code {
                    reply_text(&mut peer,serde_json::json!({"LL":{"control":"dev/sps/enablebinstatusupdate","Code":code}}).to_string()).await;
                }
            };
            let (result, ()) = tokio::join!(subscribe(&mut rx, &mut tx, &store), respond);
            let ok = code == Some(200);
            assert_eq!(result.is_ok(), ok);
            let out = store.render();
            assert!(out.contains("} 22\n"));
            assert!(out.contains(&format!("loxone_connected {}", u8::from(ok))));
            assert!(out.contains(&format!(
                "loxone_subscription_failures_total {}",
                u8::from(!ok)
            )));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_and_short_connections_share_backoff_until_stable() {
        let mut backoff = INITIAL_BACKOFF;
        for (seconds, base) in [(0, 1), (0, 2), (1, 4), (2, 8), (0, 16), (1, 32), (3, 60), (299, 60), (300, 1), (0, 2)] {
            let start = Instant::now();
            tokio::time::advance(Duration::from_secs(seconds)).await;
            let wait = retry_delay(&mut backoff, start.elapsed(), false);
            let min = Duration::from_secs(base);
            assert!((min..=(min + min / 5).min(Duration::from_secs(60))).contains(&wait));
        }
    }

    #[test]
    fn token_refresh_delay_is_bounded() {
        let delay = |remaining| refresh_delay(&Token { token: "t".into(), valid_until: remaining }, LOXONE_EPOCH).as_secs();
        assert_eq!(delay(-10), 300);
        assert_eq!(delay(60), 300);
        assert_eq!(delay(7200), 3600);
        assert_eq!(delay(28 * 86400), 86400);
    }

    /// Two successful refreshes (the second must use the rotated token), then a rejection,
    /// which must neither end the session nor be retried.
    #[tokio::test(start_paused = true)]
    async fn token_is_refreshed_until_rejected() {
        let (client, server) = tokio::io::duplex(65536);
        let mut peer = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        let ws = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let (cfg, store, mut subscribed_at) = (test_config(0, "secret"), Store::new(), None);
        let day = Duration::from_secs(86400);
        let timings = Timings { keepalive: Duration::from_secs(30), poll: day, idle: Duration::from_secs(120) };
        let ll = |control: &str, value: &str, code: u16| format!(r#"{{"LL":{{"control":"dev/{control}","value":{value},"Code":"{code}"}}}}"#);
        let mut refreshes = 0;
        let respond = async {
            while let Some(Ok(msg)) = peer.next().await {
                let Message::Text(cmd) = msg else { continue };
                let reply = if cmd.starts_with("jdev/sys/getkey2/") {
                    ll("sys/getkey2/prom", &format!(r#"{{"key":"{KEY}","salt":"S","hashAlg":"SHA256"}}"#), 200)
                } else if let Some(rest) = cmd.strip_prefix("jdev/sys/getjwt/") {
                    assert_eq!(rest.split('/').nth(3), Some(cfg.client_uuid.as_str()));
                    ll("sys/getjwt", r#"{"token":"token0","validUntil":0}"#, 200)
                } else if cmd == "data/LoxAPP3.json" {
                    let body = structure_json("v", "Air", &[("temp", A)]);
                    peer.send(Message::binary(encode::header(1, false, body.len() as u32))).await.unwrap();
                    peer.send(Message::text(body)).await.unwrap();
                    continue;
                } else if cmd == "jdev/sps/enablebinstatusupdate" {
                    ll("sps/enablebinstatusupdate", "\"1\"", 200)
                } else if cmd == "jdev/sys/getkey" {
                    ll("sys/getkey", &format!("\"{KEY}\""), 200)
                } else if let Some(rest) = cmd.strip_prefix("jdev/sys/refreshjwt/") {
                    let expected = auth::token_hash(&format!("token{refreshes}"), &hex::decode(KEY).unwrap(), HashAlg::Sha256);
                    assert_eq!(rest, format!("{expected}/prom"));
                    refreshes += 1;
                    let code = if refreshes < 3 { 200 } else { 401 };
                    ll("sys/refreshjwt/x/prom", &format!(r#"{{"token":"token{refreshes}","validUntil":0}}"#), code)
                } else if cmd == "keepalive" {
                    peer.send(Message::binary(encode::header(6, false, 0))).await.unwrap();
                    continue;
                } else {
                    panic!("unexpected command {cmd}");
                };
                reply_text(&mut peer, reply).await;
            }
        };
        tokio::select! {
            r = session(ws, &cfg, &store, timings, &mut subscribed_at) => panic!("session ended: {r:?}"),
            () = respond => panic!("peer ended"),
            () = tokio::time::sleep(day / 2) => {}
        }
        assert_eq!(refreshes, 3);
        assert!(store.render().contains("loxone_connected 1\n"));
    }

    #[test]
    fn authentication_backoff_is_fixed() {
        let mut backoff = INITIAL_BACKOFF;
        for _ in 0..10 {
            assert_eq!(retry_delay(&mut backoff, Duration::ZERO, true), Duration::from_secs(300));
        }
    }

    #[tokio::test]
    async fn reconnects_over_tls_after_restart() {
        use tokio_rustls::{
            TlsAcceptor,
            rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
        };
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let tls = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.into()],
                PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = test_config(listener.local_addr().unwrap().port(), "secret");
        cfg.tls_insecure = true;
        let store = Arc::new(Store::new());
        let task = tokio::spawn(run(Arc::new(cfg), store.clone()));
        let mut earliest_retry = Instant::now();
        for (i, name) in ["Before", "After", "Again"].into_iter().enumerate() {
            let (tcp, _) = timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            assert!(Instant::now() >= earliest_retry, "reconnected too soon after {i} drops");
            let stream = acceptor.accept(tcp).await.unwrap();
            // Tungstenite fixes the callback error type to an HTTP response.
            #[expect(clippy::result_large_err)]
            let ws =
                tokio_tungstenite::accept_hdr_async(stream, |req: &Request, mut resp: Response| {
                    assert_eq!(req.uri().path(), "/ws/rfc6455");
                    assert_eq!(req.headers()["sec-websocket-protocol"], "remotecontrol");
                    resp.headers_mut()
                        .insert("sec-websocket-protocol", "remotecontrol".parse().unwrap());
                    Ok(resp)
                })
                .await
                .unwrap();
            let version = "2024-05-02 10:00:00";
            let current = Arc::new(Mutex::new((
                version.into(),
                structure_json(version, name, &[("temp", A)]),
            )));
            let server = tokio::spawn(serve_fake(ws, "secret", current));
            let out = wait_for(&store, &format!("loxone_value_{}{{", name.to_lowercase())).await;
            assert!(out.contains("loxone_connected 1"));
            earliest_retry = Instant::now() + Duration::from_secs(1 << i);
            server.abort();
            if name == "Before" {
                let out = wait_for(&store, "loxone_reconnects_total 1").await;
                assert!(out.contains("loxone_connected 0") && out.contains("} 21.5\n"));
            }
        }
        task.abort();
    }
}
