use std::{
    cmp::Reverse,
    collections::HashMap,
    env,
    fs::File,
    io::{self, Read},
    mem::size_of,
    net::{IpAddr, SocketAddr},
    path::Path as FsPath,
    str::FromStr,
    sync::{
        Arc, Mutex as StdMutex, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub mod hardening;

use argon2::{Algorithm, Argon2, Params, Version};
use axum::{
    Extension, Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{
        ConnectInfo, DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::channel::Channel;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Mutex, Semaphore},
    time::Duration,
};
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;
use zeroize::Zeroize;

pub use hardening::{InstancePassport, RamOnlyReport};

const NOTE_TTLS: [u64; 2] = [12 * 3600, 24 * 3600];
const NOTE_ALG: &str = "aes-256-gcm";
const NOTE_KEY_BYTES: usize = 32;
const NOTE_NONCE_BYTES: usize = 12;
const NOTE_TAG_BYTES: usize = 16;
const CHALLENGE_BYTES: usize = 24;
const POW_NONCE_BYTES: usize = 8;
/// Memory-hard proof-of-work: one Argon2id evaluation per attempt (docs/pow-spec.md).
const POW_ALG_ARGON2ID: &str = "argon2id-leading-zero-bits";
/// Domain separator mixed into the Argon2id salt so tags are bound to this protocol.
const POW_ARGON2_SALT_DOMAIN: &[u8] = b"secnote-pow-argon2id-v1";
const MAX_POW_BITS: u8 = 12;
const MAX_POW_ROUNDS: u8 = 16;
const POW_ARGON2_TAG_BYTES: usize = 32;
const POW_ARGON2_M_KIB_MIN: u32 = 256;
const POW_ARGON2_M_KIB_MAX: u32 = 65_536;
const POW_ARGON2_T_MAX: u32 = 8;
const POW_VERIFY_CONCURRENCY_MAX: usize = 64;
/// Environment variables that carry a difficulty in leading zero bits.
const POW_BITS_ENV_VARS: [&str; 6] = [
    "POW_BITS_CREATE",
    "POW_BITS",
    "POW_BITS_CREATE_MAX",
    "POW_BITS_MAX",
    "POW_BITS_VIEW",
    "POW_BITS_VIEW_MAX",
];
/// Budget for the client-side file envelope: magic (5) + header length (4) + JSON header.
/// The server never parses the envelope (it is inside the AES-GCM ciphertext); it only
/// reserves this many plaintext bytes for it when file uploads are enabled.
pub const FILE_ENVELOPE_OVERHEAD_BYTES: usize = 16 * 1024;
/// Upper bound for `MAX_FILE_BYTES`.
pub const MAX_FILE_BYTES_LIMIT: usize = 64 * 1024 * 1024;
const BASE_REQUEST_TIMEOUT_SECS: u64 = 10;
const DEFAULT_UPLOAD_TIMEOUT_SECS: u64 = 120;
const UPLOAD_TIMEOUT_SECS_MAX: u64 = 600;
const GENERATED_NID_BYTES: usize = 16;
const GENERATED_NID_B64_LEN: usize = 22;
/// A client needs time to solve a challenge; the official one accepts at most a day.
const MIN_CHALLENGE_TTL_SECS: u64 = 30;
const MAX_CHALLENGE_TTL_SECS: u64 = 86_400;
/// JSON around the blob of a create request, and the whole body of every other request.
const JSON_BODY_OVERHEAD_BYTES: usize = 2048;
/// One client may hold this share of `MAX_CONCURRENT_API_REQUESTS` with unfinished uploads.
const UPLOADS_PER_CLIENT_DIVISOR: usize = 8;
/// Once this table is half full, one client may hold this share of `MAX_ACTIVE_CHALLENGES`,
/// but always enough for a page that creates and reads, and a reload of it.
const CHALLENGES_PER_CLIENT_DIVISOR: usize = 256;
const CHALLENGES_PER_CLIENT_MIN: usize = 4;
/// Once the note store is half full, one client may hold this share of it.
const STORE_PER_CLIENT_DIVISOR: usize = 8;
/// A read note leaves in copies of this size, so a slow reader never holds the whole buffer.
const DELIVERY_CHUNK_BYTES: usize = 16 * 1024;
/// Time to deliver a note: a fixed part plus this minimum rate (the official client needs more).
const DELIVERY_GRACE_SECS: u64 = 60;
const DELIVERY_MIN_BYTES_PER_SEC: u64 = 16 * 1024;
/// Minimum response size buffered for signing; grows with the effective blob limit.
const SIG_BODY_LIMIT_MIN: usize = 512 * 1024;
const MAX_SUPPORTED_BLOB_BYTES: usize = 48 * 1024;
const MIN_SUPPORTED_BLOB_BYTES: usize = ((NOTE_NONCE_BYTES + NOTE_TAG_BYTES + 1) * 4).div_ceil(3);
const MAX_PLAINTEXT_BYTES: usize = 32768;
const SETTINGS_FILE_MAX_BYTES: u64 = 16 * 1024;
const REQUEST_ID_HEADER: &str = "x-secnote-request-id";
const SIGNATURE_V2_HEADER: &str = "x-secnote-sig-v2";
const DEFAULT_MAX_ACTIVE_CHALLENGES: usize = 10_000;
const DEFAULT_MAX_NOTES: usize = 50_000;
const DEFAULT_MAX_TRACKING_ENTRIES: usize = 100_000;

#[derive(Clone, Debug)]
pub struct RateLimits {
    pub init_per_minute: u32,
    pub create_per_minute: u32,
    pub view_per_minute: u32,
}

/// One address (`192.0.2.1`) or a prefix (`10.0.0.0/8`, `fd00::/8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    prefix: u32,
}

impl Network {
    fn contains(&self, ip: IpAddr) -> bool {
        // Shifting by the full width means the prefix 0, which matches everything.
        match (self.address, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b))
                .checked_shr(32 - self.prefix)
                .is_none_or(|rest| rest == 0),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b))
                .checked_shr(128 - self.prefix)
                .is_none_or(|rest| rest == 0),
            _ => false,
        }
    }
}

impl FromStr for Network {
    type Err = ();

    fn from_str(raw: &str) -> Result<Self, ()> {
        let (address, prefix) = match raw.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (raw, None),
        };
        let address: IpAddr = address.parse().map_err(|_| ())?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.parse().map_err(|_| ())?,
            None => width,
        };
        if prefix > width {
            return Err(());
        }
        Ok(Self { address, prefix })
    }
}

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub server_salt: Vec<u8>,
    pub challenge_ttl_secs: u64,
    pub pow_bits_create: u8,
    pub pow_bits_create_max: u8,
    pub pow_bits_view: u8,
    pub pow_bits_view_max: u8,
    /// Distinct Argon2id solutions required per create request.
    pub pow_rounds_create: u8,
    /// Distinct Argon2id solutions required per read request.
    pub pow_rounds_view: u8,
    /// Argon2id memory cost in KiB per evaluation.
    pub pow_argon2_m_kib: u32,
    /// Argon2id passes per evaluation.
    pub pow_argon2_t: u32,
    /// Maximum Argon2id verifications running at once (bounds CPU and RAM: this × m_kib).
    pub pow_verify_concurrency: usize,
    /// Include the signed instance passport (binary hash, hardening flags, uptime) in `/info`.
    pub publish_passport: bool,
    /// Maximum UTF-8 text bytes per note.
    pub max_plaintext_bytes: usize,
    /// Maximum encoded blob for text-only notes (`MAX_BLOB_BYTES`); see
    /// [`AppConfig::effective_max_blob_bytes`] for the limit that is enforced.
    pub max_blob_bytes: usize,
    /// Maximum total size of attached files per note; 0 disables file uploads.
    pub max_file_bytes: usize,
    /// Body read and handler deadline for API requests while file uploads are enabled.
    pub upload_timeout_secs: u64,
    pub max_active_challenges: usize,
    pub max_notes: usize,
    pub max_note_storage_bytes: usize,
    pub max_concurrent_api_requests: usize,
    pub max_tracking_entries: usize,
    /// Reverse proxies whose `X-Forwarded-For` is believed; empty ignores the header.
    pub trusted_proxies: Vec<Network>,
    pub pow_fail_window_secs: u64,
    pub ban_short_secs: u64,
    pub cleanup_interval_secs: u64,
    pub rate_limits: RateLimits,
}

impl AppConfig {
    /// Reads the environment. A value that cannot be honoured is an error, not a default: a
    /// typo in a limit must not start a server that runs without it.
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(|name| env::var_os(name).map(|value| value.to_string_lossy().into_owned()))
    }

    fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        check_pow_env(&get)?;
        let get = &get;
        // Difficulty counts Argon2id evaluations (a 4 MiB evaluation takes ~15 ms in a desktop
        // browser, ~60 ms on a phone-class CPU), so the defaults are a few bits; see
        // docs/pow-spec.md for the calibration.
        let pow_bits_create =
            setting(get, "POW_BITS_CREATE", setting(get, "POW_BITS", 4)?)?.clamp(1, MAX_POW_BITS);
        let pow_bits_create_max =
            setting(get, "POW_BITS_CREATE_MAX", setting(get, "POW_BITS_MAX", 7)?)?
                .clamp(pow_bits_create, MAX_POW_BITS);
        let pow_bits_view = setting(get, "POW_BITS_VIEW", 3)?.clamp(1, MAX_POW_BITS);
        let pow_bits_view_max =
            setting(get, "POW_BITS_VIEW_MAX", 5)?.clamp(pow_bits_view, MAX_POW_BITS);
        let default_verify_concurrency = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);

        Ok(Self {
            server_salt: random_bytes(32),
            challenge_ttl_secs: setting(get, "CHALLENGE_TTL_SECS", 150)?
                .clamp(MIN_CHALLENGE_TTL_SECS, MAX_CHALLENGE_TTL_SECS),
            pow_bits_create,
            pow_bits_create_max,
            pow_bits_view,
            pow_bits_view_max,
            pow_rounds_create: setting(get, "POW_ROUNDS_CREATE", 4)?.clamp(1, MAX_POW_ROUNDS),
            pow_rounds_view: setting(get, "POW_ROUNDS_VIEW", 2)?.clamp(1, MAX_POW_ROUNDS),
            pow_argon2_m_kib: setting(get, "POW_ARGON2_M_KIB", 4096)?
                .clamp(POW_ARGON2_M_KIB_MIN, POW_ARGON2_M_KIB_MAX),
            pow_argon2_t: setting(get, "POW_ARGON2_T", 1)?.clamp(1, POW_ARGON2_T_MAX),
            pow_verify_concurrency: setting(
                get,
                "POW_VERIFY_CONCURRENCY",
                default_verify_concurrency,
            )?
            .clamp(1, POW_VERIFY_CONCURRENCY_MAX),
            publish_passport: switch(get, "PUBLISH_PASSPORT", true)?,
            max_plaintext_bytes: setting(get, "MAX_PLAINTEXT_BYTES", MAX_PLAINTEXT_BYTES)?
                .clamp(1, MAX_PLAINTEXT_BYTES),
            max_blob_bytes: setting(get, "MAX_BLOB_BYTES", MAX_SUPPORTED_BLOB_BYTES)?
                .clamp(MIN_SUPPORTED_BLOB_BYTES, MAX_SUPPORTED_BLOB_BYTES),
            max_file_bytes: setting(get, "MAX_FILE_BYTES", 0)?.min(MAX_FILE_BYTES_LIMIT),
            upload_timeout_secs: setting(get, "UPLOAD_TIMEOUT_SECS", DEFAULT_UPLOAD_TIMEOUT_SECS)?
                .clamp(BASE_REQUEST_TIMEOUT_SECS, UPLOAD_TIMEOUT_SECS_MAX),
            max_active_challenges: setting(
                get,
                "MAX_ACTIVE_CHALLENGES",
                DEFAULT_MAX_ACTIVE_CHALLENGES,
            )?,
            max_notes: setting(get, "MAX_NOTES", DEFAULT_MAX_NOTES)?,
            max_note_storage_bytes: setting(get, "MAX_NOTE_STORAGE_BYTES", 64 * 1024 * 1024)?,
            max_concurrent_api_requests: setting(get, "MAX_CONCURRENT_API_REQUESTS", 64)?
                .clamp(1, 1024),
            max_tracking_entries: setting(
                get,
                "MAX_TRACKING_ENTRIES",
                DEFAULT_MAX_TRACKING_ENTRIES,
            )?,
            trusted_proxies: get("TRUSTED_PROXIES")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|network| !network.is_empty())
                .map(|network| {
                    network.parse().map_err(|()| {
                        format!("TRUSTED_PROXIES: {network} is not an IP address or prefix")
                    })
                })
                .collect::<Result<_, _>>()?,
            pow_fail_window_secs: setting(get, "POW_FAIL_WINDOW_SECS", 600)?,
            ban_short_secs: setting(get, "BAN_SHORT_SECS", 300)?,
            cleanup_interval_secs: setting(get, "CLEANUP_INTERVAL_SECS", 30)?,
            rate_limits: RateLimits {
                init_per_minute: setting(get, "RATE_INIT_PER_MIN", 30)?,
                create_per_minute: setting(get, "RATE_CREATE_PER_MIN", 30)?,
                view_per_minute: setting(get, "RATE_VIEW_PER_MIN", 60)?,
            },
        })
    }

    /// Largest plaintext (inside the AES-GCM blob) a note may carry. With file uploads enabled
    /// this covers the text limit, the client-side file envelope and the file budget.
    pub fn effective_max_plaintext_bytes(&self) -> usize {
        if self.max_file_bytes == 0 {
            self.max_plaintext_bytes
        } else {
            self.max_plaintext_bytes
                .saturating_add(FILE_ENVELOPE_OVERHEAD_BYTES)
                .saturating_add(self.max_file_bytes)
        }
    }

    /// Largest base64url blob accepted and advertised as `limits.max_blob_bytes`.
    pub fn effective_max_blob_bytes(&self) -> usize {
        if self.max_file_bytes == 0 {
            self.max_blob_bytes
        } else {
            b64url_no_pad_len(
                NOTE_NONCE_BYTES + NOTE_TAG_BYTES + self.effective_max_plaintext_bytes(),
            )
            .max(self.max_blob_bytes)
        }
    }

    /// Request body limit for API calls: the largest blob plus JSON framing.
    fn max_request_body_bytes(&self) -> usize {
        self.effective_max_blob_bytes()
            .saturating_add(JSON_BODY_OVERHEAD_BYTES)
            .max(JSON_BODY_OVERHEAD_BYTES)
    }

    /// Largest response buffered for signing (a read returns the whole blob).
    fn signed_response_limit(&self) -> usize {
        self.max_request_body_bytes().max(SIG_BODY_LIMIT_MIN)
    }

    /// Deadline for reading a request body and for running the handler.
    fn request_timeout(&self) -> Duration {
        if self.max_file_bytes == 0 {
            Duration::from_secs(BASE_REQUEST_TIMEOUT_SECS)
        } else {
            Duration::from_secs(self.upload_timeout_secs.max(BASE_REQUEST_TIMEOUT_SECS))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigOverrides {
    pow_bits_create: Option<u8>,
    pow_bits_create_max: Option<u8>,
    pow_bits_view: Option<u8>,
    pow_bits_view_max: Option<u8>,
    pow_rounds_create: Option<u8>,
    pow_rounds_view: Option<u8>,
    pow_argon2_m_kib: Option<u32>,
    pow_argon2_t: Option<u32>,
    max_plaintext_bytes: Option<usize>,
    max_blob_bytes: Option<usize>,
    max_file_bytes: Option<usize>,
    max_note_storage_bytes: Option<usize>,
}

impl ConfigOverrides {
    fn apply(self, baseline: &AppConfig) -> io::Result<AppConfig> {
        let mut config = baseline.clone();
        // Check every supplied value before publishing a new configuration.
        macro_rules! apply {
            ($field:ident, $range:expr) => {
                if let Some(value) = self.$field {
                    if !($range).contains(&value) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            concat!(stringify!($field), " is out of range"),
                        ));
                    }
                    config.$field = value;
                }
            };
        }
        apply!(pow_bits_create, 1..=MAX_POW_BITS);
        apply!(pow_bits_create_max, config.pow_bits_create..=MAX_POW_BITS);
        apply!(pow_bits_view, 1..=MAX_POW_BITS);
        apply!(pow_bits_view_max, config.pow_bits_view..=MAX_POW_BITS);
        apply!(pow_rounds_create, 1..=MAX_POW_ROUNDS);
        apply!(pow_rounds_view, 1..=MAX_POW_ROUNDS);
        apply!(
            pow_argon2_m_kib,
            POW_ARGON2_M_KIB_MIN..=POW_ARGON2_M_KIB_MAX
        );
        apply!(pow_argon2_t, 1..=POW_ARGON2_T_MAX);
        apply!(max_plaintext_bytes, 1..=MAX_PLAINTEXT_BYTES);
        apply!(
            max_blob_bytes,
            MIN_SUPPORTED_BLOB_BYTES..=MAX_SUPPORTED_BLOB_BYTES
        );
        apply!(max_file_bytes, 0..=MAX_FILE_BYTES_LIMIT);
        config.max_note_storage_bytes = self
            .max_note_storage_bytes
            .unwrap_or(baseline.max_note_storage_bytes);

        if config.pow_bits_create > config.pow_bits_create_max
            || config.pow_bits_view > config.pow_bits_view_max
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PoW base difficulty exceeds its maximum",
            ));
        }
        Ok(config)
    }
}

/// Rejects proof-of-work settings this build cannot honour instead of silently clamping them:
/// the SHA-256 scheme is gone (no fallback), and SHA-256 sized difficulties such as 17 bits
/// would mean 2^17 Argon2id evaluations, i.e. hours per note in a browser.
fn check_pow_env(get: impl Fn(&str) -> Option<String>) -> Result<(), String> {
    if let Some(alg) = get("POW_ALG") {
        let alg = alg.trim();
        if !alg.is_empty() && !alg.eq_ignore_ascii_case("argon2id") {
            return Err(format!(
                "POW_ALG={alg} is not supported: only argon2id proof-of-work exists \
                 (the SHA-256 scheme was removed); unset POW_ALG or set it to argon2id. \
                 See docs/pow-spec.md"
            ));
        }
    }
    for name in POW_BITS_ENV_VARS {
        let Some(raw) = get(name) else { continue };
        if let Ok(bits) = raw.trim().parse::<u64>()
            && bits > u64::from(MAX_POW_BITS)
        {
            return Err(format!(
                "{name}={bits} exceeds {MAX_POW_BITS}: difficulty now counts Argon2id \
                 evaluations, not SHA-256 hashes (defaults: create 4..7, view 3..5). \
                 See docs/pow-spec.md"
            ));
        }
    }
    Ok(())
}

fn b64url_no_pad_len(raw_bytes: usize) -> usize {
    raw_bytes.saturating_mul(4).div_ceil(3)
}

/// An unset or empty variable means the default; anything else has to parse.
fn setting<T: FromStr>(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
    default: T,
) -> Result<T, String> {
    let value = get(name).unwrap_or_default();
    match value.trim() {
        "" => Ok(default),
        value => value
            .parse()
            .map_err(|_| format!("{name}={value} is not a valid whole number")),
    }
}

fn switch(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
    default: bool,
) -> Result<bool, String> {
    let value = get(name).unwrap_or_default();
    match value.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default),
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        value => Err(format!("{name}={value} is neither on (1) nor off (0)")),
    }
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<StateInner>,
}

struct StateInner {
    config: Arc<AppConfig>,
    active_config: RwLock<Arc<AppConfig>>,
    signing_key: Option<SigningKey>,
    passport: InstancePassport,
    challenges: Mutex<HashMap<String, ChallengeEntry>>,
    notes: Mutex<NoteStore>,
    largest_accepted_blob: AtomicUsize,
    api_permits: Semaphore,
    /// Unfinished create requests per client key.
    uploads: StdMutex<HashMap<String, usize>>,
    /// Ciphertext that left the store and is not yet handed to the connection.
    delivering_bytes: Arc<AtomicUsize>,
    pow_verify_permits: Arc<Semaphore>,
    abuse: Mutex<HashMap<String, AbuseEntry>>,
    rate_windows: Mutex<HashMap<String, RateEntry>>,
}

/// Everything a client needs to solve, and the server needs to verify, one challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PowSpec {
    bits: u8,
    rounds: u8,
    m_kib: u32,
    t_cost: u32,
}

impl PowSpec {
    fn nonce_bytes(&self) -> usize {
        POW_NONCE_BYTES * usize::from(self.rounds)
    }
}

#[derive(Clone, Copy)]
struct StatSnapshot {
    notes: usize,
    estimated_bytes: usize,
}

#[derive(Clone)]
struct ChallengeEntry {
    client_key: String,
    scope: PowScope,
    challenge_bytes: Vec<u8>,
    spec: PowSpec,
    expires_at: u64,
}

impl ChallengeEntry {
    /// A request that arrived before expiry may still be uploading.
    fn is_needed(&self, config: &AppConfig, now: u64) -> bool {
        self.expires_at
            .saturating_add(self.scope.body_grace_secs(config))
            > now
    }
}

/// The oldest challenge of the client that holds the most.
fn challenge_to_drop(challenges: &HashMap<String, ChallengeEntry>) -> Option<String> {
    let mut held: HashMap<&str, usize> = HashMap::new();
    for entry in challenges.values() {
        *held.entry(&entry.client_key).or_default() += 1;
    }
    challenges
        .iter()
        .max_by_key(|(_, c)| (held[c.client_key.as_str()], Reverse(c.expires_at)))
        .map(|(challenge, _)| challenge.clone())
}

/// Stored ciphertext. Overwritten with zeros when it leaves the store (read, expiry,
/// eviction) so freed heap pages do not keep note contents around. Defense in depth only:
/// transient copies in request/response buffers are not covered (docs/ram-only.md).
#[derive(Clone)]
struct NoteEntry {
    blob: String,
    view_token_hash: [u8; 32],
    expires_at: u64,
}

impl Zeroize for NoteEntry {
    fn zeroize(&mut self) {
        self.blob.zeroize();
        self.view_token_hash.zeroize();
    }
}

impl Drop for NoteEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Response field that zeroizes its String after serialization.
struct SecretString(String);

impl Serialize for SecretString {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Default)]
struct NoteStore {
    entries: HashMap<String, NoteEntry>,
    blob_bytes: usize,
    clients: HashMap<String, StoredShare>,
}

/// How much a client stored lately. Not linked to its notes: it fades at a steady rate, for a
/// few short notes within seconds and for the most that is counted, half the store, within a day.
struct StoredShare {
    bytes: usize,
    counted_at: u64,
}

impl StoredShare {
    fn fade_per_sec(store_limit: usize) -> usize {
        // An hour less than a day, so the regular cleanup has removed it by then as well.
        (store_limit / 2).div_ceil(23 * 3600).max(1)
    }

    fn left(&self, store_limit: usize, now: u64) -> usize {
        let faded = (now.saturating_sub(self.counted_at) as usize)
            .saturating_mul(Self::fade_per_sec(store_limit));
        // The limit may have been lowered since.
        self.bytes.min(store_limit / 2).saturating_sub(faded)
    }
}

impl NoteStore {
    /// Charges a note about to be stored to its client. From half full on, a client above its
    /// share is refused, with the seconds to wait, so one address cannot fill the store.
    fn charge_client(
        &mut self,
        client_key: &str,
        blob_bytes: usize,
        used_bytes: usize,
        config: &AppConfig,
        now: u64,
    ) -> Result<(), u64> {
        let limit = config.max_note_storage_bytes;
        // A note takes at least its part of MAX_NOTES, so one figure covers both limits.
        let per_note = limit / config.max_notes.max(1);
        let used = used_bytes.max(self.entries.len() * per_note);
        let cost = blob_bytes.max(per_note);
        let held = self
            .clients
            .get(client_key)
            .map_or(0, |share| share.left(limit, now))
            .min(used);
        let share = limit / STORE_PER_CLIENT_DIVISOR;
        let half_full =
            used_bytes + blob_bytes > limit / 2 || (self.entries.len() + 1) * 2 > config.max_notes;
        if half_full && held > 0 && held + cost > share {
            let excess = held - share.saturating_sub(cost);
            return Err(excess.div_ceil(StoredShare::fade_per_sec(limit)).max(1) as u64);
        }
        if self.clients.len() < config.max_tracking_entries || self.clients.contains_key(client_key)
        {
            self.clients.insert(
                client_key.to_owned(),
                StoredShare {
                    bytes: held + cost,
                    counted_at: now,
                },
            );
        }
        Ok(())
    }

    fn remove(&mut self, nid: &str) -> Option<NoteEntry> {
        let note = self.entries.remove(nid)?;
        self.blob_bytes -= note.blob.len();
        Some(note)
    }

    fn remove_expired(&mut self, now: u64) {
        self.entries.retain(|_, note| {
            if note.expires_at <= now {
                self.blob_bytes -= note.blob.len();
                false
            } else {
                true
            }
        });
    }
}

#[derive(Clone, Default)]
struct AbuseEntry {
    fail_count: u32,
    window_start: u64,
    banned_until: u64,
}

#[derive(Clone, Default)]
struct RateEntry {
    window_start: u64,
    count: u32,
}

impl AppState {
    pub fn new(config: AppConfig) -> Self {
        Self::with_signing_key(config, None)
    }

    pub fn with_signing_key(config: AppConfig, signing_key: Option<SigningKey>) -> Self {
        Self::with_passport(config, signing_key, InstancePassport::unknown())
    }

    pub fn with_passport(
        config: AppConfig,
        signing_key: Option<SigningKey>,
        passport: InstancePassport,
    ) -> Self {
        let config = Arc::new(config);
        Self {
            inner: Arc::new(StateInner {
                api_permits: Semaphore::new(config.max_concurrent_api_requests),
                uploads: StdMutex::new(HashMap::new()),
                delivering_bytes: Arc::new(AtomicUsize::new(0)),
                pow_verify_permits: Arc::new(Semaphore::new(config.pow_verify_concurrency.max(1))),
                active_config: RwLock::new(Arc::clone(&config)),
                config,
                signing_key,
                passport,
                challenges: Mutex::new(HashMap::new()),
                notes: Mutex::new(NoteStore::default()),
                largest_accepted_blob: AtomicUsize::new(0),
                abuse: Mutex::new(HashMap::new()),
                rate_windows: Mutex::new(HashMap::new()),
            }),
        }
    }

    fn config(&self) -> &AppConfig {
        &self.inner.config
    }

    /// The configuration this state was built with.
    pub fn app_config(&self) -> &AppConfig {
        &self.inner.config
    }

    pub fn active_config(&self) -> Arc<AppConfig> {
        Arc::clone(&self.inner.active_config.read().unwrap())
    }

    /// Validate the whole file before replacing the settings used by new API requests.
    pub fn reload_settings(&self, path: &FsPath) -> io::Result<()> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(SETTINGS_FILE_MAX_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > SETTINGS_FILE_MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "settings file exceeds 16 KiB",
            ));
        }
        let overrides: ConfigOverrides = serde_json::from_slice(&bytes)?;
        let config = overrides.apply(self.app_config())?;
        *self.inner.active_config.write().unwrap() = Arc::new(config);
        Ok(())
    }

    pub fn pubkey_b64(&self) -> Option<String> {
        self.inner
            .signing_key
            .as_ref()
            .map(|k| URL_SAFE_NO_PAD.encode(k.verifying_key().to_bytes()))
    }

    /// Bytes charged to `MAX_NOTE_STORAGE_BYTES`: stored notes and notes still being delivered.
    fn used_note_bytes(&self, notes: &NoteStore) -> usize {
        notes.blob_bytes + self.inner.delivering_bytes.load(Ordering::Relaxed)
    }

    async fn cleanup_expired(&self, now: u64) {
        {
            let mut challenges = self.inner.challenges.lock().await;
            let config = self.active_config();
            challenges.retain(|_, c| c.is_needed(&config, now));
        }

        {
            let mut notes = self.inner.notes.lock().await;
            notes.remove_expired(now);
            let limit = self.active_config().max_note_storage_bytes;
            notes.clients.retain(|_, share| share.left(limit, now) > 0);
        }

        {
            let mut abuse = self.inner.abuse.lock().await;
            let window = self.config().pow_fail_window_secs;
            abuse.retain(|_, entry| {
                entry.banned_until > now || now.saturating_sub(entry.window_start) <= window
            });
        }

        {
            let mut rate_windows = self.inner.rate_windows.lock().await;
            rate_windows.retain(|_, entry| now.saturating_sub(entry.window_start) <= 120);
        }
    }

    async fn stat_snapshot(&self) -> StatSnapshot {
        let notes_guard = self.inner.notes.lock().await;
        let notes_count = notes_guard.entries.len();
        let notes_bytes = self.used_note_bytes(&notes_guard)
            + notes_count
                * (size_of::<String>() + GENERATED_NID_B64_LEN + size_of::<NoteEntry>() + 32)
            + notes_guard.clients.len()
                * (size_of::<String>() + 43 + size_of::<StoredShare>() + 24);
        drop(notes_guard);

        let challenges_guard = self.inner.challenges.lock().await;
        let challenges_bytes = challenges_guard.len()
            * (size_of::<String>() + 32 + size_of::<ChallengeEntry>() + 43 + CHALLENGE_BYTES + 32);
        drop(challenges_guard);

        let abuse_guard = self.inner.abuse.lock().await;
        let abuse_bytes =
            abuse_guard.len() * (size_of::<String>() + 43 + size_of::<AbuseEntry>() + 24);
        drop(abuse_guard);

        let rates_guard = self.inner.rate_windows.lock().await;
        let rates_bytes =
            rates_guard.len() * (size_of::<String>() + 50 + size_of::<RateEntry>() + 24);

        StatSnapshot {
            notes: notes_count,
            estimated_bytes: notes_bytes + challenges_bytes + abuse_bytes + rates_bytes,
        }
    }
}

/// The caller as the signing middleware saw it, before the body was read.
#[derive(Clone)]
struct Client {
    key: String,
    /// Challenge expiry is judged by this time, so a slow upload does not outlive its proof.
    request_received_at: u64,
}

/// Counts one unfinished create request of a client until it is dropped.
struct UploadSlot {
    state: AppState,
    client_key: String,
}

impl UploadSlot {
    fn acquire(state: &AppState, client_key: &str) -> Result<Self, ApiError> {
        let requests = state.config().max_concurrent_api_requests;
        let limit = match state.config().rate_limits.create_per_minute {
            0 => usize::MAX, // the operator cannot tell clients apart
            _ => (requests / UPLOADS_PER_CLIENT_DIVISOR).max(1),
        };
        let mut uploads = state.inner.uploads.lock().unwrap();
        if uploads.get(client_key).is_some_and(|open| *open >= limit) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many unfinished uploads",
            )
            .with_retry_after(5));
        }
        // A quarter stays free for other requests, so notes stay readable. (A single permit is shared.)
        let all: usize = uploads.values().sum();
        if all >= (requests * 3 / 4).max(1) {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_busy",
                "too many unfinished uploads",
            )
            .with_retry_after(5));
        }
        *uploads.entry(client_key.to_owned()).or_default() += 1;
        Ok(Self {
            state: state.clone(),
            client_key: client_key.to_owned(),
        })
    }
}

impl Drop for UploadSlot {
    fn drop(&mut self) {
        let mut uploads = self.state.inner.uploads.lock().unwrap();
        if let Some(open) = uploads.get_mut(&self.client_key) {
            *open -= 1;
            if *open == 0 {
                uploads.remove(&self.client_key);
            }
        }
    }
}

/// Keeps a read note charged to the storage budget until its response is handed over.
struct Delivery {
    delivering_bytes: Arc<AtomicUsize>,
    blob_bytes: usize,
}

impl Delivery {
    fn new(state: &AppState, blob_bytes: usize) -> Self {
        let delivering_bytes = Arc::clone(&state.inner.delivering_bytes);
        delivering_bytes.fetch_add(blob_bytes, Ordering::Relaxed);
        Self {
            delivering_bytes,
            blob_bytes,
        }
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.delivering_bytes
            .fetch_sub(self.blob_bytes, Ordering::Relaxed);
    }
}

/// Sends a read note piece by piece and gives up at the deadline. hyper has no write timeout
/// and does not poll a body while the peer reads nothing, so the clock runs in its own task.
fn deliver(body: Bytes, delivery: Arc<Delivery>, deadline: Duration) -> Body {
    let (mut sender, channel) = Channel::<Bytes, io::Error>::new(1);
    tokio::spawn(async move {
        let sent = tokio::time::timeout(deadline, async {
            for chunk in body.chunks(DELIVERY_CHUNK_BYTES) {
                if sender
                    .send_data(Bytes::copy_from_slice(chunk))
                    .await
                    .is_err()
                {
                    return; // the connection is gone
                }
            }
            // `Channel` can miss a frame queued while its sender goes away. This one is accepted
            // only once the last piece was taken, and it is the only one that can get lost.
            let _ = sender.send_data(Bytes::new()).await;
        })
        .await;
        drop(body);
        drop(delivery);
        if sent.is_err() {
            sender.abort(io::ErrorKind::TimedOut.into());
        }
    });
    Body::new(channel)
}

#[derive(Clone, Copy)]
enum Endpoint {
    Init,
    Create,
    View,
}

impl Endpoint {
    fn as_str(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Create => "create",
            Self::View => "view",
        }
    }
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    retry_after_secs: Option<u64>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            retry_after_secs: None,
        }
    }

    fn with_retry_after(mut self, retry_after_secs: u64) -> Self {
        self.retry_after_secs = Some(retry_after_secs.max(1));
        self
    }
}

/// axum answers extractor failures in plain text; the API promises its JSON envelope.
impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        Self::new(
            rejection.status(),
            "invalid_request",
            "request body must be JSON with the documented fields",
        )
    }
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: &'static str,
}

#[derive(Serialize)]
struct ErrorEnvelope {
    ok: bool,
    error: ErrorBody,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(ErrorEnvelope {
                ok: false,
                error: ErrorBody {
                    code: self.code,
                    message: self.message,
                },
            }),
        )
            .into_response();

        if let Some(retry_after) = self.retry_after_secs
            && let Ok(value) = HeaderValue::from_str(&retry_after.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }

        response
    }
}

#[derive(Serialize)]
struct PowResponse {
    scope: &'static str,
    alg: &'static str,
    bits: u8,
    rounds: u8,
    params: PowArgon2Params,
    expires_at: u64,
    challenge: String,
}

#[derive(Serialize, Clone, Copy)]
struct PowArgon2Params {
    m_kib: u32,
    t: u32,
    p: u32,
    tag_bytes: usize,
    nonce_bytes: usize,
}

impl PowResponse {
    fn new(scope: PowScope, spec: PowSpec, expires_at: u64, challenge: String) -> Self {
        Self {
            scope: scope.as_str(),
            alg: POW_ALG_ARGON2ID,
            bits: spec.bits,
            rounds: spec.rounds,
            params: PowArgon2Params {
                m_kib: spec.m_kib,
                t: spec.t_cost,
                p: 1,
                tag_bytes: POW_ARGON2_TAG_BYTES,
                nonce_bytes: POW_NONCE_BYTES,
            },
            expires_at,
            challenge,
        }
    }
}

#[derive(Serialize)]
struct LimitsResponse {
    /// UTF-8 text limit per note.
    max_plaintext_bytes: usize,
    /// Upload limit for create, or read limit including older notes for view.
    max_blob_bytes: usize,
    /// Total attached file bytes per note; 0 means uploads are disabled.
    max_file_bytes: usize,
    ttls: [u64; 2],
}

#[derive(Serialize)]
struct EncryptionResponse {
    alg: &'static str,
    key_bytes: usize,
    nonce_bytes: usize,
    tag_bytes: usize,
}

#[derive(Serialize)]
struct InitResponse {
    ok: bool,
    server_time: u64,
    pow: PowResponse,
    encryption: EncryptionResponse,
    limits: LimitsResponse,
}

#[derive(Deserialize)]
struct CreateNoteRequest {
    alg: String,
    challenge: String,
    nonce: String,
    ttl: u64,
    blob: String,
    view_token: String,
}

#[derive(Serialize)]
struct CreateNoteResponse {
    ok: bool,
    nid: String,
    expires_at: u64,
}

#[derive(Deserialize, Default)]
struct ViewNoteRequest {
    challenge: String,
    nonce: String,
    view_token: String,
}

#[derive(Serialize)]
struct ViewNoteResponse {
    ok: bool,
    blob: SecretString,
    deleted: bool,
}

#[derive(Serialize)]
struct InfoResponse {
    ok: bool,
    notes: usize,
    ram_usage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pubkey: Option<String>,
    max_plaintext_bytes: usize,
    max_blob_bytes: usize,
    /// Total attached file bytes per note; 0 means uploads are disabled.
    max_file_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    passport: Option<PassportResponse>,
}

/// The instance passport as published through the signed `/info` response. Self-reported by
/// this process; see docs/ram-only.md for what it does and does not prove.
#[derive(Serialize)]
struct PassportResponse {
    version: &'static str,
    started_at: u64,
    uptime_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    binary_sha256: Option<String>,
    ram_only: RamOnlyReport,
}

impl PassportResponse {
    fn from_passport(passport: &InstancePassport) -> Self {
        Self {
            version: passport.version,
            started_at: passport.started_at,
            uptime_secs: passport.uptime_secs(),
            binary_sha256: passport.binary_sha256.clone(),
            ram_only: passport.ram_only.clone(),
        }
    }
}

#[derive(Deserialize, Default)]
struct InitQuery {
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PowScope {
    Create,
    View,
}

impl PowScope {
    fn from_query(scope: Option<&str>) -> Result<Self, ApiError> {
        match scope.unwrap_or("create") {
            "create" => Ok(Self::Create),
            "view" => Ok(Self::View),
            _ => Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                "scope must be create or view",
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::View => "view",
        }
    }

    /// How long a request body may take to arrive after its headers. File uploads can be switched on
    /// and off while one is arriving, so a create request always counts with the longer deadline.
    fn body_grace_secs(self, config: &AppConfig) -> u64 {
        match self {
            Self::Create => config.upload_timeout_secs.max(BASE_REQUEST_TIMEOUT_SECS),
            Self::View => BASE_REQUEST_TIMEOUT_SECS,
        }
    }
}

async fn sign_response_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let p = req.uri().path();
    if p != "/info" && !p.starts_with("/api/v1/") {
        return next.run(req).await;
    }

    let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied() else {
        return ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "client address unavailable",
        )
        .into_response();
    };
    let client = Client {
        key: client_key_from_ip(
            state.config(),
            client_ip(&state.config().trusted_proxies, peer.ip(), req.headers()),
        ),
        request_received_at: now_ts(),
    };
    let request_id = match req.headers().get(REQUEST_ID_HEADER) {
        None => String::new(), // Legacy clients may omit the freshness nonce.
        Some(value) => match value.to_str().ok().filter(|id| {
            id.len() == GENERATED_NID_B64_LEN
                && URL_SAFE_NO_PAD.decode(id).is_ok_and(|v| v.len() == 16)
        }) {
            Some(value) => value.to_owned(),
            None => {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request_id",
                    "invalid request id",
                )
                .into_response();
            }
        },
    };
    let method = req.method().to_string();
    let target = req
        .uri()
        .path_and_query()
        .map(|v| v.as_str())
        .unwrap_or("/")
        .to_owned();
    let (mut parts, body) = req.into_parts();
    let config = state.active_config();
    let deadline = config.request_timeout();
    let server_busy = || {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_busy",
            "too many active requests",
        )
        .with_retry_after(5)
        .into_response()
    };
    // Only a create body is large enough to need a permit while it arrives. Everything else is
    // read first, so requests that never finish cannot occupy the permits of other clients.
    let is_create = parts.method == Method::POST && parts.uri.path() == "/api/v1/notes";
    let (body_limit, body_deadline, upload) = if is_create {
        let slot = match UploadSlot::acquire(&state, &client.key) {
            Ok(slot) => slot,
            Err(refused) => return refused.into_response(),
        };
        let Ok(permit) = state.inner.api_permits.try_acquire() else {
            return server_busy();
        };
        (
            config.max_request_body_bytes(),
            deadline,
            Some((permit, slot)),
        )
    } else {
        (
            JSON_BODY_OVERHEAD_BYTES,
            Duration::from_secs(BASE_REQUEST_TIMEOUT_SECS),
            None,
        )
    };
    parts.extensions.insert(Arc::clone(&config));
    parts.extensions.insert(client);
    let request_bytes = match tokio::time::timeout(body_deadline, to_bytes(body, body_limit)).await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "request body is too large or unreadable",
            )
            .into_response();
        }
        Err(_) => {
            return ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
                "request timed out",
            )
            .into_response();
        }
    };
    let request_hash = URL_SAFE_NO_PAD.encode(sha256_bytes(&request_bytes));
    let request = Request::from_parts(parts, Body::from(request_bytes));
    // Both are held until the response is signed: signing buffers it once more.
    let (permit, _slot) = match upload {
        Some((permit, slot)) => (Ok(permit), Some(slot)),
        None => (state.inner.api_permits.try_acquire(), None),
    };
    let response = if permit.is_err() {
        server_busy()
    } else {
        match tokio::time::timeout(deadline, next.run(request)).await {
            Ok(response) => response,
            Err(_) => ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
                "request timed out",
            )
            .into_response(),
        }
    };

    let (mut parts, body) = response.into_parts();
    let delivery = parts.extensions.remove::<Arc<Delivery>>();
    // A stored note may have been accepted under a larger upload budget.
    let response_limit = delivery
        .as_ref()
        .map_or(0, |note| note.blob_bytes + JSON_BODY_OVERHEAD_BYTES)
        .max(config.signed_response_limit());
    let (mut parts, bytes) = match to_bytes(body, response_limit).await {
        Ok(bytes) => (parts, bytes),
        Err(_) => {
            let error = ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "response_error",
                "response unavailable",
            )
            .into_response();
            let (parts, body) = error.into_parts();
            (
                parts,
                to_bytes(body, response_limit)
                    .await
                    .expect("fixed error body fits signing limit"),
            )
        }
    };

    if let Some(signing_key) = &state.inner.signing_key {
        let sig = signing_key.sign(&bytes);
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        if let Ok(val) = HeaderValue::from_str(&sig_b64) {
            parts
                .headers
                .insert(header::HeaderName::from_static("x-secnote-sig"), val);
        }

        let message = response_signature_message(
            &method,
            &target,
            &request_id,
            &request_hash,
            parts.status,
            &bytes,
        );
        let signature = URL_SAFE_NO_PAD.encode(signing_key.sign(&message).to_bytes());
        parts.headers.insert(
            header::HeaderName::from_static(SIGNATURE_V2_HEADER),
            HeaderValue::from_str(&signature).expect("base64url signature is a valid header"),
        );
    }

    let Some(delivery) = delivery else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    parts
        .headers
        .insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
    let deadline =
        Duration::from_secs(DELIVERY_GRACE_SECS + bytes.len() as u64 / DELIVERY_MIN_BYTES_PER_SEC);
    Response::from_parts(parts, deliver(bytes, delivery, deadline))
}

fn response_signature_message(
    method: &str,
    target: &str,
    request_id: &str,
    request_hash: &str,
    status: StatusCode,
    body: &[u8],
) -> Vec<u8> {
    let mut message = format!(
        "secnote-response-v2\n{method}\n{target}\n{request_id}\n{request_hash}\n{}\n",
        status.as_u16()
    )
    .into_bytes();
    message.extend_from_slice(body);
    message
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/info", get(info_handler))
        .route("/.well-known/api-catalog", get(api_catalog_handler))
        .route("/api/v1/init", get(init_handler))
        .route("/api/v1/notes", post(create_note_handler))
        .route("/api/v1/notes/{nid}/view", post(view_note_handler))
        .fallback_service(ServeDir::new("website").append_index_html_on_directories(true))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            sign_response_middleware,
        ))
        .with_state(state)
        // The signing middleware enforces the request's configured body limit before JSON parsing.
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([
                    header::CONTENT_TYPE,
                    header::ACCEPT,
                    header::HeaderName::from_static(REQUEST_ID_HEADER),
                ])
                .expose_headers([
                    header::HeaderName::from_static("x-secnote-sig"),
                    header::HeaderName::from_static(SIGNATURE_V2_HEADER),
                    header::RETRY_AFTER,
                ]),
        )
}

pub fn spawn_cleanup_task(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = Duration::from_secs(state.config().cleanup_interval_secs.max(5));
        let mut ticker = tokio::time::interval(interval);

        loop {
            ticker.tick().await;
            state.cleanup_expired(now_ts()).await;
        }
    })
}

async fn info_handler(
    State(state): State<AppState>,
    Extension(config): Extension<Arc<AppConfig>>,
) -> Json<InfoResponse> {
    let snapshot = state.stat_snapshot().await;
    let mb = snapshot.estimated_bytes / (1024 * 1024);
    Json(InfoResponse {
        ok: true,
        notes: snapshot.notes,
        ram_usage: format!("{mb} mb"),
        pubkey: state.pubkey_b64(),
        max_plaintext_bytes: config.max_plaintext_bytes,
        max_blob_bytes: config.effective_max_blob_bytes(),
        max_file_bytes: config.max_file_bytes,
        passport: state
            .config()
            .publish_passport
            .then(|| PassportResponse::from_passport(&state.inner.passport)),
    })
}

/// Extra difficulty bits for a store that is half, three quarters or nine tenths full.
fn fill_level_bits(used: usize, limit: usize) -> u8 {
    match used.saturating_mul(100) / limit.max(1) {
        0..50 => 0,
        50..75 => 1,
        75..90 => 2,
        _ => 3,
    }
}

async fn init_handler(
    State(state): State<AppState>,
    Extension(config): Extension<Arc<AppConfig>>,
    Extension(client): Extension<Client>,
    query: Result<Query<InitQuery>, QueryRejection>,
) -> Result<Json<InitResponse>, ApiError> {
    let now = now_ts();
    let client_key = client.key;
    // A query that does not parse, such as a repeated scope, is an invalid scope too.
    let scope = query.map_or(Some(String::new()), |Query(query)| query.scope);
    let scope = PowScope::from_query(scope.as_deref())?;

    ensure_not_banned(&state, &client_key, now).await?;
    enforce_rate_limit(&state, &client_key, Endpoint::Init, now).await?;

    let (base_bits, bits_max, rounds) = match scope {
        PowScope::Create => (
            config.pow_bits_create,
            config.pow_bits_create_max,
            config.pow_rounds_create,
        ),
        PowScope::View => (
            config.pow_bits_view,
            config.pow_bits_view_max,
            config.pow_rounds_view,
        ),
    };
    // Creating gets harder while the store fills, so filling it up costs more than using it.
    let fill_bits = match scope {
        PowScope::Create => {
            let notes = state.inner.notes.lock().await;
            fill_level_bits(state.used_note_bytes(&notes), config.max_note_storage_bytes)
                .max(fill_level_bits(notes.entries.len(), config.max_notes))
        }
        PowScope::View => 0,
    };
    let (challenge, spec, expires_at) = {
        let mut challenges = state.inner.challenges.lock().await;
        let max = state.config().max_active_challenges;
        if challenges.len() >= max / 2 {
            challenges.retain(|_, c| c.is_needed(&config, now));
        }

        // Challenges cost nothing to ask for, so a few addresses must not hold the whole table.
        if challenges.len() >= max / 2
            && state.config().rate_limits.init_per_minute > 0
            && challenges
                .values()
                .filter(|c| c.client_key == client_key)
                .count()
                >= (max / CHALLENGES_PER_CLIENT_DIVISOR).max(CHALLENGES_PER_CLIENT_MIN)
        {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many unused challenges",
            )
            .with_retry_after(30));
        }
        // A few hundred addresses can still fill it. That must not lock out everybody else.
        if challenges.len() >= max
            && let Some(challenge) = challenge_to_drop(&challenges)
        {
            challenges.remove(&challenge);
        }

        // An expired one may still wait for its upload, but says nothing about the load.
        let active_challenges = challenges.values().filter(|c| c.expires_at > now).count();
        let load_bits = match active_challenges {
            0..=100 => 0,
            101..=300 => 1,
            301..=800 => 2,
            801..=2000 => 3,
            _ => 4,
        };
        let bits = (base_bits + load_bits.max(fill_bits)).min(bits_max);
        let spec = PowSpec {
            bits,
            rounds,
            m_kib: config.pow_argon2_m_kib,
            t_cost: config.pow_argon2_t,
        };

        let challenge_bytes = random_bytes(CHALLENGE_BYTES);
        let challenge = URL_SAFE_NO_PAD.encode(&challenge_bytes);
        let expires_at = now.saturating_add(state.config().challenge_ttl_secs);

        challenges.insert(
            challenge.clone(),
            ChallengeEntry {
                client_key,
                scope,
                challenge_bytes,
                spec,
                expires_at,
            },
        );

        (challenge, spec, expires_at)
    };

    Ok(Json(InitResponse {
        ok: true,
        server_time: now,
        pow: PowResponse::new(scope, spec, expires_at, challenge),
        encryption: EncryptionResponse {
            alg: NOTE_ALG,
            key_bytes: NOTE_KEY_BYTES,
            nonce_bytes: NOTE_NONCE_BYTES,
            tag_bytes: NOTE_TAG_BYTES,
        },
        limits: LimitsResponse {
            max_plaintext_bytes: config.max_plaintext_bytes,
            // Existing clients also use this limit to size a view response.
            max_blob_bytes: match scope {
                PowScope::Create => config.effective_max_blob_bytes(),
                PowScope::View => config
                    .effective_max_blob_bytes()
                    .max(state.inner.largest_accepted_blob.load(Ordering::Relaxed)),
            },
            max_file_bytes: config.max_file_bytes,
            ttls: NOTE_TTLS,
        },
    }))
}

async fn create_note_handler(
    State(state): State<AppState>,
    Extension(config): Extension<Arc<AppConfig>>,
    Extension(client): Extension<Client>,
    payload: Result<Json<CreateNoteRequest>, JsonRejection>,
) -> Result<Json<CreateNoteResponse>, ApiError> {
    let Json(payload) = payload?;
    let now = now_ts();
    let client_key = &client.key;

    ensure_not_banned(&state, client_key, now).await?;
    enforce_rate_limit(&state, client_key, Endpoint::Create, now).await?;
    decode_b64url_exact(
        &payload.challenge,
        CHALLENGE_BYTES,
        "invalid_challenge",
        "challenge must be 24 bytes base64url",
    )?;

    if !NOTE_TTLS.contains(&payload.ttl) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_ttl",
            "ttl must be 43200 or 86400",
        ));
    }

    if payload.alg != NOTE_ALG {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_alg",
            "alg must be aes-256-gcm",
        ));
    }

    if payload.blob.len() > config.effective_max_blob_bytes() {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "blob_too_large",
            "blob is too large",
        ));
    }

    let blob_size = validate_aes_blob_format(&payload.blob)?;
    let plaintext_size = blob_size.saturating_sub(NOTE_NONCE_BYTES + NOTE_TAG_BYTES);
    if plaintext_size > config.effective_max_plaintext_bytes() {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "plaintext_too_large",
            "plaintext is too large",
        ));
    }
    let view_token_bytes = decode_b64url_exact(
        &payload.view_token,
        NOTE_KEY_BYTES,
        "invalid_view_token",
        "view_token must be 32 bytes base64url",
    )?;
    let view_token_hash = sha256_bytes(&view_token_bytes);

    let (challenge_entry, nonce_bytes) = take_challenge(
        &state,
        &payload.challenge,
        &client,
        PowScope::Create,
        &payload.nonce,
    )
    .await?;
    let payload_hash = payload_hash_for_create(payload.ttl, &payload.blob);

    if !verify_pow(&state, &challenge_entry, nonce_bytes, payload_hash).await? {
        register_pow_failure(&state, client_key, now).await;
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_pow",
            "pow solution is invalid",
        ));
    }

    reset_pow_failures(&state, client_key, now).await;

    let nid = random_b64url(GENERATED_NID_BYTES);
    let expires_at = now.saturating_add(payload.ttl);

    {
        let mut notes = state.inner.notes.lock().await;
        let current = state.inner.active_config.read().unwrap();
        let storage_limit = current.max_note_storage_bytes;
        if notes.entries.len() >= config.max_notes
            || state
                .used_note_bytes(&notes)
                .saturating_add(payload.blob.len())
                > storage_limit
        {
            notes.remove_expired(now);
        }
        if notes.entries.len() >= config.max_notes
            || state
                .used_note_bytes(&notes)
                .saturating_add(payload.blob.len())
                > storage_limit
        {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_busy",
                "note storage capacity reached",
            )
            .with_retry_after(30));
        }
        if config.rate_limits.create_per_minute > 0 {
            let used = state.used_note_bytes(&notes);
            notes
                .charge_client(client_key, payload.blob.len(), used, &current, now)
                .map_err(|wait| {
                    ApiError::new(
                        StatusCode::TOO_MANY_REQUESTS,
                        "rate_limited",
                        "too much stored from this address",
                    )
                    .with_retry_after(wait)
                })?;
        }
        notes.blob_bytes += payload.blob.len();
        state
            .inner
            .largest_accepted_blob
            .fetch_max(payload.blob.len(), Ordering::Relaxed);
        notes.entries.insert(
            nid.clone(),
            NoteEntry {
                blob: payload.blob,
                view_token_hash,
                expires_at,
            },
        );
    }

    Ok(Json(CreateNoteResponse {
        ok: true,
        nid,
        expires_at,
    }))
}

async fn view_note_handler(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
    nid: Result<Path<String>, PathRejection>,
    payload: Result<Json<ViewNoteRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let now = now_ts();
    let client_key = &client.key;

    let nid = match nid {
        Ok(Path(nid)) if is_valid_nid(&nid) => nid,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_nid",
                "note id format is invalid",
            ));
        }
    };
    let Json(payload) = payload?;
    decode_b64url_exact(
        &payload.challenge,
        CHALLENGE_BYTES,
        "invalid_challenge",
        "challenge must be 24 bytes base64url",
    )?;

    let view_token_bytes = decode_b64url_exact(
        &payload.view_token,
        NOTE_KEY_BYTES,
        "invalid_view_token",
        "view_token must be 32 bytes base64url",
    )?;

    ensure_not_banned(&state, client_key, now).await?;
    enforce_rate_limit(&state, client_key, Endpoint::View, now).await?;

    let (challenge_entry, nonce_bytes) = take_challenge(
        &state,
        &payload.challenge,
        &client,
        PowScope::View,
        &payload.nonce,
    )
    .await?;
    let payload_hash = payload_hash_for_view(&nid);

    if !verify_pow(&state, &challenge_entry, nonce_bytes, payload_hash).await? {
        register_pow_failure(&state, client_key, now).await;
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_pow",
            "pow solution is invalid",
        ));
    }

    // Before the note is taken: a wait after that could meet the deadline and lose the note.
    reset_pow_failures(&state, client_key, now).await;

    let provided_view_token_hash = sha256_bytes(&view_token_bytes);

    let (mut note, delivery) = {
        let mut notes = state.inner.notes.lock().await;
        // The proof and this lock may have taken a while; an expired note must not be returned.
        let now = now_ts();
        let Some(existing) = notes.entries.get(&nid) else {
            return Err(ApiError::new(StatusCode::GONE, "gone", "note is gone"));
        };
        if existing.expires_at <= now {
            notes.remove(&nid);
            return Err(ApiError::new(StatusCode::GONE, "gone", "note is gone"));
        }
        if !constant_time_eq_32(&existing.view_token_hash, &provided_view_token_hash) {
            return Err(ApiError::new(StatusCode::GONE, "gone", "note is gone"));
        }
        let delivery = Delivery::new(&state, existing.blob.len());
        let note = notes
            .remove(&nid)
            .ok_or_else(|| ApiError::new(StatusCode::GONE, "gone", "note is gone"))?;
        (note, delivery)
    };

    // Move the ciphertext out so the store's copy (and its token hash) is zeroized right here;
    // the response copy is zeroized after serialization by SecretString.
    let blob = std::mem::take(&mut note.blob);
    drop(note);

    Ok((
        Extension(Arc::new(delivery)),
        Json(ViewNoteResponse {
            ok: true,
            blob: SecretString(blob),
            deleted: true,
        }),
    ))
}

async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let is_homepage = matches!(req.uri().path(), "/" | "/index.html");
    let mut response = next.run(req).await;
    let headers = response.headers_mut();

    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; worker-src 'self'; child-src 'none'; frame-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; manifest-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
        ),
    );

    if is_homepage {
        headers.insert(
            header::LINK,
            HeaderValue::from_static(r#"</.well-known/api-catalog>; rel="api-catalog""#),
        );
    }

    response
}

// HTTP/2 carries the host in the request URI (:authority) and has no Host header; HTTP/1.1 sends Host.
fn catalog_base(uri: &Uri, headers: &HeaderMap) -> String {
    let host = uri
        .authority()
        .and_then(|a| sanitize_authority(a.as_str()))
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_authority)
        })
        .unwrap_or_else(|| "localhost".to_owned());
    let host = host.strip_suffix(":443").unwrap_or(&host);
    format!("https://{}", host)
}

async fn api_catalog_handler(uri: Uri, headers: HeaderMap) -> Response {
    let base = catalog_base(&uri, &headers);
    // RFC 9727: one entry for the API; index.md is this instance's agent-readable description of it.
    let catalog = serde_json::json!({
        "linkset": [
            {
                "anchor": format!("{}/api/v1", base),
                "service-doc": [
                    {"href": format!("{}/index.md", base), "type": "text/markdown", "title": "SecNote REST API"},
                    {"href": "https://github.com/pwn-all/secure-notes#api", "type": "text/html", "title": "SecNote API reference"}
                ],
                "status": [{"href": format!("{}/info", base), "type": "application/json"}]
            }
        ]
    });
    let mut res = Response::new(Body::from(catalog.to_string()));
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(
            r#"application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727""#,
        ),
    );
    res.headers_mut().insert(
        header::LINK,
        HeaderValue::from_static(r#"</.well-known/api-catalog>; rel="api-catalog""#),
    );
    res
}

fn sanitize_authority(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 300 || raw.contains('@') || raw.contains('/') {
        return None;
    }

    let authority = raw.parse::<Authority>().ok()?;
    let value = authority.as_str();
    if value.is_empty()
        || value.contains('@')
        || value.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'\\' | b'#' | b'?')
        })
    {
        return None;
    }
    let host = authority_host_without_port(value)?;
    if !is_valid_authority_host(host) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

fn authority_host_without_port(authority: &str) -> Option<&str> {
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = &authority[..=end];
        let suffix = &authority[end + 1..];
        if suffix.is_empty() || valid_authority_port_suffix(suffix) {
            return Some(host);
        }
        return None;
    }

    if authority.matches(':').count() > 1 {
        return None;
    }

    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && is_valid_authority_port(port) => Some(host),
        Some(_) => None,
        None => Some(authority),
    }
}

fn valid_authority_port_suffix(suffix: &str) -> bool {
    suffix
        .strip_prefix(':')
        .is_some_and(is_valid_authority_port)
}

fn is_valid_authority_port(port: &str) -> bool {
    !port.is_empty() && port.parse::<u16>().is_ok()
}

fn is_valid_authority_host(host: &str) -> bool {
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

fn is_base64url_no_pad(value: &str) -> bool {
    !value.is_empty()
        && value.len() % 4 != 1
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_valid_nid(nid: &str) -> bool {
    nid.len() == GENERATED_NID_B64_LEN && is_base64url_no_pad(nid)
}

fn decode_b64url_exact(
    value: &str,
    expected_len: usize,
    code: &'static str,
    message: &'static str,
) -> Result<Vec<u8>, ApiError> {
    if !is_base64url_no_pad(value) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, code, message));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, code, message))?;
    if decoded.len() != expected_len {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, code, message));
    }
    Ok(decoded)
}

fn random_b64url(len: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(len))
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    rand::rng().fill(bytes.as_mut_slice());
    bytes
}

fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_aes_blob_format(blob: &str) -> Result<usize, ApiError> {
    let decoded = URL_SAFE_NO_PAD.decode(blob).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_format",
            "blob must be base64url",
        )
    })?;

    let min_len = NOTE_NONCE_BYTES + NOTE_TAG_BYTES;
    if decoded.len() < min_len {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_blob",
            "blob must contain nonce(12)+ciphertext+tag(16)",
        ));
    }

    Ok(decoded.len())
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

fn payload_hash_for_create(ttl: u64, blob: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ttl.to_be_bytes());
    hasher.update(blob.as_bytes());
    hasher.finalize().into()
}

fn payload_hash_for_view(nid: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"view:");
    hasher.update(nid.as_bytes());
    hasher.finalize().into()
}

/// Decodes the proof nonce: `rounds` × 8 bytes, base64url without padding.
fn decode_pow_nonce(value: &str, spec: &PowSpec) -> Result<Vec<u8>, ApiError> {
    decode_b64url_exact(
        value,
        spec.nonce_bytes(),
        "invalid_nonce",
        "nonce must be 8 bytes per round, base64url",
    )
}

/// Checks a challenge against this client and endpoint and removes it from the map before
/// any proof is verified, so one challenge can trigger at most one Argon2id verification.
/// A rejected proof therefore burns the challenge; the client fetches a new one.
async fn take_challenge(
    state: &AppState,
    challenge: &str,
    client: &Client,
    scope: PowScope,
    nonce: &str,
) -> Result<(ChallengeEntry, Vec<u8>), ApiError> {
    // (error, counts as a PoW failure)
    let outcome: Result<(ChallengeEntry, Vec<u8>), (ApiError, bool)> = {
        let mut challenges = state.inner.challenges.lock().await;
        let checked = match challenges.get(challenge) {
            None => Err((
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_challenge",
                    "challenge is missing or already used",
                ),
                false,
            )),
            Some(entry) if entry.client_key != client.key => Err((
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "challenge_client_mismatch",
                    "challenge does not belong to this ip",
                ),
                true,
            )),
            Some(entry) if entry.expires_at <= client.request_received_at => Err((
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "challenge_expired",
                    "challenge has expired",
                ),
                false,
            )),
            Some(entry) if entry.scope != scope => Err((
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "challenge_scope_mismatch",
                    "challenge scope is invalid for this endpoint",
                ),
                true,
            )),
            Some(entry) => decode_pow_nonce(nonce, &entry.spec).map_err(|err| (err, false)),
        };
        match checked {
            Ok(nonce_bytes) => match challenges.remove(challenge) {
                Some(entry) => Ok((entry, nonce_bytes)),
                None => Err((
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_challenge",
                        "challenge is missing or already used",
                    ),
                    false,
                )),
            },
            Err(failure) => Err(failure),
        }
    };
    match outcome {
        Ok(taken) => Ok(taken),
        Err((err, counts_as_failure)) => {
            if counts_as_failure {
                register_pow_failure(state, &client.key, now_ts()).await;
            }
            Err(err)
        }
    }
}

/// Argon2id salt: binds the proof to this challenge and to the exact payload.
fn argon2_pow_salt(challenge: &[u8], payload_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(POW_ARGON2_SALT_DOMAIN);
    hasher.update(challenge);
    hasher.update(payload_hash);
    hasher.finalize().into()
}

/// One Argon2id evaluation: `Argon2id(P = nonce, S = salt, p = 1, T = 32)`, version 0x13.
fn argon2_pow_tag(
    nonce: &[u8],
    salt: &[u8; 32],
    m_kib: u32,
    t_cost: u32,
) -> Result<[u8; POW_ARGON2_TAG_BYTES], argon2::Error> {
    let params = Params::new(m_kib, t_cost, 1, Some(POW_ARGON2_TAG_BYTES))?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut tag = [0u8; POW_ARGON2_TAG_BYTES];
    hasher.hash_password_into(nonce, salt, &mut tag)?;
    Ok(tag)
}

/// Every 8-byte nonce chunk must be a distinct Argon2id solution with `bits` leading zero
/// bits. Stops at the first failing chunk so garbage costs one evaluation.
fn verify_pow_argon2id(
    challenge: &[u8],
    nonce: &[u8],
    payload_hash: &[u8; 32],
    spec: &PowSpec,
) -> Result<bool, argon2::Error> {
    if nonce.len() != spec.nonce_bytes() || !pow_nonce_chunks_are_distinct(nonce) {
        return Ok(false);
    }
    let salt = argon2_pow_salt(challenge, payload_hash);
    for chunk in nonce.as_chunks::<POW_NONCE_BYTES>().0 {
        let tag = argon2_pow_tag(chunk, &salt, spec.m_kib, spec.t_cost)?;
        if !has_leading_zero_bits(&tag, spec.bits) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Repeating one solution `rounds` times must not count as `rounds` solutions.
fn pow_nonce_chunks_are_distinct(nonce: &[u8]) -> bool {
    let chunks = nonce.as_chunks::<POW_NONCE_BYTES>().0;
    chunks
        .iter()
        .enumerate()
        .all(|(i, a)| chunks[..i].iter().all(|b| a != b))
}

/// Verifies a proof against a taken challenge. Argon2id runs on the blocking pool behind
/// `POW_VERIFY_CONCURRENCY` permits so verification can never starve the async runtime.
async fn verify_pow(
    state: &AppState,
    entry: &ChallengeEntry,
    nonce: Vec<u8>,
    payload_hash: [u8; 32],
) -> Result<bool, ApiError> {
    let busy = || {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_busy",
            "proof verification unavailable",
        )
        .with_retry_after(5)
    };
    let permit = Arc::clone(&state.inner.pow_verify_permits)
        .acquire_owned()
        .await
        .map_err(|_| busy())?;
    let challenge = entry.challenge_bytes.clone();
    let spec = entry.spec;
    let started = std::time::Instant::now();
    let verified = tokio::task::spawn_blocking(move || {
        // A cancelled request does not stop this work, so the permit belongs to it.
        let _permit = permit;
        verify_pow_argon2id(&challenge, &nonce, &payload_hash, &spec)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "proof verification failed",
        )
    })?
    .map_err(|err| {
        tracing::error!(error = %err, "argon2id verification error");
        busy()
    })?;
    tracing::debug!(
        elapsed_ms = started.elapsed().as_millis() as u64,
        rounds = spec.rounds,
        m_kib = spec.m_kib,
        verified,
        "argon2id proof checked"
    );
    Ok(verified)
}

fn has_leading_zero_bits(digest: &[u8], bits: u8) -> bool {
    let full_bytes = (bits / 8) as usize;
    let rem_bits = bits % 8;

    if digest.len() < full_bytes {
        return false;
    }

    if digest.iter().take(full_bytes).any(|b| *b != 0) {
        return false;
    }

    if rem_bits == 0 {
        return true;
    }

    let mask = 0xFFu8 << (8 - rem_bits);
    digest
        .get(full_bytes)
        .map(|b| (b & mask) == 0)
        .unwrap_or(false)
}

/// The address to count: the peer, or behind declared proxies the last `X-Forwarded-For` hop
/// that no declared proxy owns. Hops further left are the caller's own claims.
fn client_ip(trusted: &[Network], peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let mut ip = peer.to_canonical();
    let hops = headers.get_all("x-forwarded-for").iter().rev();
    for hop in hops.flat_map(|value| value.as_bytes().rsplit(|byte| *byte == b',')) {
        if !trusted.iter().any(|network| network.contains(ip)) {
            break;
        }
        // Bytes, not text: an unreadable claim further left must not hide the proxy's own entry.
        // Some proxies add the port of the connection.
        let Some(next) = std::str::from_utf8(hop).ok().and_then(|hop| {
            let hop = hop.trim();
            let with_port = || hop.parse::<SocketAddr>().map(|address| address.ip());
            hop.parse::<IpAddr>().or_else(|_| with_port()).ok()
        }) else {
            break;
        };
        ip = next.to_canonical();
    }
    ip
}

/// One subscriber usually holds a whole IPv6 /64, so all of it counts as one client.
fn client_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

fn client_key_from_ip(config: &AppConfig, ip: IpAddr) -> String {
    let mut hasher = Sha256::new();
    hasher.update(client_network(ip).to_string().as_bytes());
    hasher.update(&config.server_salt);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

async fn ensure_not_banned(state: &AppState, client_key: &str, now: u64) -> Result<(), ApiError> {
    let mut abuse = state.inner.abuse.lock().await;
    if let Some(entry) = abuse.get_mut(client_key)
        && entry.banned_until > now
    {
        let retry_after = entry.banned_until.saturating_sub(now).max(1);
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "banned",
            "too many invalid PoW attempts",
        )
        .with_retry_after(retry_after));
    }
    Ok(())
}

async fn enforce_rate_limit(
    state: &AppState,
    client_key: &str,
    endpoint: Endpoint,
    now: u64,
) -> Result<(), ApiError> {
    let limit = match endpoint {
        Endpoint::Init => state.config().rate_limits.init_per_minute,
        Endpoint::Create => state.config().rate_limits.create_per_minute,
        Endpoint::View => state.config().rate_limits.view_per_minute,
    };

    if limit == 0 {
        return Ok(());
    }

    let map_key = format!("{}:{}", client_key, endpoint.as_str());
    let mut windows = state.inner.rate_windows.lock().await;
    if !windows.contains_key(&map_key) && windows.len() >= state.config().max_tracking_entries {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many clients",
        )
        .with_retry_after(60));
    }
    let entry = windows.entry(map_key).or_default();

    if now.saturating_sub(entry.window_start) >= 60 {
        entry.window_start = now;
        entry.count = 0;
    }

    if entry.count >= limit {
        let retry_after = 60u64
            .saturating_sub(now.saturating_sub(entry.window_start))
            .max(1);
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests",
        )
        .with_retry_after(retry_after));
    }

    entry.count = entry.count.saturating_add(1);
    Ok(())
}

async fn register_pow_failure(state: &AppState, client_key: &str, now: u64) {
    let window = state.config().pow_fail_window_secs;
    let mut abuse = state.inner.abuse.lock().await;
    if !abuse.contains_key(client_key) && abuse.len() >= state.config().max_tracking_entries {
        return;
    }
    let entry = abuse.entry(client_key.to_owned()).or_default();
    if entry.banned_until > now {
        return; // this request was already running when the ban began
    }

    if entry.window_start == 0 || now.saturating_sub(entry.window_start) > window {
        entry.window_start = now;
        entry.fail_count = 0;
    }

    entry.fail_count = entry.fail_count.saturating_add(1);

    // Kept short: any web page can make its visitor's browser send wrong proofs, and several
    // people may share the address.
    if entry.fail_count >= 3 {
        entry.banned_until = now.saturating_add(state.config().ban_short_secs);
    }
}

async fn reset_pow_failures(state: &AppState, client_key: &str, now: u64) {
    let mut abuse = state.inner.abuse.lock().await;
    if let Some(entry) = abuse.get_mut(client_key) {
        entry.fail_count = 0;
        entry.window_start = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    #[test]
    fn ipv6_clients_are_counted_by_network_and_mapped_ipv4_as_ipv4() {
        let key = |ip: &str| client_key_from_ip(&test_config(), ip.parse().unwrap());
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
        assert_ne!(key("192.0.2.1"), key("192.0.2.2"));
    }

    #[test]
    fn forwarded_addresses_count_only_behind_a_declared_proxy() {
        let networks: Vec<Network> = ["127.0.0.1", "10.0.0.0/8", "fd00::/8"]
            .map(|raw| raw.parse().unwrap())
            .into();
        let ip = |trusted: &[Network], peer: &str, forwarded: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in forwarded {
                headers.append(
                    "x-forwarded-for",
                    HeaderValue::from_bytes(value.as_bytes()).unwrap(),
                );
            }
            client_ip(trusted, peer.parse().unwrap(), &headers).to_string()
        };
        // Nothing declared, or a peer that is no declared proxy: the header is a mere claim.
        assert_eq!(ip(&[], "127.0.0.1", &["198.51.100.7"]), "127.0.0.1");
        assert_eq!(ip(&networks, "192.0.2.1", &["198.51.100.7"]), "192.0.2.1");
        // The caller's own entries stand to the left of what the proxies appended.
        let spoofed = ["203.0.113.5, 198.51.100.7", "10.1.2.3"];
        assert_eq!(ip(&networks, "::ffff:127.0.0.1", &spoofed), "198.51.100.7");
        assert_eq!(ip(&networks, "fd12::1", &["2001:db8::9"]), "2001:db8::9");
        assert_eq!(
            ip(&networks, "10.0.0.1", &["\u{e9}, 198.51.100.7"]),
            "198.51.100.7"
        );
        for with_port in ["198.51.100.7:51234", "[2001:db8::9]:443"] {
            let address: SocketAddr = with_port.parse().unwrap();
            assert_eq!(
                ip(&networks, "10.0.0.1", &[with_port]),
                address.ip().to_string()
            );
        }
        assert_eq!(ip(&networks, "10.0.0.1", &["10.0.0.2"]), "10.0.0.2");
        assert_eq!(ip(&networks, "10.0.0.1", &[]), "10.0.0.1");
        assert_eq!(
            ip(&networks, "10.0.0.1", &["198.51.100.7, bad"]),
            "10.0.0.1"
        );
        for all in ["0.0.0.0/0", "::/0"] {
            let network: Network = all.parse().unwrap();
            assert!(network.contains(network.address));
        }
        for bad in [
            "",
            "proxy.example",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/8/8",
        ] {
            assert!(bad.parse::<Network>().is_err(), "accepted {bad:?}");
        }
    }

    /// Argon2id with the smallest supported memory and one round, so handler tests stay fast
    /// in debug builds; difficulty-specific tests raise bits and rounds explicitly.
    fn test_config() -> AppConfig {
        AppConfig {
            server_salt: vec![42u8; 32],
            challenge_ttl_secs: 5,
            pow_bits_create: 1,
            pow_bits_create_max: 2,
            pow_bits_view: 1,
            pow_bits_view_max: 1,
            pow_rounds_create: 1,
            pow_rounds_view: 1,
            pow_argon2_m_kib: 256,
            pow_argon2_t: 1,
            pow_verify_concurrency: 2,
            publish_passport: true,
            max_plaintext_bytes: 32768,
            max_blob_bytes: 48 * 1024,
            max_file_bytes: 0,
            upload_timeout_secs: DEFAULT_UPLOAD_TIMEOUT_SECS,
            max_active_challenges: DEFAULT_MAX_ACTIVE_CHALLENGES,
            max_notes: DEFAULT_MAX_NOTES,
            max_note_storage_bytes: 64 * 1024 * 1024,
            max_concurrent_api_requests: 64,
            max_tracking_entries: DEFAULT_MAX_TRACKING_ENTRIES,
            trusted_proxies: Vec::new(),
            pow_fail_window_secs: 600,
            ban_short_secs: 300,
            cleanup_interval_secs: 30,
            rate_limits: RateLimits {
                init_per_minute: 100,
                create_per_minute: 100,
                view_per_minute: 100,
            },
        }
    }

    fn test_peer() -> ConnectInfo<SocketAddr> {
        ConnectInfo("203.0.113.10:40000".parse().unwrap())
    }

    async fn send_json(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        send_json_as(app, method, uri, body, "203.0.113.10").await
    }

    async fn send_json_as(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        ip: &str,
    ) -> (StatusCode, HeaderMap, Value) {
        let addr = SocketAddr::new(ip.parse().expect("test ip must parse"), 40_000);
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .extension(ConnectInfo(addr))
            .header(header::CONTENT_TYPE, "application/json");

        let request = if let Some(body) = body {
            builder
                .body(Body::from(body.to_string()))
                .expect("request should build")
        } else {
            builder.body(Body::empty()).expect("request should build")
        };

        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("router should respond");

        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body must collect")
            .to_bytes();
        let json: Value = serde_json::from_slice(&bytes).expect("valid json response");

        (status, headers, json)
    }

    /// Parses the scheme `/api/v1/init` advertised, as the client sees it.
    fn spec_from_init(body: &Value) -> PowSpec {
        let pow = &body["pow"];
        assert_eq!(pow["alg"], POW_ALG_ARGON2ID);
        assert_eq!(pow["params"]["p"], json!(1));
        assert_eq!(pow["params"]["tag_bytes"], json!(POW_ARGON2_TAG_BYTES));
        assert_eq!(pow["params"]["nonce_bytes"], json!(POW_NONCE_BYTES));
        PowSpec {
            bits: pow["bits"].as_u64().expect("bits") as u8,
            rounds: pow["rounds"].as_u64().expect("rounds") as u8,
            m_kib: pow["params"]["m_kib"].as_u64().expect("m_kib") as u32,
            t_cost: pow["params"]["t"].as_u64().expect("t") as u32,
        }
    }

    /// Solves a challenge exactly like the frontend worker: counter nonces, one Argon2id
    /// evaluation per attempt, `rounds` distinct solutions concatenated.
    fn solve_pow(challenge_b64: &str, spec: PowSpec, payload_hash: &[u8; 32]) -> String {
        let challenge = URL_SAFE_NO_PAD
            .decode(challenge_b64)
            .expect("challenge must decode");
        let salt = argon2_pow_salt(&challenge, payload_hash);
        let mut solutions: Vec<u8> = Vec::new();
        let mut found = 0u8;
        for counter in 0u64.. {
            let candidate = counter.to_le_bytes();
            let tag = argon2_pow_tag(&candidate, &salt, spec.m_kib, spec.t_cost)
                .expect("argon2id parameters are valid");
            if has_leading_zero_bits(&tag, spec.bits) {
                solutions.extend_from_slice(&candidate);
                found += 1;
                if found == spec.rounds {
                    return URL_SAFE_NO_PAD.encode(solutions);
                }
            }
        }
        unreachable!("nonce space is practically unbounded")
    }

    /// A well-formed nonce (distinct chunks, right length) whose first chunk is not a solution.
    fn unsolved_nonce(challenge_b64: &str, spec: PowSpec, payload_hash: &[u8; 32]) -> String {
        let challenge = URL_SAFE_NO_PAD
            .decode(challenge_b64)
            .expect("challenge must decode");
        let salt = argon2_pow_salt(&challenge, payload_hash);
        let first = (0u64..)
            .map(u64::to_le_bytes)
            .find(|candidate| {
                let tag = argon2_pow_tag(candidate, &salt, spec.m_kib, spec.t_cost).unwrap();
                !has_leading_zero_bits(&tag, spec.bits)
            })
            .expect("must find an unsolved nonce");
        let mut nonce = first.to_vec();
        for round in 1..spec.rounds {
            nonce.extend_from_slice(&(u64::MAX - u64::from(round)).to_le_bytes());
        }
        URL_SAFE_NO_PAD.encode(nonce)
    }

    fn solve_pow_for_create(challenge_b64: &str, spec: PowSpec, ttl: u64, blob: &str) -> String {
        solve_pow(challenge_b64, spec, &payload_hash_for_create(ttl, blob))
    }

    fn fake_aes_blob(seed: &[u8]) -> String {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0x11u8; NOTE_NONCE_BYTES]);
        bytes.extend_from_slice(seed);
        bytes.extend_from_slice(&[0x22u8; NOTE_TAG_BYTES]);
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn test_view_token() -> String {
        URL_SAFE_NO_PAD.encode(vec![0x33u8; 32])
    }

    fn solve_pow_for_view(challenge_b64: &str, spec: PowSpec, nid: &str) -> String {
        solve_pow(challenge_b64, spec, &payload_hash_for_view(nid))
    }

    async fn init_once(app: &Router, scope: &str) -> (String, PowSpec) {
        let (status, _, body) = send_json(
            app,
            Method::GET,
            &format!("/api/v1/init?scope={scope}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], Value::Bool(true));

        (
            body["pow"]["challenge"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            spec_from_init(&body),
        )
    }

    async fn create_test_note(app: &Router, blob: &str) -> (StatusCode, Value) {
        let (challenge, bits) = init_once(app, "create").await;
        let ttl = NOTE_TTLS[0];
        let nonce = solve_pow_for_create(&challenge, bits, ttl, blob);
        let (status, _, body) = send_json(
            app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": NOTE_ALG, "challenge": challenge, "nonce": nonce, "ttl": ttl,
                "blob": blob, "view_token": test_view_token()
            })),
        )
        .await;
        (status, body)
    }

    #[tokio::test]
    async fn note_storage_budget_is_released_after_read_and_expiry() {
        let blob = fake_aes_blob(b"budget test");
        let mut config = test_config();
        config.max_note_storage_bytes = blob.len();
        let state = AppState::new(config);
        let app = build_router(state.clone());
        let (status, body) = create_test_note(&app, &blob).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            create_test_note(&app, &blob).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let nid = body["nid"].as_str().unwrap();
        let (challenge, bits) = init_once(&app, "view").await;
        let nonce = solve_pow_for_view(&challenge, bits, nid);
        let (status, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/notes/{nid}/view"),
            Some(json!({
                "challenge": challenge, "nonce": nonce, "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(state.inner.notes.lock().await.blob_bytes, 0);
        assert_eq!(create_test_note(&app, &blob).await.0, StatusCode::OK);
        state.cleanup_expired(now_ts() + NOTE_TTLS[0] + 1).await;
        assert_eq!(state.inner.notes.lock().await.blob_bytes, 0);
        assert_eq!(create_test_note(&app, &blob).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn active_request_limit_rejects_overload_and_recovers() {
        let mut config = test_config();
        config.max_concurrent_api_requests = 1;
        let state = AppState::new(config);
        let app = build_router(state.clone());
        let permit = state.inner.api_permits.acquire().await.unwrap();
        let (status, headers, body) = send_json(&app, Method::GET, "/info", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "server_busy");
        assert!(headers.contains_key(header::RETRY_AFTER));
        drop(permit);
        assert_eq!(
            send_json(&app, Method::GET, "/info", None).await.0,
            StatusCode::OK
        );
    }

    /// A request whose body never arrives; it stays open until the returned task is aborted.
    fn stalled_request(app: &Router, uri: &str, ip: &str) -> tokio::task::JoinHandle<StatusCode> {
        let (app, uri) = (app.clone(), uri.to_owned());
        let addr = SocketAddr::new(ip.parse().unwrap(), 40_000);
        tokio::spawn(async move {
            let (_sender, body) = Channel::<Bytes>::new(1);
            let request = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .extension(ConnectInfo(addr))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::new(body))
                .unwrap();
            app.oneshot(request).await.unwrap().status()
        })
    }

    #[tokio::test]
    async fn stalled_bodies_of_one_client_leave_the_api_open_to_others() {
        let mut config = test_config();
        config.max_concurrent_api_requests = 8;
        let app = build_router(AppState::new(config));
        let stalled = "203.0.113.66";
        let view = format!("/api/v1/notes/{}/view", "A".repeat(GENERATED_NID_B64_LEN));
        let mut open = Vec::new();
        for _ in 0..8 {
            open.push(stalled_request(&app, &view, stalled));
            open.push(stalled_request(&app, "/api/v1/notes", stalled));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        let (status, _, _) = send_json(&app, Method::GET, "/info", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            create_test_note(&app, &fake_aes_blob(b"other client"))
                .await
                .0,
            StatusCode::OK
        );
        let (status, headers, body) = send_json_as(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({})),
            stalled,
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["error"]["code"], "rate_limited");
        assert!(headers.contains_key(header::RETRY_AFTER));

        for task in open {
            task.abort();
            let _ = task.await;
        }
        let (status, _, body) = send_json_as(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({})),
            stalled,
        )
        .await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    }

    #[tokio::test]
    async fn stalled_uploads_of_many_clients_leave_the_api_open_to_readers() {
        let mut config = test_config();
        config.max_concurrent_api_requests = 8;
        let app = build_router(AppState::new(config));
        let open: Vec<_> = (1..=8)
            .map(|n| stalled_request(&app, "/api/v1/notes", &format!("203.0.113.{}", 100 + n)))
            .collect();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let (challenge, spec) = init_once(&app, "view").await;
        let nid = "A".repeat(GENERATED_NID_B64_LEN);
        let nonce = solve_pow_for_view(&challenge, spec, &nid);
        let (status, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/notes/{nid}/view"),
            Some(json!({
                "challenge": challenge, "nonce": nonce, "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "the read was handled");
        let (status, headers, body) =
            send_json(&app, Method::POST, "/api/v1/notes", Some(json!({}))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "server_busy");
        assert!(headers.contains_key(header::RETRY_AFTER));
        open.iter().for_each(tokio::task::JoinHandle::abort);
    }

    #[tokio::test]
    async fn a_malformed_view_token_leaves_the_challenge_unused() {
        let app = build_router(AppState::new(test_config()));
        let blob = fake_aes_blob(b"second try");
        let (_, body) = create_test_note(&app, &blob).await;
        let nid = body["nid"].as_str().unwrap();
        let (challenge, spec) = init_once(&app, "view").await;
        let nonce = solve_pow_for_view(&challenge, spec, nid);
        for (token, expected) in [
            ("short".to_owned(), StatusCode::BAD_REQUEST),
            (test_view_token(), StatusCode::OK),
        ] {
            let (status, _, body) = send_json(
                &app,
                Method::POST,
                &format!("/api/v1/notes/{nid}/view"),
                Some(json!({ "challenge": challenge, "nonce": nonce, "view_token": token })),
            )
            .await;
            assert_eq!(status, expected, "{body}");
        }
    }

    #[tokio::test]
    async fn malformed_requests_get_the_documented_error_envelope() {
        let app = build_router(AppState::new(test_config()));
        let nid = "A".repeat(GENERATED_NID_B64_LEN);
        let view = format!("/api/v1/notes/{nid}/view");
        for (method, uri, content_type, body, status, code) in [
            (
                Method::POST,
                "/api/v1/notes",
                "application/json",
                "{",
                400,
                "invalid_request",
            ),
            (
                Method::POST,
                "/api/v1/notes",
                "application/json",
                "{}",
                422,
                "invalid_request",
            ),
            (
                Method::POST,
                view.as_str(),
                "text/plain",
                "{}",
                415,
                "invalid_request",
            ),
            (
                Method::GET,
                "/api/v1/init?scope=view&scope=view",
                "",
                "",
                400,
                "invalid_scope",
            ),
            (
                Method::POST,
                "/api/v1/notes/%ff/view",
                "application/json",
                "{}",
                400,
                "invalid_nid",
            ),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .extension(test_peer())
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(body))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status().as_u16(), status, "{uri} {body}");
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let parsed: Value = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| panic!("{uri} {body}: not JSON: {bytes:?}"));
            assert_eq!(parsed["ok"], false);
            assert_eq!(parsed["error"]["code"], code, "{uri} {body}");
        }
    }

    /// Opens a read of `nid` and returns the response before anything of its body is read.
    async fn open_view(app: &Router, nid: &str) -> Response {
        let (challenge, spec) = init_once(app, "view").await;
        let nonce = solve_pow_for_view(&challenge, spec, nid);
        let body = json!({
            "challenge": challenge, "nonce": nonce, "view_token": test_view_token()
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/notes/{nid}/view"))
            .extension(test_peer())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        app.clone().oneshot(request).await.unwrap()
    }

    #[tokio::test]
    async fn a_note_counts_against_the_budget_until_its_response_is_gone() {
        let blob = URL_SAFE_NO_PAD.encode(vec![7u8; 30_000]);
        for signing_key in [None, Some(SigningKey::from_bytes(&[7; 32]))] {
            let mut config = test_config();
            config.max_note_storage_bytes = blob.len();
            let app = build_router(AppState::with_signing_key(config, signing_key));
            let (status, body) = create_test_note(&app, &blob).await;
            assert_eq!(status, StatusCode::OK);
            let nid = body["nid"].as_str().unwrap();

            let unread = open_view(&app, nid).await;
            assert_eq!(unread.status(), StatusCode::OK);
            assert_eq!(
                create_test_note(&app, &blob).await.0,
                StatusCode::SERVICE_UNAVAILABLE,
                "an unread response still holds the note's memory"
            );
            drop(unread);
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (status, body) = create_test_note(&app, &blob).await;
            assert_eq!(status, StatusCode::OK);

            let read = open_view(&app, body["nid"].as_str().unwrap()).await;
            let length = read.headers()[header::CONTENT_LENGTH].clone();
            let bytes = read.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(length.to_str().unwrap(), bytes.len().to_string());
            let parsed: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(parsed["blob"], blob);
            assert_eq!(create_test_note(&app, &blob).await.0, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn a_reader_that_stops_reading_loses_the_note_at_the_deadline() {
        let state = AppState::new(test_config());
        let used = || state.inner.delivering_bytes.load(Ordering::Relaxed);
        let body = Bytes::from(vec![7u8; 4 * DELIVERY_CHUNK_BYTES]);
        let delivery = Arc::new(Delivery::new(&state, body.len()));
        let stalled = deliver(body, delivery, Duration::from_millis(50));
        assert_eq!(used(), 4 * DELIVERY_CHUNK_BYTES);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(used(), 0, "the deadline frees the budget without any read");
        assert!(
            stalled.collect().await.is_err(),
            "a cut-off body must not look complete"
        );
    }

    /// The body reports its end as soon as the sender is gone, even with a piece still queued.
    #[tokio::test]
    async fn the_sender_of_a_note_stays_until_its_last_piece_was_taken() {
        let state = AppState::new(test_config());
        let used = || state.inner.delivering_bytes.load(Ordering::Relaxed);
        let body = Bytes::from_static(b"one piece");
        let delivery = Arc::new(Delivery::new(&state, body.len()));
        let mut reading = deliver(body, delivery, Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(used() > 0, "nobody has taken the piece yet");
        let piece = reading.frame().await.unwrap().unwrap();
        assert_eq!(piece.into_data().unwrap(), "one piece");
        assert!(reading.collect().await.unwrap().to_bytes().is_empty());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(used(), 0);
    }

    #[tokio::test]
    async fn a_challenge_outlives_a_reload_that_allows_slower_uploads() {
        let state = AppState::new(test_config());
        let app = build_router(state.clone());
        init_once(&app, "create").await;
        init_once(&app, "view").await;
        let expired = now_ts() + state.config().challenge_ttl_secs;
        let kept = async || state.inner.challenges.lock().await.len();
        state.cleanup_expired(expired + 5).await;
        assert_eq!(kept().await, 2);
        let mut config = test_config();
        config.max_file_bytes = 5000;
        *state.inner.active_config.write().unwrap() = Arc::new(config);
        state.cleanup_expired(expired + 60).await;
        assert_eq!(kept().await, 1, "only an upload may take longer now");
        *state.inner.active_config.write().unwrap() = Arc::new(test_config());
        state.cleanup_expired(expired + 60).await;
        assert_eq!(kept().await, 1, "the upload that began meanwhile goes on");
        state
            .cleanup_expired(expired + DEFAULT_UPLOAD_TIMEOUT_SECS)
            .await;
        assert_eq!(kept().await, 0);
    }

    #[tokio::test]
    async fn challenges_kept_for_running_uploads_do_not_count_as_load() {
        let mut config = test_config();
        config.pow_bits_create_max = config.pow_bits_create + 4;
        let base_bits = config.pow_bits_create;
        let state = AppState::new(config);
        let app = build_router(state.clone());
        let (challenge, _) = init_once(&app, "create").await;
        let mut challenges = state.inner.challenges.lock().await;
        let mut entry = challenges.remove(&challenge).unwrap();
        entry.expires_at = now_ts() - 1;
        challenges.extend((0..200).map(|n| (n.to_string(), entry.clone())));
        drop(challenges);
        assert_eq!(init_once(&app, "create").await.1.bits, base_bits);
        for entry in state.inner.challenges.lock().await.values_mut() {
            entry.expires_at = now_ts() + 100;
        }
        assert_eq!(init_once(&app, "create").await.1.bits, base_bits + 1);
    }

    #[tokio::test]
    async fn a_few_clients_cannot_hold_every_challenge() {
        let mut config = test_config();
        config.max_active_challenges = 512;
        let app = build_router(AppState::new(config));
        let init = async |client: u8| {
            let request = Request::builder()
                .uri("/api/v1/init?scope=view")
                .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, client], 443))))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request).await.unwrap()
        };
        for client in 0..4 {
            for _ in 0..64 {
                assert_eq!(init(client).await.status(), StatusCode::OK);
            }
        }
        let refused = init(0).await;
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(refused.headers().contains_key(header::RETRY_AFTER));
        for _ in 0..CHALLENGES_PER_CLIENT_MIN {
            assert_eq!(init(9).await.status(), StatusCode::OK);
        }
        assert_eq!(init(9).await.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(init(10).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_full_challenge_table_locks_nobody_out() {
        let mut config = test_config();
        config.max_active_challenges = 512;
        let state = AppState::new(config);
        let app = build_router(state.clone());
        let init = async |client: [u8; 2]| {
            let request = Request::builder()
                .uri("/api/v1/init?scope=view")
                .extension(ConnectInfo(SocketAddr::from((
                    [203, 0, client[0], client[1]],
                    443,
                ))))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request).await.unwrap().status()
        };
        // The oldest challenge of all belongs to a visitor who has just this one.
        assert_eq!(init([113, 1]).await, StatusCode::OK);
        let mut first = String::new();
        for (challenge, entry) in state.inner.challenges.lock().await.iter_mut() {
            entry.expires_at -= 1;
            first.clone_from(challenge);
        }
        for client in 0..128 {
            for _ in 0..CHALLENGES_PER_CLIENT_MIN {
                init([114, client]).await;
            }
        }
        assert_eq!(state.inner.challenges.lock().await.len(), 512);

        for client in 0..50 {
            assert_eq!(init([115, client]).await, StatusCode::OK);
        }
        let challenges = state.inner.challenges.lock().await;
        assert_eq!(challenges.len(), 512);
        assert!(challenges.contains_key(&first));
    }

    #[test]
    fn uploads_leave_room_for_reading() {
        for (requests, uploads) in [
            (1, 1),
            (2, 1),
            (3, 2),
            (4, 3),
            (5, 3),
            (6, 4),
            (7, 5),
            (8, 6),
            (64, 48),
        ] {
            let mut config = test_config();
            config.max_concurrent_api_requests = requests;
            let state = AppState::new(config);
            let open: Vec<_> = (0..requests)
                .map_while(|client| UploadSlot::acquire(&state, &client.to_string()).ok())
                .collect();
            assert_eq!(open.len(), uploads, "{requests}");
        }
    }

    /// Few large notes and many small ones each stay below half; only their sum does not.
    #[test]
    fn a_half_empty_store_refuses_nobody() {
        let mut config = test_config();
        config.max_note_storage_bytes = 1_000_000;
        config.max_notes = 100;
        let mut notes = NoteStore::default();
        for n in 0..40 {
            notes.entries.insert(
                n.to_string(),
                NoteEntry {
                    blob: String::new(),
                    view_token_hash: [0; 32],
                    expires_at: 2_000,
                },
            );
        }
        let mut charge = |bytes, used| notes.charge_client("busy", bytes, used, &config, 1_000);
        assert_eq!(charge(10_000, 4_000), Ok(()));
        assert_eq!(charge(120_000, 14_000), Ok(()));
        assert!(
            charge(120_000, 400_000).is_err(),
            "more than half of the bytes"
        );
    }

    #[tokio::test]
    async fn a_challenge_is_judged_by_the_arrival_of_the_request_not_the_end_of_its_upload() {
        let mut config = test_config();
        config.challenge_ttl_secs = 2;
        let state = AppState::new(config);
        let app = build_router(state.clone());
        let (challenge, spec) = init_once(&app, "create").await;
        let blob = fake_aes_blob(b"slow upload");
        let body = json!({
            "alg": NOTE_ALG, "challenge": challenge, "ttl": NOTE_TTLS[0], "blob": blob,
            "nonce": solve_pow_for_create(&challenge, spec, NOTE_TTLS[0], &blob),
            "view_token": test_view_token()
        })
        .to_string();
        let (mut sender, channel) = Channel::<Bytes>::new(1);
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/notes")
            .extension(test_peer())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::new(channel))
            .unwrap();
        let upload = tokio::spawn(app.clone().oneshot(request));
        tokio::time::sleep(Duration::from_millis(3100)).await;
        state.cleanup_expired(now_ts()).await;
        sender.send_data(Bytes::from(body)).await.unwrap();
        drop(sender);
        assert_eq!(
            upload.await.unwrap().unwrap().status(),
            StatusCode::OK,
            "the upload began while the challenge was valid"
        );
    }

    #[tokio::test]
    async fn a_note_that_expires_while_the_read_waits_is_not_returned() {
        let state = AppState::new(test_config());
        let app = build_router(state.clone());
        let (_, body) = create_test_note(&app, &fake_aes_blob(b"about to expire")).await;
        let nid = body["nid"].as_str().unwrap().to_owned();
        let mut notes = state.inner.notes.lock().await;
        notes.entries.get_mut(&nid).unwrap().expires_at = now_ts() + 1;
        let read = tokio::spawn({
            let (app, nid) = (app.clone(), nid.clone());
            async move { open_view(&app, &nid).await.status() }
        });
        tokio::time::sleep(Duration::from_millis(2100)).await;
        drop(notes);
        assert_eq!(read.await.unwrap(), StatusCode::GONE);
    }

    #[tokio::test]
    async fn an_abandoned_verification_keeps_its_permit_until_the_work_ends() {
        let mut config = test_config();
        config.pow_verify_concurrency = 1;
        let state = AppState::new(config);
        let entry = ChallengeEntry {
            client_key: String::new(),
            scope: PowScope::Create,
            challenge_bytes: vec![1; CHALLENGE_BYTES],
            spec: PowSpec {
                bits: 1,
                rounds: 1,
                m_kib: POW_ARGON2_M_KIB_MAX,
                t_cost: 2,
            },
            expires_at: u64::MAX,
        };
        let verification = verify_pow(
            &state,
            &entry,
            (0..).take(POW_NONCE_BYTES).collect(),
            [0; 32],
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), verification)
                .await
                .is_err(),
            "the evaluation must outlast the abandoned request"
        );
        let permits = &state.inner.pow_verify_permits;
        assert_eq!(permits.available_permits(), 0, "Argon2id is still running");
        let _finished = tokio::time::timeout(Duration::from_secs(60), permits.acquire())
            .await
            .expect("the permit returns when the work ends")
            .unwrap();
    }

    #[test]
    fn one_client_cannot_fill_the_store() {
        let mut config = test_config();
        config.max_note_storage_bytes = 64 * 1024 * 1024;
        config.max_notes = 50_000;
        for blob_bytes in [100, 43_728, 20 * 1024 * 1024] {
            let mut notes = NoteStore::default();
            let store = |notes: &mut NoteStore, client: &str, nid: String, now: u64| {
                notes.charge_client(client, blob_bytes, notes.blob_bytes, &config, now)?;
                notes.blob_bytes += blob_bytes;
                notes.entries.insert(
                    nid,
                    NoteEntry {
                        blob: String::new(),
                        view_token_hash: [0; 32],
                        expires_at: now + NOTE_TTLS[1],
                    },
                );
                Ok::<(), u64>(())
            };
            // Thirty attempts a minute for a day, so no note expires meanwhile.
            let mut refused = 0;
            for attempt in 0..30 * 60 * 24 {
                let now = 1_000_000 + attempt * 2;
                refused +=
                    u64::from(store(&mut notes, "greedy", format!("g{attempt}"), now).is_err());
            }
            assert!(refused > 0, "{blob_bytes}");
            let full = (notes.blob_bytes as f64 / config.max_note_storage_bytes as f64)
                .max(notes.entries.len() as f64 / config.max_notes as f64);
            assert!(full <= 0.7, "{blob_bytes}: one client filled {full}");
            let now = 1_000_000 + 24 * 3600;
            assert_eq!(store(&mut notes, "other", "o".to_owned(), now), Ok(()));
            // Whoever stores little is forgotten at once.
            assert!(
                blob_bytes > 100
                    || notes.clients["other"].left(config.max_note_storage_bytes, now + 5) == 0
            );
        }
    }

    #[test]
    fn a_stored_share_is_forgotten_within_a_day_whatever_the_limit_becomes() {
        let day = 24 * 3600;
        for (counted_under, limit) in [
            (64 << 20, 64 << 20),
            (300_000, 300_000),
            (64 << 20, 1 << 20),
            (1 << 20, 64 << 20),
        ] {
            let share = StoredShare {
                bytes: counted_under / 2,
                counted_at: 1000,
            };
            assert!(share.left(limit, 1000 + 60) > 0);
            assert_eq!(share.left(limit, 1000 + day - 60), 0, "{limit}");
        }
    }

    #[tokio::test]
    async fn creation_gets_harder_as_the_store_fills() {
        let blob = fake_aes_blob(b"fill level");
        let mut config = test_config();
        config.pow_bits_create_max = 5;
        config.max_note_storage_bytes = blob.len() * 10;
        config.rate_limits.create_per_minute = 0;
        let state = AppState::new(config);
        let app = build_router(state.clone());
        let mut bits = Vec::new();
        for _ in 0..10 {
            state.inner.challenges.lock().await.clear();
            bits.push(init_once(&app, "create").await.1.bits);
            assert_eq!(create_test_note(&app, &blob).await.0, StatusCode::OK);
        }
        assert_eq!(bits, [1, 1, 1, 1, 1, 2, 2, 2, 3, 4]);
        assert_eq!(
            init_once(&app, "view").await.1.bits,
            1,
            "reading stays easy"
        );
    }

    #[tokio::test]
    async fn request_body_limit_applies_before_json_parsing() {
        let mut config = test_config();
        config.max_blob_bytes = 100;
        let app = build_router(AppState::new(config));
        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "padding": "x".repeat(JSON_BODY_OVERHEAD_BYTES + 101)
            })),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["error"]["code"], "body_too_large");
    }

    #[tokio::test]
    async fn signatures_bind_status_method_target_nonce_and_request_body() {
        use ed25519_dalek::Signature;
        let key = SigningKey::from_bytes(&[7; 32]);
        let verify_key = key.verifying_key();
        let app = build_router(AppState::with_signing_key(test_config(), Some(key)));
        let request_id = URL_SAFE_NO_PAD.encode([1; 16]);
        let target = "/api/v1/init?scope=invalid";
        let request_body = b"{}";
        let request = Request::builder()
            .method(Method::GET)
            .uri(target)
            .extension(test_peer())
            .header(REQUEST_ID_HEADER, &request_id)
            .body(Body::from(request_body.as_slice()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let signature = Signature::from_slice(
            &URL_SAFE_NO_PAD
                .decode(response.headers()[SIGNATURE_V2_HEADER].as_bytes())
                .unwrap(),
        )
        .unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let request_hash = URL_SAFE_NO_PAD.encode(sha256_bytes(request_body));
        let message = response_signature_message(
            "GET",
            target,
            &request_id,
            &request_hash,
            StatusCode::BAD_REQUEST,
            &body,
        );
        assert!(verify_key.verify_strict(&message, &signature).is_ok());
        for mutated in [
            response_signature_message(
                "POST",
                target,
                &request_id,
                &request_hash,
                StatusCode::BAD_REQUEST,
                &body,
            ),
            response_signature_message(
                "GET",
                "/info",
                &request_id,
                &request_hash,
                StatusCode::BAD_REQUEST,
                &body,
            ),
            response_signature_message(
                "GET",
                target,
                "another-request",
                &request_hash,
                StatusCode::BAD_REQUEST,
                &body,
            ),
            response_signature_message(
                "GET",
                target,
                &request_id,
                "another-body",
                StatusCode::BAD_REQUEST,
                &body,
            ),
            response_signature_message(
                "GET",
                target,
                &request_id,
                &request_hash,
                StatusCode::OK,
                &body,
            ),
            response_signature_message(
                "GET",
                target,
                &request_id,
                &request_hash,
                StatusCode::BAD_REQUEST,
                b"tampered",
            ),
        ] {
            assert!(verify_key.verify_strict(&mutated, &signature).is_err());
        }
    }

    #[tokio::test]
    async fn server_signature_matches_the_frontend_interoperability_vector() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/signed-response.json")).unwrap();
        let mut config = test_config();
        // The passport carries the start time; keep the signed vector deterministic.
        config.publish_passport = false;
        let app = build_router(AppState::with_signing_key(
            config,
            Some(SigningKey::from_bytes(&[7; 32])),
        ));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/info")
                    .extension(test_peer())
                    .header(
                        REQUEST_ID_HEADER,
                        fixture["context"]["requestId"].as_str().unwrap(),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.headers()[SIGNATURE_V2_HEADER],
            fixture["signature"].as_str().unwrap()
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], fixture["body"].as_str().unwrap().as_bytes());
    }

    #[tokio::test]
    async fn cors_supports_signed_requests_from_an_offline_frontend() {
        let app = build_router(AppState::new(test_config()));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/api/v1/notes")
                    .header(header::ORIGIN, "null")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(
                        header::ACCESS_CONTROL_REQUEST_HEADERS,
                        "content-type,x-secnote-request-id",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS]
                .to_str()
                .unwrap()
                .contains(REQUEST_ID_HEADER)
        );
    }

    #[tokio::test]
    async fn happy_path_read_once_then_gone() {
        let state = AppState::new(test_config());
        let app = build_router(state);

        let (challenge, bits) = init_once(&app, "create").await;
        let blob = fake_aes_blob(b"nonce_and_ciphertext");
        let ttl = 43_200u64;
        let nonce = solve_pow_for_create(&challenge, bits, ttl, &blob);

        let (send_status, _, send_body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": ttl,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;

        assert_eq!(send_status, StatusCode::OK);
        assert_eq!(send_body["ok"], Value::Bool(true));
        let nid = send_body["nid"].as_str().expect("nid should exist");

        let (view_challenge, view_bits) = init_once(&app, "view").await;
        let view_nonce = solve_pow_for_view(&view_challenge, view_bits, nid);
        let (view_status, _, view_body) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/notes/{nid}/view"),
            Some(json!({
                "challenge": view_challenge,
                "nonce": view_nonce,
                "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(view_status, StatusCode::OK);
        assert_eq!(view_body["ok"], Value::Bool(true));
        assert_eq!(view_body["deleted"], Value::Bool(true));

        let (view_challenge2, view_bits2) = init_once(&app, "view").await;
        let view_nonce2 = solve_pow_for_view(&view_challenge2, view_bits2, nid);
        let (view_status2, _, view_body2) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/notes/{nid}/view"),
            Some(json!({
                "challenge": view_challenge2,
                "nonce": view_nonce2,
                "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(view_status2, StatusCode::GONE);
        assert_eq!(
            view_body2["error"]["code"],
            Value::String("gone".to_owned())
        );
    }

    #[tokio::test]
    async fn security_headers_are_present_and_restrictive() {
        let state = AppState::new(test_config());
        let app = build_router(state);

        let (status, headers, _) = send_json(&app, Method::GET, "/info", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(header::STRICT_TRANSPORT_SECURITY),
            Some(&HeaderValue::from_static("max-age=63072000"))
        );
        assert_eq!(
            headers.get(header::X_FRAME_OPTIONS),
            Some(&HeaderValue::from_static("DENY"))
        );
        assert_eq!(
            headers.get(header::CONTENT_SECURITY_POLICY),
            Some(&HeaderValue::from_static(
                "default-src 'none'; script-src 'self'; worker-src 'self'; child-src 'none'; frame-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; manifest-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'"
            ))
        );
    }

    #[tokio::test]
    async fn invalid_ttl_rejected() {
        let state = AppState::new(test_config());
        let app = build_router(state);

        let (challenge, bits) = init_once(&app, "create").await;
        let blob = fake_aes_blob(b"ciphertext");
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);

        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 60,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"]["code"],
            Value::String("invalid_ttl".to_owned())
        );
    }

    #[tokio::test]
    async fn invalid_alg_rejected() {
        let state = AppState::new(test_config());
        let app = build_router(state);

        let (challenge, bits) = init_once(&app, "create").await;
        let blob = fake_aes_blob(b"ciphertext");
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);

        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-128-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"]["code"],
            Value::String("invalid_alg".to_owned())
        );
    }

    #[tokio::test]
    async fn oversized_blob_rejected() {
        let mut cfg = test_config();
        cfg.max_blob_bytes = 10;
        let state = AppState::new(cfg);
        let app = build_router(state);

        let (challenge, bits) = init_once(&app, "create").await;
        let blob = fake_aes_blob(b"this_is_longer_than_ten_bytes");
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);

        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;

        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            body["error"]["code"],
            Value::String("blob_too_large".to_owned())
        );
    }

    #[tokio::test]
    async fn plaintext_too_large_rejected() {
        let state = AppState::new(test_config());
        let app = build_router(state);

        let (challenge, bits) = init_once(&app, "create").await;
        let oversized_plaintext = vec![b'a'; 32769];
        let blob = fake_aes_blob(&oversized_plaintext);
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);

        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;

        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            body["error"]["code"],
            Value::String("plaintext_too_large".to_owned())
        );
    }

    #[tokio::test]
    async fn payload_bound_pow_rejects_mutated_blob() {
        let state = AppState::new(test_config());
        let app = build_router(state);
        let blob_a = fake_aes_blob(b"blob_a");
        let blob_b = fake_aes_blob(b"blob_b");

        // A low-difficulty proof can also satisfy another payload by chance; pick a challenge
        // where it does not, so the assertion below is about binding, not luck.
        let (challenge, nonce) = loop {
            let (challenge, spec) = init_once(&app, "create").await;
            let nonce = solve_pow_for_create(&challenge, spec, 43_200, &blob_a);
            let challenge_bytes = URL_SAFE_NO_PAD.decode(&challenge).unwrap();
            let nonce_bytes = URL_SAFE_NO_PAD.decode(&nonce).unwrap();
            let other = payload_hash_for_create(43_200, &blob_b);
            if !verify_pow_argon2id(&challenge_bytes, &nonce_bytes, &other, &spec).unwrap() {
                break (challenge, nonce);
            }
        };

        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob_b,
                "view_token": test_view_token()
            })),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"]["code"],
            Value::String("invalid_pow".to_owned())
        );

        // The rejected proof burned the challenge: the genuine payload cannot reuse it.
        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob_a,
                "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"]["code"],
            Value::String("invalid_challenge".to_owned())
        );
    }

    #[tokio::test]
    async fn pow_challenges_are_bound_to_endpoint_scope() {
        let state = AppState::new(test_config());
        let app = build_router(state);

        let (view_challenge, view_bits) = init_once(&app, "view").await;
        let blob = fake_aes_blob(b"wrong_scope_create");
        let create_nonce = solve_pow_for_create(&view_challenge, view_bits, 43_200, &blob);
        let (create_status, _, create_body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": view_challenge,
                "nonce": create_nonce,
                "ttl": 43200,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(create_status, StatusCode::BAD_REQUEST);
        assert_eq!(
            create_body["error"]["code"],
            Value::String("challenge_scope_mismatch".to_owned())
        );

        let (challenge, bits) = init_once(&app, "create").await;
        let blob = fake_aes_blob(b"valid_note_for_scope_test");
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);
        let (send_status, _, send_body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(send_status, StatusCode::OK);
        let nid = send_body["nid"]
            .as_str()
            .expect("nid should exist")
            .to_owned();

        let (create_challenge, create_bits) = init_once(&app, "create").await;
        let view_nonce = solve_pow_for_view(&create_challenge, create_bits, &nid);
        let (view_status, _, view_body) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/notes/{nid}/view"),
            Some(json!({
                "challenge": create_challenge,
                "nonce": view_nonce,
                "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(view_status, StatusCode::BAD_REQUEST);
        assert_eq!(
            view_body["error"]["code"],
            Value::String("challenge_scope_mismatch".to_owned())
        );
    }

    #[tokio::test]
    async fn invalid_view_token_does_not_burn_note() {
        let state = AppState::new(test_config());
        let app = build_router(state);

        let (challenge, bits) = init_once(&app, "create").await;
        let blob = fake_aes_blob(b"nonce_and_ciphertext");
        let ttl = 43_200u64;
        let nonce = solve_pow_for_create(&challenge, bits, ttl, &blob);

        let (send_status, _, send_body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": ttl,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(send_status, StatusCode::OK);
        let nid = send_body["nid"]
            .as_str()
            .expect("nid should exist")
            .to_owned();

        let (bad_view_challenge, bad_view_bits) = init_once(&app, "view").await;
        let bad_view_nonce = solve_pow_for_view(&bad_view_challenge, bad_view_bits, &nid);
        let wrong_token = URL_SAFE_NO_PAD.encode(vec![0x44u8; 32]);
        let (bad_status, _, bad_body) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/notes/{nid}/view"),
            Some(json!({
                "challenge": bad_view_challenge,
                "nonce": bad_view_nonce,
                "view_token": wrong_token
            })),
        )
        .await;
        assert_eq!(bad_status, StatusCode::GONE);
        assert_eq!(bad_body["error"]["code"], Value::String("gone".to_owned()));

        let (good_view_challenge, good_view_bits) = init_once(&app, "view").await;
        let good_view_nonce = solve_pow_for_view(&good_view_challenge, good_view_bits, &nid);
        let (good_status, _, good_body) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/notes/{nid}/view"),
            Some(json!({
                "challenge": good_view_challenge,
                "nonce": good_view_nonce,
                "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(good_status, StatusCode::OK);
        assert_eq!(good_body["ok"], Value::Bool(true));
    }

    #[tokio::test]
    async fn wrong_pow_leads_to_a_short_ban_with_retry_after() {
        let mut cfg = test_config();
        cfg.ban_short_secs = 600;
        let state = AppState::new(cfg);
        let app = build_router(state);

        for _ in 0..3 {
            let (challenge, bits) = init_once(&app, "create").await;
            let challenge_bytes = URL_SAFE_NO_PAD
                .decode(challenge)
                .expect("challenge must decode");
            let blob = fake_aes_blob(b"ciphertext");
            let ttl = 43_200u64;
            let wrong_nonce = URL_SAFE_NO_PAD
                .decode(unsolved_nonce(
                    &URL_SAFE_NO_PAD.encode(&challenge_bytes),
                    bits,
                    &payload_hash_for_create(ttl, &blob),
                ))
                .unwrap();

            let (status, _, body) = send_json(
                &app,
                Method::POST,
                "/api/v1/notes",
                Some(json!({
                    "alg": "aes-256-gcm",
                    "challenge": URL_SAFE_NO_PAD.encode(challenge_bytes.clone()),
                    "nonce": URL_SAFE_NO_PAD.encode(wrong_nonce),
                    "ttl": ttl,
                    "blob": blob,
                    "view_token": test_view_token()
                })),
            )
            .await;

            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(
                body["error"]["code"],
                Value::String("invalid_pow".to_owned())
            );
        }

        let (status, headers, body) = send_json(&app, Method::GET, "/api/v1/init", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], Value::String("banned".to_owned()));
        assert!(headers.get(header::RETRY_AFTER).is_some());
    }

    #[tokio::test]
    async fn parallel_failures_do_not_extend_the_ban() {
        let state = AppState::new(test_config());
        for late in 0..20 {
            register_pow_failure(&state, "client", 1_000 + late).await;
        }
        let abuse = state.inner.abuse.lock().await;
        assert_eq!(
            abuse["client"].banned_until,
            1_002 + state.config().ban_short_secs,
            "the third failure decides"
        );
    }

    #[tokio::test]
    async fn challenge_expiry_is_enforced() {
        let mut cfg = test_config();
        cfg.challenge_ttl_secs = 1;
        let state = AppState::new(cfg);
        let app = build_router(state);

        let (challenge, bits) = init_once(&app, "create").await;
        let blob = fake_aes_blob(b"ciphertext");
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);

        tokio::time::sleep(Duration::from_secs(2)).await;

        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob,
                "view_token": test_view_token()
            })),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"]["code"],
            Value::String("challenge_expired".to_owned())
        );
    }

    #[tokio::test]
    async fn init_issues_distinct_challenges_for_same_ip_and_scope() {
        let cfg = test_config();
        let state = AppState::new(cfg);
        let app = build_router(state);

        let ip = "203.0.113.77";

        let (s1, _, b1) =
            send_json_as(&app, Method::GET, "/api/v1/init?scope=create", None, ip).await;
        assert_eq!(s1, StatusCode::OK);
        let challenge = b1["pow"]["challenge"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let bits = spec_from_init(&b1);

        let (s2, _, b2) =
            send_json_as(&app, Method::GET, "/api/v1/init?scope=create", None, ip).await;
        assert_eq!(s2, StatusCode::OK);
        let challenge2 = b2["pow"]["challenge"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let bits2 = spec_from_init(&b2);
        assert_ne!(challenge, challenge2);
        assert_eq!(bits, bits2);

        let blob = fake_aes_blob(b"same-ip-different-ua");
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);
        let (s3, _, b3) = send_json_as(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob,
                "view_token": test_view_token()
            })),
            ip,
        )
        .await;
        assert_eq!(s3, StatusCode::OK);
        assert_eq!(b3["ok"], Value::Bool(true));
    }

    #[tokio::test]
    async fn rate_limit_is_enforced_with_retry_after() {
        let mut cfg = test_config();
        cfg.rate_limits.init_per_minute = 1;
        let state = AppState::new(cfg);
        let app = build_router(state);

        let (status1, _, _) = send_json(&app, Method::GET, "/api/v1/init", None).await;
        assert_eq!(status1, StatusCode::OK);

        let (status2, headers2, body2) = send_json(&app, Method::GET, "/api/v1/init", None).await;
        assert_eq!(status2, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            body2["error"]["code"],
            Value::String("rate_limited".to_owned())
        );
        assert!(headers2.get(header::RETRY_AFTER).is_some());
    }

    #[tokio::test]
    async fn clients_behind_a_declared_proxy_are_limited_separately() {
        for (trusted, second_client) in [
            (Vec::new(), StatusCode::TOO_MANY_REQUESTS),
            (vec!["203.0.113.10".parse().unwrap()], StatusCode::OK),
        ] {
            let mut config = test_config();
            config.rate_limits.init_per_minute = 1;
            config.trusted_proxies = trusted;
            let app = build_router(AppState::new(config));
            for (forwarded, expected) in [
                ("198.51.100.1", StatusCode::OK),
                ("198.51.100.2", second_client),
                ("198.51.100.1", StatusCode::TOO_MANY_REQUESTS),
            ] {
                let request = Request::builder()
                    .uri("/api/v1/init")
                    .extension(test_peer())
                    .header("x-forwarded-for", forwarded)
                    .body(Body::empty())
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), expected, "{forwarded}");
            }
        }
    }

    #[tokio::test]
    async fn info_endpoint_returns_anonymous_aggregate_data() {
        let state = AppState::new(test_config());
        let app = build_router(state);

        let (status, _, body) = send_json(&app, Method::GET, "/info", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["notes"].is_u64());
        assert!(body["ram_usage"].is_string());
        assert!(
            body["ram_usage"]
                .as_str()
                .unwrap_or_default()
                .ends_with(" mb")
        );
    }

    #[tokio::test]
    async fn e2e_read_once_is_atomic_under_parallel_view_requests() {
        let mut cfg = test_config();
        cfg.challenge_ttl_secs = 60;
        cfg.rate_limits = RateLimits {
            init_per_minute: 1_000,
            create_per_minute: 1_000,
            view_per_minute: 1_000,
        };
        let state = AppState::new(cfg);
        let app = build_router(state);

        let create_ip = "203.0.113.20";
        let (challenge, bits, _) = {
            let (status, _, body) = send_json_as(
                &app,
                Method::GET,
                "/api/v1/init?scope=create",
                None,
                create_ip,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            (
                body["pow"]["challenge"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                spec_from_init(&body),
                body,
            )
        };
        let blob = fake_aes_blob(b"nonce_and_ciphertext_e2e");
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);
        let (send_status, _, send_body) = send_json_as(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": "aes-256-gcm",
                "challenge": challenge,
                "nonce": nonce,
                "ttl": 43200,
                "blob": blob,
                "view_token": test_view_token()
            })),
            create_ip,
        )
        .await;
        assert_eq!(send_status, StatusCode::OK);
        let nid = send_body["nid"]
            .as_str()
            .expect("nid must exist")
            .to_owned();

        let mut tasks: Vec<tokio::task::JoinHandle<StatusCode>> = Vec::new();
        for idx in 0..20 {
            let app = app.clone();
            let nid = nid.clone();
            tasks.push(tokio::spawn(async move {
                let ip = format!("203.0.113.{}", 60 + idx);
                let (init_status, _, init_body) =
                    send_json_as(&app, Method::GET, "/api/v1/init?scope=view", None, &ip).await;
                assert_eq!(init_status, StatusCode::OK);
                let challenge = init_body["pow"]["challenge"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let bits = spec_from_init(&init_body);
                let nonce = solve_pow_for_view(&challenge, bits, &nid);
                let (status, _, _) = send_json_as(
                    &app,
                    Method::POST,
                    &format!("/api/v1/notes/{nid}/view"),
                    Some(json!({
                        "challenge": challenge,
                        "nonce": nonce,
                        "view_token": test_view_token()
                    })),
                    &ip,
                )
                .await;
                status
            }));
        }

        let mut ok_count = 0usize;
        let mut gone_count = 0usize;
        for task in tasks {
            let status = task.await.expect("task should not panic");
            if status == StatusCode::OK {
                ok_count += 1;
            } else if status == StatusCode::GONE {
                gone_count += 1;
            }
        }

        assert_eq!(ok_count, 1, "exactly one reader must get the note");
        assert_eq!(gone_count, 19, "all other readers must get gone");
    }

    #[tokio::test]
    async fn e2e_challenge_is_one_time_under_parallel_send_requests() {
        let mut cfg = test_config();
        cfg.challenge_ttl_secs = 60;
        cfg.rate_limits = RateLimits {
            init_per_minute: 1_000,
            create_per_minute: 1_000,
            view_per_minute: 1_000,
        };
        let state = AppState::new(cfg);
        let app = build_router(state);

        let ip = "203.0.113.20";
        let (challenge, bits): (String, PowSpec) = {
            let (status, _, body) =
                send_json_as(&app, Method::GET, "/api/v1/init?scope=create", None, ip).await;
            assert_eq!(status, StatusCode::OK);
            (
                body["pow"]["challenge"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                spec_from_init(&body),
            )
        };
        let blob = fake_aes_blob(b"nonce_and_ciphertext");
        let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);

        let mut tasks: Vec<tokio::task::JoinHandle<(StatusCode, String)>> = Vec::new();
        for _ in 0..2 {
            let app = app.clone();
            let challenge = challenge.clone();
            let nonce = nonce.clone();
            let blob = blob.clone();
            let ip = ip.to_owned();
            tasks.push(tokio::spawn(async move {
                let (status, _, body) = send_json_as(
                    &app,
                    Method::POST,
                    "/api/v1/notes",
                    Some(json!({
                        "alg": "aes-256-gcm",
                        "challenge": challenge,
                        "nonce": nonce,
                        "ttl": 43200,
                        "blob": blob,
                        "view_token": test_view_token()
                    })),
                    &ip,
                )
                .await;
                (
                    status,
                    body["error"]["code"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                )
            }));
        }

        let mut success_count = 0usize;
        let mut invalid_challenge_count = 0usize;
        for task in tasks {
            let (status, error_code) = task.await.expect("task should not panic");
            if status == StatusCode::OK {
                success_count += 1;
            } else if status == StatusCode::BAD_REQUEST && error_code == "invalid_challenge" {
                invalid_challenge_count += 1;
            }
        }

        assert_eq!(success_count, 1, "challenge must be consumed once");
        assert_eq!(
            invalid_challenge_count, 1,
            "second request must fail because challenge is one-time"
        );
    }

    #[tokio::test]
    async fn e2e_parallel_pow_and_send_requests_succeed() {
        let mut cfg = test_config();
        cfg.challenge_ttl_secs = 60;
        cfg.rate_limits = RateLimits {
            init_per_minute: 1_000,
            create_per_minute: 1_000,
            view_per_minute: 1_000,
        };
        let state = AppState::new(cfg);
        let app = build_router(state);

        let mut tasks: Vec<tokio::task::JoinHandle<(StatusCode, Option<String>)>> = Vec::new();
        for idx in 0..12 {
            let app = app.clone();
            tasks.push(tokio::spawn(async move {
                let ip = format!("203.0.114.{}", 10 + idx);
                let (init_status, _, init_body) =
                    send_json_as(&app, Method::GET, "/api/v1/init?scope=create", None, &ip).await;
                assert_eq!(init_status, StatusCode::OK);
                let challenge = init_body["pow"]["challenge"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let bits = spec_from_init(&init_body);
                let blob = fake_aes_blob(format!("cipher-{idx}").as_bytes());
                let nonce = solve_pow_for_create(&challenge, bits, 43_200, &blob);

                let (status, _, body) = send_json_as(
                    &app,
                    Method::POST,
                    "/api/v1/notes",
                    Some(json!({
                        "alg": "aes-256-gcm",
                        "challenge": challenge,
                        "nonce": nonce,
                        "ttl": 43200,
                        "blob": blob,
                        "view_token": test_view_token()
                    })),
                    &ip,
                )
                .await;
                (status, body["nid"].as_str().map(str::to_owned))
            }));
        }

        let mut success_count = 0usize;
        for task in tasks {
            let (status, nid) = task.await.expect("task should not panic");
            if status == StatusCode::OK && nid.is_some() {
                success_count += 1;
            }
        }

        assert_eq!(
            success_count, 12,
            "all parallel PoW+send flows must succeed"
        );
    }

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Argon2id ticket with several rounds, to exercise multi-solution proofs.
    fn test_config_rounds() -> AppConfig {
        let mut config = test_config();
        config.pow_rounds_create = 2;
        config.pow_rounds_view = 2;
        config.challenge_ttl_secs = 60;
        config
    }

    async fn post_note(
        app: &Router,
        challenge: &str,
        nonce: &str,
        blob: &str,
    ) -> (StatusCode, Value) {
        let (status, _, body) = send_json(
            app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": NOTE_ALG, "challenge": challenge, "nonce": nonce, "ttl": NOTE_TTLS[0],
                "blob": blob, "view_token": test_view_token()
            })),
        )
        .await;
        (status, body)
    }

    async fn read_note(app: &Router, nid: &str) -> (StatusCode, Value) {
        let (challenge, spec) = init_once(app, "view").await;
        let nonce = solve_pow_for_view(&challenge, spec, nid);
        let (status, _, body) = send_json(
            app,
            Method::POST,
            &format!("/api/v1/notes/{nid}/view"),
            Some(json!({
                "challenge": challenge, "nonce": nonce, "view_token": test_view_token()
            })),
        )
        .await;
        (status, body)
    }

    #[test]
    fn argon2id_matches_the_rfc_9106_test_vector() {
        // RFC 9106 §5.3: Argon2id, m=32 KiB, t=3, p=4, 32-byte tag, with secret K and data X.
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap())
            .output_len(32)
            .build()
            .unwrap();
        let hasher =
            Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params)
                .unwrap();
        let mut tag = [0u8; 32];
        hasher
            .hash_password_into(&[0x01; 32], &[0x02; 16], &mut tag)
            .unwrap();
        assert_eq!(
            hex_lower(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn argon2id_pow_matches_the_frontend_interoperability_vector() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/pow-argon2id-vector.json"))
                .unwrap();
        assert_eq!(fixture["alg"], POW_ALG_ARGON2ID);
        assert_eq!(
            fixture["salt_domain"].as_str().unwrap().as_bytes(),
            POW_ARGON2_SALT_DOMAIN
        );
        let challenge = URL_SAFE_NO_PAD
            .decode(fixture["challenge"].as_str().unwrap())
            .unwrap();
        let ttl = fixture["create"]["ttl"].as_u64().unwrap();
        let blob = fixture["create"]["blob"].as_str().unwrap();
        let payload_hash = payload_hash_for_create(ttl, blob);
        assert_eq!(
            hex_lower(&payload_hash),
            fixture["payload_hash_hex"].as_str().unwrap()
        );
        let salt = argon2_pow_salt(&challenge, &payload_hash);
        assert_eq!(hex_lower(&salt), fixture["salt_hex"].as_str().unwrap());

        let m_kib = fixture["params"]["m_kib"].as_u64().unwrap() as u32;
        let t_cost = fixture["params"]["t"].as_u64().unwrap() as u32;
        for case in fixture["cases"].as_array().unwrap() {
            let nonce = URL_SAFE_NO_PAD
                .decode(case["nonce"].as_str().unwrap())
                .unwrap();
            let tag = argon2_pow_tag(&nonce, &salt, m_kib, t_cost).unwrap();
            assert_eq!(hex_lower(&tag), case["tag_hex"].as_str().unwrap());
        }

        let solved = &fixture["solved"];
        let spec = PowSpec {
            bits: solved["bits"].as_u64().unwrap() as u8,
            rounds: solved["rounds"].as_u64().unwrap() as u8,
            m_kib,
            t_cost,
        };
        let nonce = URL_SAFE_NO_PAD
            .decode(solved["nonce"].as_str().unwrap())
            .unwrap();
        assert!(verify_pow_argon2id(&challenge, &nonce, &payload_hash, &spec).unwrap());

        // One extra bit of difficulty, a different payload, or a repeated solution all fail.
        let harder = PowSpec {
            bits: spec.bits + 1,
            ..spec
        };
        assert!(!verify_pow_argon2id(&challenge, &nonce, &payload_hash, &harder).unwrap());
        let other_payload = payload_hash_for_create(ttl + 1, blob);
        assert!(!verify_pow_argon2id(&challenge, &nonce, &other_payload, &spec).unwrap());
        let repeated: Vec<u8> = [&nonce[..8], &nonce[..8]].concat();
        assert!(!verify_pow_argon2id(&challenge, &repeated, &payload_hash, &spec).unwrap());
        assert!(!verify_pow_argon2id(&challenge, &nonce[..8], &payload_hash, &spec).unwrap());
    }

    #[test]
    fn nonce_chunks_must_be_pairwise_distinct() {
        assert!(pow_nonce_chunks_are_distinct(&[
            1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0
        ]));
        assert!(!pow_nonce_chunks_are_distinct(&[7u8; 16]));
        assert!(pow_nonce_chunks_are_distinct(&[7u8; 8]));
    }

    #[test]
    fn legacy_pow_settings_are_rejected_instead_of_clamped() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert!(check_pow_env(env(&[])).is_ok());
        assert!(check_pow_env(env(&[("POW_ALG", "argon2id")])).is_ok());
        assert!(check_pow_env(env(&[("POW_ALG", " ARGON2ID ")])).is_ok());
        assert!(check_pow_env(env(&[("POW_BITS_CREATE", "12"), ("POW_BITS_VIEW", "3")])).is_ok());
        let err = check_pow_env(env(&[("POW_ALG", "sha256")])).unwrap_err();
        assert!(
            err.contains("POW_ALG") && err.contains("docs/pow-spec.md"),
            "{err}"
        );
        for name in POW_BITS_ENV_VARS {
            let pairs: &'static [(&'static str, &'static str)] =
                Box::leak(vec![(name, "17")].into_boxed_slice());
            let err = check_pow_env(env(pairs)).unwrap_err();
            assert!(err.starts_with(name), "{err}");
        }
    }

    #[test]
    fn settings_that_do_not_parse_are_refused_instead_of_replaced_by_defaults() {
        let config = |name: &'static str, value: &'static str| {
            AppConfig::from_vars(move |asked| (asked == name).then(|| value.to_owned()))
        };
        for (name, value) in [
            ("MAX_FILE_BYTES", "5MB"),
            ("RATE_CREATE_PER_MIN", "ten"),
            ("RATE_INIT_PER_MIN", "-1"),
            ("POW_BITS", "lots"),
            ("POW_BITS_MAX", "lots"),
            ("PUBLISH_PASSPORT", "maybe"),
            ("TRUSTED_PROXIES", "10.0.0.1, proxy"),
        ] {
            let error = config(name, value).unwrap_err();
            assert!(error.starts_with(name), "{error}");
        }
        assert_eq!(
            config("MAX_FILE_BYTES", " 5000 ").unwrap().max_file_bytes,
            5000
        );
        assert_eq!(config("MAX_FILE_BYTES", "").unwrap().max_file_bytes, 0);
        for (value, lifetime) in [("5", 30), ("150", 150), ("604800", 86_400)] {
            let config = config("CHALLENGE_TTL_SECS", value).unwrap();
            assert_eq!(
                config.challenge_ttl_secs, lifetime,
                "clients cannot use {value}"
            );
        }
        assert_eq!(config("POW_BITS", "5").unwrap().pow_bits_create, 5);
        assert!(!config("PUBLISH_PASSPORT", "off").unwrap().publish_passport);
        assert_eq!(
            config("TRUSTED_PROXIES", "10.0.0.1, fd00::/8")
                .unwrap()
                .trusted_proxies
                .len(),
            2
        );
        let defaults = AppConfig::from_vars(|_| None).unwrap();
        assert!(defaults.trusted_proxies.is_empty());
        assert_eq!(defaults.rate_limits.create_per_minute, 30);
    }

    #[tokio::test]
    async fn init_advertises_the_argon2id_scheme_and_file_limits() {
        let app = build_router(AppState::new(test_config_rounds()));
        let (status, _, body) = send_json(&app, Method::GET, "/api/v1/init", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["pow"]["alg"], POW_ALG_ARGON2ID);
        assert_eq!(body["pow"]["scope"], "create");
        assert_eq!(body["pow"]["rounds"], json!(2));
        assert_eq!(
            body["pow"]["params"],
            json!({ "m_kib": 256, "t": 1, "p": 1, "tag_bytes": 32, "nonce_bytes": 8 })
        );
        assert_eq!(body["limits"]["max_file_bytes"], json!(0));
        assert_eq!(body["limits"]["max_plaintext_bytes"], json!(32768));
        assert_eq!(body["limits"]["max_blob_bytes"], json!(48 * 1024));
        let (_, _, info) = send_json(&app, Method::GET, "/info", None).await;
        assert_eq!(info["max_file_bytes"], json!(0));
    }

    #[tokio::test]
    async fn argon2id_round_trip_binds_payload_rounds_and_length() {
        let app = build_router(AppState::new(test_config_rounds()));
        let blob = fake_aes_blob(b"argon2id round trip");
        let ttl = NOTE_TTLS[0];

        // A proof for one blob does not transfer to another (pick a challenge where it does
        // not hold by chance at this low test difficulty).
        let other_blob = fake_aes_blob(b"argon2id other blob");
        let (challenge, nonce) = loop {
            let (challenge, spec) = init_once(&app, "create").await;
            assert_eq!(spec.rounds, 2);
            let nonce = solve_pow_for_create(&challenge, spec, ttl, &blob);
            let other = payload_hash_for_create(ttl, &other_blob);
            if !verify_pow_argon2id(
                &URL_SAFE_NO_PAD.decode(&challenge).unwrap(),
                &URL_SAFE_NO_PAD.decode(&nonce).unwrap(),
                &other,
                &spec,
            )
            .unwrap()
            {
                break (challenge, nonce);
            }
        };
        assert_eq!(URL_SAFE_NO_PAD.decode(&nonce).unwrap().len(), 16);
        let (status, body) = post_note(&app, &challenge, &nonce, &other_blob).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_pow");

        // Repeating one solution for both rounds is not two solutions.
        let (challenge, spec) = init_once(&app, "create").await;
        let nonce = solve_pow_for_create(&challenge, spec, ttl, &blob);
        let nonce_bytes = URL_SAFE_NO_PAD.decode(&nonce).unwrap();
        let first = &nonce_bytes[..8];
        let repeated = URL_SAFE_NO_PAD.encode([first, first].concat());
        let (status, body) = post_note(&app, &challenge, &repeated, &blob).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_pow");

        // A single-round nonce has the wrong length for a two-round ticket; a malformed
        // nonce does not cost a verification and leaves the challenge usable.
        let (challenge, spec) = init_once(&app, "create").await;
        let nonce = solve_pow_for_create(&challenge, spec, ttl, &blob);
        let first = &URL_SAFE_NO_PAD.decode(&nonce).unwrap()[..8];
        let (status, body) =
            post_note(&app, &challenge, &URL_SAFE_NO_PAD.encode(first), &blob).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_nonce");

        // The genuine proof creates the note; the challenge is then consumed.
        let (status, body) = post_note(&app, &challenge, &nonce, &blob).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let nid = body["nid"].as_str().unwrap().to_owned();
        let (status, body) = post_note(&app, &challenge, &nonce, &blob).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_challenge");

        // Reading uses the view scope with its own rounds and the nid-bound payload hash.
        let (status, body) = read_note(&app, &nid).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["blob"], Value::String(blob.clone()));
        assert_eq!(body["deleted"], Value::Bool(true));
        assert_eq!(read_note(&app, &nid).await.0, StatusCode::GONE);
    }

    #[tokio::test]
    async fn a_rejected_proof_burns_the_challenge() {
        let app = build_router(AppState::new(test_config_rounds()));
        let blob = fake_aes_blob(b"burned challenge");
        let (challenge, spec) = init_once(&app, "create").await;
        let wrong = unsolved_nonce(
            &challenge,
            spec,
            &payload_hash_for_create(NOTE_TTLS[0], &blob),
        );
        let (status, body) = post_note(&app, &challenge, &wrong, &blob).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_pow");
        let right = solve_pow_for_create(&challenge, spec, NOTE_TTLS[0], &blob);
        let (status, body) = post_note(&app, &challenge, &right, &blob).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_challenge");
    }

    #[tokio::test]
    async fn argon2id_wrong_proof_counts_as_pow_failure() {
        let mut cfg = test_config_rounds();
        cfg.ban_short_secs = 600;
        let app = build_router(AppState::new(cfg));
        let blob = fake_aes_blob(b"argon2id wrong proof");
        let payload_hash = payload_hash_for_create(NOTE_TTLS[0], &blob);
        for _ in 0..3 {
            let (challenge, spec) = init_once(&app, "create").await;
            let garbage = unsolved_nonce(&challenge, spec, &payload_hash);
            let (status, body) = post_note(&app, &challenge, &garbage, &blob).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body["error"]["code"], "invalid_pow");
        }
        let (status, _, body) = send_json(&app, Method::GET, "/api/v1/init", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "banned");
    }

    #[test]
    fn file_budget_extends_the_effective_limits() {
        let mut config = test_config();
        assert_eq!(config.effective_max_plaintext_bytes(), 32768);
        assert_eq!(config.effective_max_blob_bytes(), 48 * 1024);
        assert_eq!(config.request_timeout(), Duration::from_secs(10));
        assert_eq!(config.signed_response_limit(), SIG_BODY_LIMIT_MIN);
        config.max_file_bytes = 1_000_000;
        let plaintext = 32768 + FILE_ENVELOPE_OVERHEAD_BYTES + 1_000_000;
        assert_eq!(config.effective_max_plaintext_bytes(), plaintext);
        assert_eq!(
            config.effective_max_blob_bytes(),
            (NOTE_NONCE_BYTES + NOTE_TAG_BYTES + plaintext) * 4 / 3 + 1
        );
        assert_eq!(
            config.signed_response_limit(),
            config.effective_max_blob_bytes() + JSON_BODY_OVERHEAD_BYTES
        );
        assert_eq!(
            config.request_timeout(),
            Duration::from_secs(DEFAULT_UPLOAD_TIMEOUT_SECS)
        );
    }

    #[tokio::test]
    async fn file_notes_within_the_admin_budget_round_trip() {
        let mut config = test_config();
        config.max_file_bytes = 200_000;
        let effective_blob = config.effective_max_blob_bytes();
        let app = build_router(AppState::new(config));

        let (_, _, init) = send_json(&app, Method::GET, "/api/v1/init", None).await;
        assert_eq!(init["limits"]["max_file_bytes"], json!(200_000));
        assert_eq!(init["limits"]["max_plaintext_bytes"], json!(32768));
        assert_eq!(init["limits"]["max_blob_bytes"], json!(effective_blob));
        let (_, _, info) = send_json(&app, Method::GET, "/info", None).await;
        assert_eq!(info["max_file_bytes"], json!(200_000));

        // Larger than any text note, inside the file budget: accepted and read back intact.
        let blob = fake_aes_blob(&vec![0x5a; 150_000]);
        assert!(blob.len() > MAX_SUPPORTED_BLOB_BYTES);
        let (status, body) = create_test_note(&app, &blob).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let nid = body["nid"].as_str().unwrap().to_owned();
        let (status, body) = read_note(&app, &nid).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["blob"], Value::String(blob));

        // Over the effective plaintext budget: rejected before any proof is checked.
        let over = 32768 + FILE_ENVELOPE_OVERHEAD_BYTES + 200_000 + 1;
        let blob = fake_aes_blob(&vec![0x5a; over]);
        assert!(blob.len() > effective_blob);
        let (challenge, _) = init_once(&app, "create").await;
        let (status, body) = post_note(&app, &challenge, "AAAAAAAAAAA", &blob).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["error"]["code"], "blob_too_large");

        // Beyond the request body limit: rejected while reading the body.
        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({ "padding": "x".repeat(effective_blob + JSON_BODY_OVERHEAD_BYTES + 1) })),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["error"]["code"], "body_too_large");
    }

    #[tokio::test]
    async fn file_uploads_stay_disabled_by_default() {
        let app = build_router(AppState::new(test_config()));
        // Fits the text blob limit but exceeds the text plaintext limit: without a file budget
        // there is nothing else it could be.
        let blob = fake_aes_blob(&vec![0x5a; 34_000]);
        assert!(blob.len() <= 48 * 1024);
        let (challenge, _) = init_once(&app, "create").await;
        let (status, body) = post_note(&app, &challenge, "AAAAAAAAAAA", &blob).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["error"]["code"], "plaintext_too_large");
        let blob = fake_aes_blob(&vec![0x5a; 40_000]);
        let (status, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/notes",
            Some(json!({
                "alg": NOTE_ALG, "challenge": challenge, "nonce": "AAAAAAAAAAA",
                "ttl": NOTE_TTLS[0], "blob": blob, "view_token": test_view_token()
            })),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["error"]["code"], "body_too_large");
    }

    #[tokio::test]
    async fn info_publishes_the_instance_passport_unless_disabled() {
        let passport = InstancePassport::collect(hardening::harden_process());
        let state = AppState::with_passport(test_config(), None, passport.clone());
        let app = build_router(state);
        let (status, _, body) = send_json(&app, Method::GET, "/info", None).await;
        assert_eq!(status, StatusCode::OK);
        let published = &body["passport"];
        assert_eq!(
            published["version"],
            Value::String(env!("CARGO_PKG_VERSION").to_owned())
        );
        assert_eq!(published["started_at"], json!(passport.started_at));
        assert!(published["uptime_secs"].is_u64());
        assert_eq!(
            published["binary_sha256"].as_str().map(str::len),
            Some(64),
            "the test binary must be hashable"
        );
        assert_eq!(published["ram_only"]["zeroize_on_drop"], Value::Bool(true));
        #[cfg(target_os = "linux")]
        {
            assert_eq!(published["ram_only"]["dumpable"], Value::Bool(false));
            assert!(published["ram_only"]["memory_locked"].is_boolean());
            assert!(published["ram_only"]["swap_present"].is_boolean());
        }
        #[cfg(unix)]
        assert_eq!(
            published["ram_only"]["core_dump_limit_zero"],
            Value::Bool(true)
        );

        let mut quiet = test_config();
        quiet.publish_passport = false;
        let app = build_router(AppState::new(quiet));
        let (_, _, body) = send_json(&app, Method::GET, "/info", None).await;
        assert!(body.get("passport").is_none());
        assert!(body["notes"].is_u64());
    }

    #[test]
    fn wiping_a_note_overwrites_its_ciphertext_and_token_hash() {
        let mut entry = NoteEntry {
            blob: "ciphertext".to_owned(),
            view_token_hash: [7u8; 32],
            expires_at: 1,
        };
        let (start, capacity) = (entry.blob.as_ptr(), entry.blob.capacity());
        entry.zeroize(); // what Drop runs
        assert!(entry.blob.is_empty());
        assert_eq!(entry.view_token_hash, [0u8; 32]);
        // SAFETY: the String still owns this allocation and zeroize initialized all of it.
        let buffer = unsafe { std::slice::from_raw_parts(start, capacity) };
        assert!(buffer.iter().all(|byte| *byte == 0));
    }

    /// Native verification cost of one 4 MiB evaluation, for docs/pow-spec.md.
    /// `cargo test --release -- --ignored --nocapture argon2id_native_cost`
    #[test]
    #[ignore = "benchmark"]
    fn argon2id_native_cost() {
        let salt = [9u8; 32];
        for (m_kib, iterations) in [(4096u32, 50u32), (256, 200)] {
            let started = std::time::Instant::now();
            for i in 0..iterations {
                argon2_pow_tag(&u64::from(i).to_le_bytes(), &salt, m_kib, 1).unwrap();
            }
            let per = started.elapsed() / iterations;
            println!("argon2id m={m_kib} KiB t=1: {per:?} per evaluation");
        }
    }

    #[tokio::test]
    async fn api_catalog_follows_rfc_9727() {
        for method in [Method::GET, Method::HEAD] {
            let app = build_router(AppState::new(test_config()));
            let request = Request::builder()
                .method(method.clone())
                .uri("/.well-known/api-catalog")
                .header(header::HOST, "notes.example.com")
                .extension(test_peer())
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                r#"application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727""#
            );
            assert_eq!(
                response.headers()[header::LINK],
                r#"</.well-known/api-catalog>; rel="api-catalog""#
            );
            if method == Method::GET {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body: Value = serde_json::from_slice(&body).unwrap();
                let entry = &body["linkset"][0];
                assert_eq!(entry["anchor"], "https://notes.example.com/api/v1");
                assert_eq!(
                    entry["service-doc"][0]["href"],
                    "https://notes.example.com/index.md"
                );
                assert_eq!(entry["status"][0]["href"], "https://notes.example.com/info");
            }
        }
    }

    #[test]
    fn api_catalog_base_uses_the_http2_authority_and_the_http1_host() {
        let mut host = HeaderMap::new();
        host.insert(header::HOST, HeaderValue::from_static("notes.example.com"));
        let h2: Uri = "https://Notes.Example.com:443/.well-known/api-catalog"
            .parse()
            .unwrap();
        let h1: Uri = "/.well-known/api-catalog".parse().unwrap();
        assert_eq!(
            catalog_base(&h2, &HeaderMap::new()),
            "https://notes.example.com"
        );
        assert_eq!(catalog_base(&h1, &host), "https://notes.example.com");
        assert_eq!(catalog_base(&h1, &HeaderMap::new()), "https://localhost");
    }

    #[test]
    fn api_catalog_authority_validation_rejects_poisoned_hosts() {
        assert_eq!(
            sanitize_authority("Example.COM:8443"),
            Some("example.com:8443".to_owned())
        );
        assert_eq!(
            sanitize_authority("[::1]:8443"),
            Some("[::1]:8443".to_owned())
        );

        for bad in [
            "",
            "evil.com:bad",
            "evil..com",
            "-evil.com",
            "evil.com-",
            "evil_com",
            "evil.com/path",
            "user@evil.com",
            "evil.com\\path",
            "bad host",
        ] {
            assert_eq!(sanitize_authority(bad), None, "{bad} should be rejected");
        }
    }
}
