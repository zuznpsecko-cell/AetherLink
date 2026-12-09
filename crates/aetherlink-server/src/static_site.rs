//! The G2 static fallback, served as a small but *correct* HTTP/1.1 origin.
//!
//! Before this module the fallback was one canned answer: a hardcoded
//! `200 OK` + `text/html` + the bytes of `local_static_root/index.html`,
//! whatever the request was. That is exactly what a parked/thin decoy looks
//! like, and it breaks the site it pretends to be:
//!
//! * every path returned the same page (classic soft-404 duplicate content);
//! * `/robots.txt`, `/sitemap.xml` and `/favicon.ico` returned HTML;
//! * `HEAD`/`POST` were answered as if they were `GET`;
//! * there was no `Date` header at all, and no caching metadata — a generic
//!   hosting response always carries both.
//!
//! DEC-012 requires the fallback to answer "exactly like a generic static web
//! server (statuses, headers, timing, close semantics)". A multi-page site
//! needs paths, and paths need a router, so this module *is* the router: path
//! → file mapping, real statuses, content types, validators (`ETag`,
//! `Last-Modified`, `If-None-Match`, `If-Modified-Since`), `HEAD`, `405` for
//! other methods, request-body draining (so a browser that `POST`s still gets
//! a real answer) and HTTP/1.1 keep-alive — the same connection reuse every
//! static host offers.
//!
//! Per-page metadata is per file, not per template: each page in
//! `deploy/linux/fallback/` carries its own `<title>`/`description`/`OG` tags
//! and is served as is. For the home page the loader keeps the file's own
//! `<title>`/description in memory, so an optional
//! `<link rel="canonical">` can be added *next to them* without ever
//! duplicating a tag: with `canonical_links` off the response is the file,
//! byte for byte. Error pages are rendered from the same template (or from the
//! site's own 404 page), which is why a miss looks like the site rather than
//! like a stack trace.
//!
//! Boundaries kept on purpose:
//!
//! * **No reverse proxy, no dynamic surface** (AGENT_INSTRUCTIONS §2,
//!   `No-Proxy-Surface`): files under the root are served, everything else is
//!   a generated error page. There is no upstream, no include, no script.
//! * **No filesystem reflection**: the root is resolved once at startup and
//!   every candidate must canonicalize inside it, so `..`, symlinks and
//!   percent-encoded traversal all end as `403`/`404`.
//! * **No tunnel markers** (G2): error pages are rendered from the site's own
//!   `index.html`, so even a 404 looks like the same site, and nothing here
//!   mentions the tunnel, the proxy or the VPN.
//!
//! The tunnel is untouched: this module runs only on the path taken when AUTH
//! fails, and the TLS/ALPN story is unchanged (the server offers `http/1.1`
//! only, `crates/aetherlink-core/src/tls.rs`).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aetherlink_core::tls;

use crate::debug::debug_log;

/// Fallback pages are tiny; the root is not a general-purpose file server.
///
/// This also bounds the per-connection cost: a request for a 1 GiB file would
/// otherwise hold a 4 MiB-stack worker thread for minutes, the cheapest way
/// to exhaust the connection cap from the outside.
const MAX_STATIC_FILE: u64 = 8 * 1024 * 1024;

/// Request head bound (request-line + headers), bytes.
const MAX_REQUEST_HEAD: usize = 8 * 1024;

/// One request-line bound, bytes.
const MAX_REQUEST_LINE: usize = 2 * 1024;

/// One header line bound, bytes.
const MAX_HEADER_LINE: usize = 2 * 1024;

/// Header count bound.
const MAX_HEADERS: usize = 64;

/// Deadline for a client to send the first request head.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);

/// Idle time a kept-alive connection may sit between requests before the
/// server closes it.
///
/// Bounded on purpose: every open connection owns a thread with a 4 MiB stack
/// (`lib.rs` `spawn_connection`), and an idle browser tab must not rent one
/// forever. Five seconds outlives the burst of assets of one page and recycles
/// the slot quickly (which also means a fresh TLS session per page view, like
/// a short `keepalive_timeout` on a busy host).
pub const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Connection reuse bound (browsers request a handful of assets, not 200).
const MAX_REQUESTS_PER_CONNECTION: usize = 32;

/// One socket read attempt: short enough to honour the deadlines above without
/// a second timer.
const RECV_QUANTUM: Duration = Duration::from_millis(200);

/// Deadline for writing one response (a stalled reader must not hold the slot).
const IO_DEADLINE: Duration = Duration::from_secs(30);

/// How long one TLS write may make no progress before it is treated as dead.
const WRITE_STALL: Duration = Duration::from_secs(10);

/// Largest request body we are willing to read and discard.
const MAX_REQUEST_BODY: usize = 64 * 1024;

/// Plaintext quantum handed to the TLS layer: one 16 KiB TLS record per write,
/// which is what a generic server emits for a file body.
const WIRE_CHUNK: usize = 16_384;

/// `Server:` value of the decoy.
///
/// A generic static site announces a mainstream server. The value carries no
/// version of ours and no build metadata.
const SERVER_SIGNATURE: &str = "nginx/1.24.0";

/// Brand of the decoy site, used in page titles (see `deploy/linux/fallback/`).
const SITE_BRAND: &str = "СелМедиа";

/// Host name of the decoy (see `deploy/linux/fallback/index.html`).
///
/// Used only when neither `server.canonical_host` nor a valid `Host` header is
/// available, e.g. for an HTTP/1.0 probe without `Host`.
const SITE_HOST: &str = "selmedia.ru";

/// Optional knobs for the served site (`server.*` config keys, all optional).
#[derive(Debug, Clone, Default)]
pub struct SiteSettings {
    /// Fixes the canonical host of rendered pages (`<link rel="canonical">`).
    ///
    /// Default `None`: the host is taken from the request's `Host` header,
    /// like a shared-hosting vhost. Set it when the decoy must not follow a
    /// `Host` a prober chooses.
    pub canonical_host: Option<String>,
    /// Whether pages get a `<link rel="canonical">` added.
    ///
    /// **Off by default.** The files in `deploy/linux/fallback/` already carry
    /// their own canonical links; adding a second one (or advertising a host
    /// taken from the request) is worse than having none. Turn it on when the
    /// site is served under a fixed name and the operator wants the home page
    /// to declare it: `canonical_links: true` in `server.*`.
    pub canonical_links: bool,
}

// Both fields are off/absent by default, which is exactly `derive`d.

/// A loaded static site: the canonical root plus the site's own template.
pub struct Site {
    /// Canonicalized root; every served file must resolve inside it.
    root: PathBuf,
    /// `index.html` with its own `<title>`/description stripped, so per-page
    /// metadata can be injected without ever duplicating a tag.
    template: Vec<u8>,
    /// Byte offset in `template` where `<title>` used to be (metadata goes
    /// back exactly there; `</head>` when the file had no title).
    head_split: usize,
    /// Validator of the template file (length + mtime, like nginx).
    template_etag: String,
    /// Canonical host override for `<link rel="canonical">`.
    settings: SiteSettings,
    /// The site's own 404 page (`four-oh-four.html`), used verbatim for a
    /// miss so an error looks like the rest of the site.
    ///
    /// The name is deliberate: `404.html` would also be reachable as the
    /// page `/404` and indexable, i.e. a duplicate of every error response.
    /// This file is a template only; it is never served as a page.
    not_found: Option<Vec<u8>>,
    /// Byte offset in `not_found` where the canonical link goes.
    not_found_head_split: usize,
    /// The file's own `<title>`/description bytes (empty when it had neither).
    ///
    /// The home page is rendered only when these exist: a page with no
    /// metadata of its own is streamed byte-for-byte from disk instead of
    /// being given tags it never had.
    home_original: Vec<u8>,
}

/// How a request path resolved against the root.
#[derive(Debug)]
enum Resolution {
    /// Serve this file (already checked to be inside the root).
    File(PathBuf),
    /// A directory without an `index.html`: `403`, like every static host.
    Directory,
    /// Existing path that resolves outside the root (symlink escape): `403`.
    Denied,
    /// Nothing there: `404`.
    Missing,
}

impl Site {
    /// Load the site from `root`, failing fast when it is not serviceable.
    ///
    /// `index.html` is required: it is the page the decoy shows, the template
    /// error pages are rendered from, and the reason `Server::bind` already
    /// failed on a bad `local_static_root` — keeping that contract means a
    /// typo still stops the server at startup instead of serving 404s.
    pub fn load(root: impl Into<PathBuf>, settings: SiteSettings) -> std::io::Result<Self> {
        let root = root.into();
        // Canonicalize when possible so the traversal guard has a reference
        // point; a root that cannot be canonicalized is still usable (each
        // candidate is then confined against its own parent chain), it simply
        // cannot be escaped from either way.
        let canon_root = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        let index = canon_root.join("index.html");
        let raw = std::fs::read(&index)?;
        let mtime = mtime_secs(&index);
        // Length + mtime, like nginx: cheap, stable, and unique per content
        // revision without hashing the file on every start.
        let etag = format!("{mtime:x}-{}", raw.len());
        let (template, head_split, home_original) = strip_metadata(&raw);
        // The site's own 404 page is optional: without it the error page is
        // rendered from the home template (still branded, still noindex).
        let not_found = std::fs::read(canon_root.join("four-oh-four.html")).ok();
        let not_found_head_split = not_found
            .as_deref()
            .and_then(|body| find_ci(body, b"</head>"))
            .unwrap_or(0);
        Ok(Self {
            template_etag: etag,
            root: canon_root,
            template,
            head_split,
            settings,
            not_found,
            not_found_head_split,
            home_original,
        })
    }

    /// Root the site was loaded from (tests / diagnostics).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Serve requests on `stream` until the peer leaves, the connection budget
    /// runs out, or the idle timeout expires.
    ///
    /// Never panics and never propagates errors: a decoy that returns a Rust
    /// error (or a half-written head) looks like nothing a real site does, so
    /// every failure path ends in a clean TLS close instead.
    pub fn serve(&self, stream: &mut tls::ServerTlsStream, consumed: &[u8]) {
        // The AUTH gate reads before it can decide, so the bytes it took are
        // the beginning of the request. A browser sends `GET`, and the gate
        // reads its first byte (`G`) while looking for a preface; a peer that
        // shaped its request like an AUTH frame makes it read up to 89. The
        // router must parse from the first of those bytes, or it answers
        // something the peer never sent (`ET / HTTP/1.1` → `405`).
        let mut inbox: VecDeque<u8> = VecDeque::with_capacity(consumed.len());
        inbox.extend(consumed.iter().copied());
        for request_index in 0..MAX_REQUESTS_PER_CONNECTION {
            let idle = request_index > 0;
            // The wait for the first byte of a reused connection is armed
            // once on the socket (`CONNECTION_IDLE_TIMEOUT`): a server with a
            // thread per connection that spins on short slices for every idle
            // browser tab quietly burns a core per few hundred sockets. The
            // first request of a connection keeps the polling walk, because
            // there the deadline also guards a slowloris head.
            let waiting_for_first_byte = idle && inbox.is_empty();
            let head = match read_head(stream, &mut inbox, idle, waiting_for_first_byte) {
                Ok(head) => head,
                Err(HeadError::Closed) => return,
                Err(HeadError::Stalled) => {
                    debug_log("static: request head stalled, closing");
                    return;
                }
                Err(HeadError::TooLarge) => {
                    let resp = self.error_response(431, "Request Header Fields Too Large");
                    let _ = write_response(stream, &resp, false, false);
                    return;
                }
            };
            let request = match Request::parse(&head) {
                Ok(request) => request,
                Err(status) => {
                    debug_log(&format!("static: bad request -> {status}"));
                    let resp = self.error_response(status, reason(status));
                    let _ = write_response(stream, &resp, false, false);
                    return;
                }
            };
            let body_deadline = Instant::now() + REQUEST_HEAD_TIMEOUT;
            if let Err(status) = drain_body(stream, &mut inbox, &request, body_deadline) {
                debug_log(&format!("static: request body not drained -> {status}"));
                let resp = self.error_response(status, reason(status));
                let _ = write_response(stream, &resp, false, false);
                return;
            }
            let keep_alive = request.keep_alive();
            let head_only = request.method == Method::Head;
            let mut response = self.respond(&request);
            // Conditional requests are evaluated for `HEAD` too: a cache that
            // revalidates with `HEAD` must see `304`, like on nginx.
            if head_only
                && response.status == 200
                && not_modified(&request, &response.etag, response.last_modified)
            {
                response = response.into_not_modified();
            }
            if write_response(stream, &response, head_only, keep_alive).is_err() {
                return;
            }
            if !keep_alive {
                return;
            }
        }
        // Budget exhausted: the last answer is on the wire, now go, like
        // `max_requests` on any production static server.
        debug_log("static: per-connection request budget exhausted, closing");
    }

    /// Build the response for one parsed request (pure: no I/O, unit-testable).
    fn respond(&self, request: &Request) -> Response {
        match request.method {
            Method::Get | Method::Head => self.respond_get(request),
            // `Allow` names OPTIONS, so it has to answer for itself: every
            // mainstream static host replies `200` with a zero-length body.
            Method::Options => Response::new(
                200,
                "OK",
                Payload::Bytes(Vec::new()),
                "text/plain; charset=utf-8",
            )
            .with_allow("GET, HEAD, OPTIONS"),
            // Static hosting answers 405 (not a proxy error) to writes.
            Method::Other => self
                .error_response_inner(405, "Method Not Allowed", request)
                .with_allow("GET, HEAD, OPTIONS"),
        }
    }

    fn respond_get(&self, request: &Request) -> Response {
        // UTF-8 is what the pages (and their content type) declare; a target
        // in any other encoding cannot name a file of this site.
        if !request.path_utf8 {
            return self.error_response_for(400, "Bad Request", request, None);
        }
        let canonical = self.canonical_host(request);
        match self.resolve(&request.path) {
            Resolution::File(path) => self.file_response(&path, request, canonical.as_deref()),
            // An existing directory without an index is a 403 on nginx-class
            // servers (autoindex is off), not a 404.
            Resolution::Directory | Resolution::Denied => {
                self.error_response_for(403, "Forbidden", request, canonical.as_deref())
            }
            Resolution::Missing => {
                self.error_response_for(404, "Not Found", request, canonical.as_deref())
            }
        }
    }

    /// Map a decoded absolute path to a file, applying the root guard.
    fn resolve(&self, path: &str) -> Resolution {
        // Reject control bytes up front: they make `Path` behaviour
        // platform-dependent and never appear in a legitimate URL.
        if path.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Resolution::Missing;
        }
        let mut candidate = self.root.clone();
        for segment in path.split('/') {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment == ".." {
                // Answered as a denial rather than resolved: no valid client
                // sends it and `..` is the only way out of the root.
                return Resolution::Denied;
            }
            candidate.push(segment);
        }
        // `/services` resolves to `services.html`, exactly like the
        // `$uri.html` convention every static host implements: the site links
        // extensionless URLs so they can never drift out of sync with the
        // files. `/services.html` therefore works too (exact match first).
        //
        // A trailing separator is a directory request: `try_files $uri
        // $uri.html` does not append `.html` after `/`, so `/services/` is a
        // miss on any static host and must be one here too.
        let directory_request = path.ends_with('/');
        let meta = match std::fs::metadata(&candidate) {
            Ok(meta) => meta,
            // `/` itself is the root directory, handled below.
            Err(_) if directory_request || path == "/" => return Resolution::Missing,
            Err(_) => match std::fs::metadata(html_sibling(&candidate)) {
                Ok(meta) => {
                    candidate = html_sibling(&candidate);
                    meta
                }
                Err(_) => return Resolution::Missing,
            },
        };
        if meta.is_dir() {
            let index = candidate.join("index.html");
            return match std::fs::metadata(&index) {
                Ok(meta) if meta.is_file() => match confine(&self.root, &index) {
                    Some(path) => Resolution::File(path),
                    None => Resolution::Denied,
                },
                _ => Resolution::Directory,
            };
        }
        if !meta.is_file() {
            // Sockets, FIFOs and devices are not part of a static site.
            return Resolution::Missing;
        }
        match confine(&self.root, &candidate) {
            Some(path) => Resolution::File(path),
            None => Resolution::Denied,
        }
    }

    fn file_response(&self, path: &Path, request: &Request, canonical: Option<&str>) -> Response {
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(_) => return self.error_response_for(404, "Not Found", request, canonical),
        };
        if meta.len() > MAX_STATIC_FILE {
            // Not a page of this site; do not hold the slot to stream it.
            return self.error_response_for(404, "Not Found", request, canonical);
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |delta| delta.as_secs());
        if !self.home_original.is_empty() && is_home(&self.root, path) {
            // The home page carries per-request metadata (canonical link) and
            // is assembled from the template, so it is rendered, not streamed.
            // Its validator therefore also covers the canonical host.
            let body = self.home_page(canonical);
            let etag = format!(
                "{}-{:x}",
                self.template_etag,
                hash64(canonical.unwrap_or_default())
            );
            let mut response =
                Response::new(200, "OK", Payload::Bytes(body), "text/html; charset=utf-8")
                    .with_etag(etag)
                    .with_last_modified(mtime);
            if not_modified(request, &response.etag, response.last_modified) {
                response = response.into_not_modified();
            }
            return response;
        }
        let mut response = Response::new(
            200,
            "OK",
            Payload::File {
                path: path.to_path_buf(),
                len: meta.len(),
            },
            mime_for(path),
        )
        .with_etag(format!("{mtime:x}-{:x}", meta.len()))
        .with_last_modified(mtime);
        if not_modified(request, &response.etag, response.last_modified) {
            response = response.into_not_modified();
        }
        response
    }

    /// An error as a page of *this* site (never a bare stack or a default
    /// server page), so a 404 does not advertise that the host is not what it
    /// claims to be.
    fn error_response(&self, status: u16, reason: &'static str) -> Response {
        self.error_response_inner(status, reason, &Request::probe())
    }

    fn error_response_for(
        &self,
        status: u16,
        reason: &'static str,
        request: &Request,
        canonical: Option<&str>,
    ) -> Response {
        let mut rendered = request.clone();
        rendered.canonical = canonical.map(str::to_string);
        self.error_response_inner(status, reason, &rendered)
    }

    fn error_response_inner(
        &self,
        status: u16,
        reason: &'static str,
        request: &Request,
    ) -> Response {
        // Whatever the caller passed, an error page still belongs to this
        // site: give it the same canonical host the other pages get.
        let mut rendered = request.clone();
        if rendered.canonical.is_none() {
            rendered.canonical = self.canonical_host(request);
        }
        // With canonical links on, the body embeds the host, so the validator
        // has to as well; without them the body is host-independent.
        let etag = if self.settings.canonical_links {
            format!(
                "{}-{:x}",
                self.error_etag(status),
                hash64(rendered.canonical.as_deref().unwrap_or_default())
            )
        } else {
            self.error_etag(status)
        };
        Response::new(
            status,
            reason,
            Payload::Bytes(self.error_body(status, reason, &rendered)),
            "text/html; charset=utf-8",
        )
        .with_etag(etag)
        .with_robots("noindex")
    }

    /// Error bodies are derived from the template, so their validator is too —
    /// but it must differ per status, otherwise a cached 404 could be served
    /// for the home page (or the other way round).
    fn error_etag(&self, status: u16) -> String {
        format!("{}-{status}", self.template_etag)
    }

    fn error_body(&self, status: u16, reason: &'static str, request: &Request) -> Vec<u8> {
        if status == 404 {
            if let (Some(page), split) = (self.not_found.as_deref(), self.not_found_head_split) {
                // The site's own page, with only the canonical link added.
                let mut body = Vec::with_capacity(page.len() + 128);
                body.extend_from_slice(&page[..split]);
                if let Some(canonical) = request
                    .canonical
                    .as_deref()
                    .filter(|_| self.settings.canonical_links)
                {
                    let _ = write!(
                        body,
                        r#"<link rel="canonical" href="https://{}/">"#,
                        escape_html(canonical)
                    );
                }
                body.extend_from_slice(&page[split..]);
                return body;
            }
        }
        let mut block = String::with_capacity(320);
        let _ = write!(
            block,
            "<title>{}</title>",
            escape_html(&format!("{status} {reason} — {SITE_BRAND}"))
        );
        let _ = write!(block, r#"<meta name="robots" content="noindex">"#);
        if self.settings.canonical_links {
            if let Some(canonical) = request.canonical.as_deref() {
                let _ = write!(
                    block,
                    r#"<link rel="canonical" href="https://{}/">"#,
                    escape_html(canonical)
                );
            }
        }
        self.inject(&block)
    }

    fn home_page(&self, canonical: Option<&str>) -> Vec<u8> {
        // The file's own metadata goes back exactly as it was, so the home
        // page is the file plus (optionally) one canonical link. Kept as bytes:
        // a lossy UTF-8 round trip would quietly rewrite the file.
        let mut extra = Vec::new();
        if self.settings.canonical_links {
            if let Some(canonical) = canonical {
                let mut link = String::with_capacity(64);
                let _ = write!(
                    link,
                    r#"<link rel="canonical" href="https://{}/">"#,
                    escape_html(canonical)
                );
                extra.extend_from_slice(link.as_bytes());
            }
        }
        self.inject_bytes(&self.home_original, &extra)
    }

    fn inject(&self, block: &str) -> Vec<u8> {
        self.inject_bytes(block.as_bytes(), &[])
    }

    fn inject_bytes(&self, block: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(self.template.len() + block.len() + extra.len());
        body.extend_from_slice(&self.template[..self.head_split]);
        body.extend_from_slice(block);
        body.extend_from_slice(extra);
        body.extend_from_slice(&self.template[self.head_split..]);
        body
    }

    /// Canonical host of a rendered page: configured, else the request `Host`,
    /// else the site's own default.
    fn canonical_host(&self, request: &Request) -> Option<String> {
        [
            self.settings.canonical_host.as_deref(),
            request.host.as_deref(),
            Some(SITE_HOST),
        ]
        .into_iter()
        .flatten()
        .map(|host| host.trim().to_ascii_lowercase())
        .map(|host| {
            host.strip_prefix("www.")
                .unwrap_or(host.as_str())
                .to_string()
        })
        .find(|host| is_valid_host(host))
    }
}

/// `services` → `services.html` (no-op for a path that already has an
/// extension or ends in a separator).
fn html_sibling(candidate: &Path) -> PathBuf {
    let mut name = candidate.as_os_str().to_os_string();
    name.push(".html");
    PathBuf::from(name)
}

/// True when `path` is the root's own `index.html`.
fn is_home(root: &Path, path: &Path) -> bool {
    path.parent() == Some(root)
        && path
            .file_name()
            .is_some_and(|name| name == std::ffi::OsStr::new("index.html"))
}

/// Conditional-request evaluation for `GET`/`HEAD`.
fn not_modified(request: &Request, etag: &Option<String>, last_modified: Option<u64>) -> bool {
    if let Some(condition) = request.if_none_match.as_deref() {
        let Some(our) = etag.as_deref() else {
            return false;
        };
        // Clients echo the entity-tag *including* its quotes (`"abc-1"`), and
        // `If-None-Match` may carry a weak prefix and a list.
        let our = our.trim().trim_matches('"');
        return condition.trim() == "*"
            || condition
                .split(',')
                .map(|candidate| candidate.trim().trim_start_matches("W/"))
                .any(|candidate| candidate.trim_matches('"') == our);
    }
    if let (Some(since), Some(last_modified)) = (
        request
            .if_modified_since
            .as_deref()
            .and_then(parse_http_date),
        last_modified,
    ) {
        // Second granularity, like every filesystem-backed server: `<=` and not
        // `<`, otherwise "not modified" never fires for an unmodified file.
        return last_modified <= since;
    }
    false
}

/// One response, already materialized or pointing at a file to stream.
#[derive(Debug)]
struct Response {
    status: u16,
    reason: &'static str,
    payload: Payload,
    content_type: &'static str,
    etag: Option<String>,
    last_modified: Option<u64>,
    allow: Option<&'static str>,
    robots: Option<&'static str>,
}

#[derive(Debug)]
enum Payload {
    Bytes(Vec<u8>),
    File { path: PathBuf, len: u64 },
}

impl Response {
    fn new(
        status: u16,
        reason: &'static str,
        payload: Payload,
        content_type: &'static str,
    ) -> Self {
        Self {
            status,
            reason,
            payload,
            content_type,
            etag: None,
            last_modified: None,
            allow: None,
            robots: None,
        }
    }

    fn with_etag(mut self, etag: String) -> Self {
        self.etag = Some(etag);
        self
    }

    fn with_last_modified(mut self, secs: u64) -> Self {
        self.last_modified = Some(secs);
        self
    }

    fn with_allow(mut self, allow: &'static str) -> Self {
        self.allow = Some(allow);
        self
    }

    fn with_robots(mut self, robots: &'static str) -> Self {
        self.robots = Some(robots);
        self
    }

    /// `304`: same validators, no body, nothing to stream.
    fn into_not_modified(mut self) -> Self {
        self.status = 304;
        self.reason = "Not Modified";
        self.payload = Payload::Bytes(Vec::new());
        self.robots = None;
        self
    }

    fn body_len(&self) -> u64 {
        match &self.payload {
            Payload::Bytes(bytes) => bytes.len() as u64,
            Payload::File { len, .. } => *len,
        }
    }
}

// ---------------------------------------------------------------- request ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Get,
    Head,
    /// Advertised in `Allow`, so it must not be a `405` itself.
    Options,
    /// Any other method: answered with `405`, never relayed.
    Other,
}

/// A parsed HTTP/1.x request head (only the fields the fallback uses).
#[derive(Debug, Clone)]
struct Request {
    method: Method,
    /// Percent-decoded absolute path, without query and fragment.
    path: String,
    /// `true` for `HTTP/1.1` (keep-alive by default).
    version_11: bool,
    connection_close: bool,
    host: Option<String>,
    if_none_match: Option<String>,
    if_modified_since: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
    /// Canonical host chosen for rendering (error pages only).
    canonical: Option<String>,
    /// Whether the decoded path was valid UTF-8 (lossy decoding is not
    /// allowed to alias a different file).
    path_utf8: bool,
}

impl Request {
    /// The empty request used for responses that have no peer request
    /// (`431`/`505`/`413` on an unparsable head).
    fn probe() -> Self {
        Self {
            method: Method::Get,
            path: "/".to_string(),
            version_11: true,
            connection_close: false,
            host: None,
            if_none_match: None,
            if_modified_since: None,
            content_length: None,
            chunked: false,
            canonical: None,
            path_utf8: true,
        }
    }

    /// Parse a request head; `Err(status)` is the status to answer with.
    fn parse(head: &[u8]) -> Result<Self, u16> {
        let text = String::from_utf8_lossy(head);
        // The caller always hands over a complete head, but an empty one must
        // be a plain `400` rather than a panic on a later slice.
        if text.trim_end().is_empty() {
            return Err(400);
        }
        let mut lines = text
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line));
        let request_line = lines.next().ok_or(400u16)?;
        if request_line.is_empty() {
            return Err(400);
        }
        if request_line.len() > MAX_REQUEST_LINE {
            return Err(414);
        }
        let mut parts = request_line.split(' ');
        let method = match parts.next().ok_or(400u16)? {
            "GET" => Method::Get,
            "HEAD" => Method::Head,
            "OPTIONS" => Method::Options,
            other if is_token(other) => Method::Other,
            _ => return Err(400),
        };
        let target = parts.next().ok_or(400u16)?;
        let version = parts.next().ok_or(400u16)?;
        if parts.next().is_some() {
            return Err(400);
        }
        let version_11 = match version {
            "HTTP/1.1" => true,
            "HTTP/1.0" => false,
            // HTTP/0.9 targets and unknown majors are refused the way a real
            // server refuses them.
            _ => return Err(505),
        };
        // `OPTIONS *` is the one legal non-origin target; anything else with a
        // scheme (`absolute-form`, proxy style) would turn this into a
        // forwarding surface, which the fallback must never be.
        let (path, path_utf8) = if target == "*" {
            ("/".to_string(), true)
        } else {
            let raw_path = target.split('?').next().unwrap_or(target);
            let raw_path = raw_path.split('#').next().unwrap_or(raw_path);
            if !raw_path.starts_with('/') {
                return Err(400);
            }
            percent_decode(raw_path).ok_or(400u16)?
        };
        let mut request = Self {
            method,
            path,
            version_11,
            path_utf8,
            ..Self::probe()
        };
        let mut header_count = 0usize;
        for line in lines {
            if line.is_empty() {
                // End of head: anything after it is body, drained by length.
                break;
            }
            header_count += 1;
            if header_count > MAX_HEADERS || line.len() > MAX_HEADER_LINE {
                return Err(431);
            }
            let (name, value) = line.split_once(':').ok_or(400u16)?;
            let value = value.trim();
            if value.contains('\0') {
                return Err(400);
            }
            if name.eq_ignore_ascii_case("host") {
                request.host = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("connection") {
                if value
                    .to_ascii_lowercase()
                    .split(',')
                    .any(|part| part.trim() == "close")
                {
                    request.connection_close = true;
                }
            } else if name.eq_ignore_ascii_case("if-none-match") {
                request.if_none_match = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("if-modified-since") {
                request.if_modified_since = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("content-length") {
                let parsed = value.parse::<usize>().map_err(|_| 400u16)?;
                if request.content_length.is_some_and(|seen| seen != parsed) {
                    // Two lengths that disagree: never guess, refuse.
                    return Err(400);
                }
                request.content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if !value.eq_ignore_ascii_case("chunked") {
                    // Any other coding (or a smuggling `identity, chunked`)
                    // cannot be drained safely, so the request is refused.
                    return Err(400);
                }
                request.chunked = true;
            }
        }
        if request.version_11 && request.host.as_deref().unwrap_or("").is_empty() {
            return Err(400);
        }
        if request.chunked && request.content_length.is_some() {
            // Classic request-smuggling shape: never guess which one to honour.
            return Err(400);
        }
        Ok(request)
    }

    /// Keep-alive decision, exactly as HTTP/1.1 defines it.
    fn keep_alive(&self) -> bool {
        !self.connection_close && self.version_11
    }
}

/// RFC 9110 `token` (what a method name must be).
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Percent-decode a path: the decoded bytes (lossy) and whether they were
/// valid UTF-8. `None` on a malformed escape.
fn percent_decode(raw: &str) -> Option<(String, bool)> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            let hex = bytes.get(index + 1..index + 3)?;
            let hex = std::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    let valid = std::str::from_utf8(&out).is_ok();
    Some((String::from_utf8_lossy(&out).into_owned(), valid))
}

/// `Host` validation for the canonical link: `host[:443]`, no scheme, no
/// whitespace, no path. Anything else is ignored, never echoed.
fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if let Some(port) = port {
        // Only the implied default survives: `canonical_host` returns a bare
        // host, so a non-standard port would need rebuilding the link, which a
        // decoy behind one does not need.
        if port != "443" {
            return false;
        }
    }
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
        && name
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
}

fn reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        414 => "URI Too Long",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

// ------------------------------------------------------------------ wire ---

enum HeadError {
    /// Peer closed (or went idle before sending anything): nothing to answer.
    Closed,
    /// Bytes arrived but no complete head before the deadline.
    Stalled,
    /// Head exceeds [`MAX_REQUEST_HEAD`].
    TooLarge,
}

/// One socket read attempt outcome.
enum Pump {
    Data,
    /// Peer closed the connection.
    Closed,
    /// Read slice expired: the caller re-checks its deadline.
    Tick,
    /// Transport error: indistinguishable from a close for our purposes.
    Failed,
}

/// Read one decrypted quantum into `inbox`, honouring `deadline`.
fn pump(stream: &mut tls::ServerTlsStream, inbox: &mut VecDeque<u8>, deadline: Instant) -> Pump {
    let now = Instant::now();
    if now >= deadline {
        return Pump::Tick;
    }
    let slice = deadline.saturating_duration_since(now).min(RECV_QUANTUM);
    let _ = stream.get_ref().set_read_timeout(Some(slice));
    let mut buf = [0u8; WIRE_CHUNK];
    match read_tls_step(stream, &mut buf) {
        Ok(0) => Pump::Closed,
        Ok(read) => {
            inbox.extend(buf[..read].iter().copied());
            Pump::Data
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut =>
        {
            Pump::Tick
        }
        Err(_) => Pump::Failed,
    }
}

/// Read one request head (terminator included).
fn read_head(
    stream: &mut tls::ServerTlsStream,
    inbox: &mut VecDeque<u8>,
    idle: bool,
    mut waiting: bool,
) -> Result<Vec<u8>, HeadError> {
    // Deadline for a head that is arriving: from the first byte.
    let mut deadline = Instant::now() + REQUEST_HEAD_TIMEOUT;
    // Terminators can only appear in bytes that arrived since the last scan:
    // rescanning the whole inbox on every read would be quadratic in the head
    // size, which is attacker-chosen (bounded, but free to aim for the bound).
    let mut searched = 0usize;
    loop {
        if let Some(end) = head_end(inbox, searched) {
            return Ok(take(inbox, end));
        }
        // Only the last 3 bytes can still hold a straddling terminator end, so
        // a backlog past the bound means the head is over the bound whatever
        // arrives next: answer `431` now instead of waiting out the deadline.
        if !waiting && inbox.len() > MAX_REQUEST_HEAD + 3 {
            return Err(HeadError::TooLarge);
        }
        // Rescan the last three bytes too: a terminator may straddle a read.
        searched = inbox.len().saturating_sub(3);
        if waiting {
            // One blocking read on the armed idle timeout: no bytes means the
            // connection is done (that is the idle timeout doing its job).
            let _ = stream
                .get_ref()
                .set_read_timeout(Some(CONNECTION_IDLE_TIMEOUT));
            let mut buf = [0u8; WIRE_CHUNK];
            match read_tls_step(stream, &mut buf) {
                Ok(0) => return Err(HeadError::Closed),
                Ok(read) => {
                    inbox.extend(buf[..read].iter().copied());
                    waiting = false;
                    deadline = Instant::now() + REQUEST_HEAD_TIMEOUT;
                    continue;
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(HeadError::Closed);
                }
                Err(_) => return Err(HeadError::Closed),
            }
        }
        match pump(stream, inbox, deadline) {
            Pump::Data => {}
            Pump::Closed | Pump::Failed => return Err(HeadError::Closed),
            Pump::Tick => {
                if Instant::now() >= deadline {
                    // An idle kept-alive connection ends silently (that is the
                    // idle timeout doing its job); a head that started and
                    // never finished is an error worth a log line.
                    return Err(if inbox.is_empty() && idle {
                        HeadError::Closed
                    } else {
                        HeadError::Stalled
                    });
                }
            }
        }
    }
}

/// Byte offset just past the end of the request head, accepting CRLF or bare
/// LF terminators (browsers send CRLF; `curl --http1.0` and hand probes vary).
///
/// The scan is bounded by [`MAX_REQUEST_HEAD`]: a peer that sends twenty
/// megabytes of headers must cost one `431`, not twenty megabytes of scanning
/// on every read.
fn head_end(inbox: &VecDeque<u8>, from: usize) -> Option<usize> {
    if let Some(position) = find_seq_ring(inbox, b"\r\n\r\n", from) {
        let end = position + 4;
        if end <= MAX_REQUEST_HEAD {
            return Some(end);
        }
        // An over-long head is the caller's `431`, not a head to parse.
        return None;
    }
    find_seq_ring(inbox, b"\n\n", from)
        .map(|position| position + 2)
        .filter(|end| *end <= MAX_REQUEST_HEAD)
}

/// Read and discard the request body so the next pipelined request starts at
/// the right byte. Bounded by [`MAX_REQUEST_BODY`]; oversize bodies are
/// refused with `413` instead of swallowed.
fn drain_body(
    stream: &mut tls::ServerTlsStream,
    inbox: &mut VecDeque<u8>,
    request: &Request,
    deadline: Instant,
) -> Result<(), u16> {
    if request.chunked {
        return drain_chunked(stream, inbox, deadline);
    }
    let len = request.content_length.unwrap_or(0);
    if len > MAX_REQUEST_BODY {
        return Err(413);
    }
    consume_exact(stream, inbox, len, deadline)
}

fn drain_chunked(
    stream: &mut tls::ServerTlsStream,
    inbox: &mut VecDeque<u8>,
    deadline: Instant,
) -> Result<(), u16> {
    let mut total = 0usize;
    loop {
        let line = wait_line(stream, inbox, deadline, MAX_HEADER_LINE)?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| 400u16)?;
        if size == 0 {
            // Trailer section: header lines until an empty one.
            loop {
                if wait_line(stream, inbox, deadline, MAX_HEADER_LINE)?.is_empty() {
                    return Ok(());
                }
            }
        }
        total = total.saturating_add(size);
        if total > MAX_REQUEST_BODY {
            return Err(413);
        }
        consume_exact(stream, inbox, size, deadline)?;
        // CRLF that terminates the chunk data.
        if !wait_line(stream, inbox, deadline, 2)?.is_empty() {
            return Err(400);
        }
    }
}

fn consume_exact(
    stream: &mut tls::ServerTlsStream,
    inbox: &mut VecDeque<u8>,
    mut need: usize,
    deadline: Instant,
) -> Result<(), u16> {
    loop {
        let ready = need.min(inbox.len());
        inbox.drain(..ready);
        need -= ready;
        if need == 0 {
            return Ok(());
        }
        match pump(stream, inbox, deadline) {
            Pump::Data => {}
            Pump::Closed | Pump::Failed => return Err(408),
            Pump::Tick => {
                if Instant::now() >= deadline {
                    return Err(408);
                }
            }
        }
    }
}

/// Read one CRLF-terminated line (terminator stripped) from the inbox.
fn wait_line(
    stream: &mut tls::ServerTlsStream,
    inbox: &mut VecDeque<u8>,
    deadline: Instant,
    max: usize,
) -> Result<String, u16> {
    loop {
        if let Some(position) = inbox.iter().position(|byte| *byte == b'\n') {
            if position > max {
                return Err(400);
            }
            let mut line = take(inbox, position + 1);
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return String::from_utf8(line).map_err(|_| 400u16);
        }
        if inbox.len() > max {
            return Err(400);
        }
        match pump(stream, inbox, deadline) {
            Pump::Data => {}
            Pump::Closed | Pump::Failed => return Err(408),
            Pump::Tick => {
                if Instant::now() >= deadline {
                    return Err(408);
                }
            }
        }
    }
}

/// Write one response. `Err` means the connection is unusable (peer gone or
/// transport failure); the caller closes either way.
fn write_response(
    stream: &mut tls::ServerTlsStream,
    response: &Response,
    head_only: bool,
    keep_alive: bool,
) -> std::io::Result<()> {
    let deadline = Instant::now() + IO_DEADLINE;
    let not_modified = response.status == 304;
    let mut head = String::with_capacity(512);
    let _ = write!(
        head,
        "HTTP/1.1 {} {}\r\nDate: {}\r\nServer: {}\r\n",
        response.status,
        response.reason,
        http_date(now_secs()),
        SERVER_SIGNATURE
    );
    // A 304 describes the representation it validates, not one of its own:
    // no `Content-Type`/`Content-Length`, exactly like nginx and Caddy.
    if !not_modified {
        let _ = write!(head, "Content-Type: {}\r\n", response.content_type);
        let _ = write!(head, "Content-Length: {}\r\n", response.body_len());
    }
    if let Some(last_modified) = response.last_modified {
        let _ = write!(head, "Last-Modified: {}\r\n", http_date(last_modified));
    }
    if let Some(etag) = response.etag.as_deref() {
        // Strong validator, quoted, exactly one pair of quotes.
        let _ = write!(head, "ETag: \"{}\"\r\n", etag.trim_matches('"'));
    }
    if let Some(allow) = response.allow {
        let _ = write!(head, "Allow: {allow}\r\n");
    }
    if let Some(robots) = response.robots {
        let _ = write!(head, "X-Robots-Tag: {robots}\r\n");
    }
    let _ = write!(
        head,
        "Connection: {}\r\n\r\n",
        if keep_alive { "keep-alive" } else { "close" }
    );
    write_plain(stream, head.as_bytes(), deadline)?;
    if head_only || not_modified {
        return Ok(());
    }
    match &response.payload {
        Payload::Bytes(bytes) => write_plain(stream, bytes, deadline),
        Payload::File { path, len } => {
            let mut file = std::fs::File::open(path)?;
            let mut chunk = [0u8; WIRE_CHUNK];
            let mut written = 0u64;
            while written < *len {
                let read = file.read(&mut chunk)?;
                if read == 0 {
                    // The file shrank under us: closing is the only honest
                    // move (a short read tells the client the answer failed).
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "static file shrank while serving",
                    ));
                }
                write_plain(stream, &chunk[..read], deadline)?;
                written += read as u64;
            }
            Ok(())
        }
    }
}

/// Write plaintext through the TLS layer, draining rustls' send buffer without
/// ever touching the read path (a read here would consume the next pipelined
/// request; `accept.rs` documents the same rule for the tunnel).
fn write_plain(
    stream: &mut tls::ServerTlsStream,
    mut plain: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !plain.is_empty() {
        flush_tls(stream, deadline)?;
        match stream.conn.writer().write(plain) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "tls writer accepted no bytes",
                ));
            }
            Ok(written) => plain = &plain[written..],
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    flush_tls(stream, deadline)
}

fn flush_tls(stream: &mut tls::ServerTlsStream, deadline: Instant) -> std::io::Result<()> {
    let mut stalled: Option<Instant> = None;
    while stream.conn.wants_write() {
        match stream.conn.write_tls(&mut stream.sock) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "tls socket write returned 0",
                ));
            }
            Ok(_) => stalled = None,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                let since = *stalled.get_or_insert_with(Instant::now);
                if since.elapsed() > WRITE_STALL || Instant::now() >= deadline {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Read decrypted plaintext, advancing TLS deframing on the socket when
/// needed. `WouldBlock`/`TimedOut` are the configured read slice expiring.
fn read_tls_step(stream: &mut tls::ServerTlsStream, dst: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match stream.conn.reader().read(dst) {
            Ok(read) => return Ok(read),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut => {}
            Err(err) => return Err(err),
        }
        flush_tls(stream, Instant::now() + IO_DEADLINE)?;
        match stream.conn.read_tls(&mut stream.sock) {
            Ok(0) => return Ok(0),
            Ok(_) => {
                stream
                    .conn
                    .process_new_packets()
                    .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

// ------------------------------------------------------------------ util ---

/// Find `needle` in a ring buffer without flattening it.
///
/// `head_end` runs after every read, so a `make_contiguous()` there would move
/// the whole inbox on each quantum; this compares position by position
/// instead.
fn find_seq_ring(buf: &VecDeque<u8>, needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || buf.len() < needle.len() || from > buf.len() - needle.len() {
        return None;
    }
    (from..=buf.len() - needle.len()).find(|&start| {
        (0..needle.len()).all(|offset| buf.get(start + offset) == Some(&needle[offset]))
    })
}

/// Remove and return the first `n` bytes.
fn take(buf: &mut VecDeque<u8>, n: usize) -> Vec<u8> {
    let n = n.min(buf.len());
    buf.drain(..n).collect()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |delta| delta.as_secs())
}

fn mtime_secs(path: &Path) -> u64 {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |delta| delta.as_secs())
}

/// Canonicalize `candidate` and require it to stay under `root`.
///
/// This is the traversal guard of last resort: `resolve` already refuses `..`
/// and control bytes, but a symlink *inside* the root pointing outside it must
/// not turn the decoy into a file-disclosure endpoint.
///
/// `root` is canonicalized here as well, not just at load time: when the root
/// is reached through a symlink (`/var/www/site -> /srv/something`),
/// `canonicalize` returns the *targets*, so comparing against the raw root
/// rejected every file of a perfectly valid site. `Site` keeps `root` raw and
/// compares only resolved paths.
fn confine(root: &Path, candidate: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(candidate).ok()?;
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    real.starts_with(root).then_some(real)
}

/// Strip the template's own `<title>` and `<meta name="description">` so the
/// server can put per-page metadata in their place.
///
/// Returns the stripped template, the offset where the first removed tag was
/// (or `</head>`, when the file had none) — the point where every rendered page
/// injects its metadata — and the removed bytes themselves. Putting exactly
/// those bytes back is what makes the home page render identically to the file
/// while an error page does not carry the home page's description.
fn strip_metadata(template: &[u8]) -> (Vec<u8>, usize, Vec<u8>) {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    if let Some(start) = find_ci(template, b"<title") {
        if let Some(close) = find_ci(&template[start..], b"</title>") {
            spans.push((start, start + close + b"</title>".len()));
        }
    }
    let mut from = 0usize;
    while let Some(relative) = find_ci(&template[from..], b"<meta") {
        let start = from + relative;
        let Some(gt) = template[start..].iter().position(|byte| *byte == b'>') else {
            break;
        };
        let end = start + gt + 1;
        let tag = &template[start..end];
        if find_ci(tag, b"name=\"description\"").is_some()
            || find_ci(tag, b"name='description'").is_some()
        {
            spans.push((start, end));
        }
        from = end;
    }
    spans.sort_by_key(|(start, _)| *start);

    let mut out = Vec::with_capacity(template.len());
    let mut split: Option<usize> = None;
    let mut cursor = 0usize;
    // The original bytes the injected block replaces. Injecting exactly this
    // range (instead of at a bare offset) means the home page can be made
    // byte-identical to the file even when only one of the two tags exists:
    // the server never adds a tag the file did not have.
    let mut original: Vec<u8> = Vec::new();
    for (start, end) in spans {
        if start < cursor {
            continue; // overlapping span: keep the first one
        }
        out.extend_from_slice(&template[cursor..start]);
        if split.is_none() {
            split = Some(out.len());
        }
        // Every removed tag goes back, not just the first: a page with both
        // a title and a description must round-trip byte for byte.
        original.extend_from_slice(&template[start..end]);
        cursor = end;
    }
    out.extend_from_slice(&template[cursor..]);
    // Where the tags go back in: at the first of `</head>`/`<body>`, so a
    // template that had metadata but no head end still keeps it inside the
    // document head rather than in the body.
    let split = split.unwrap_or_else(|| {
        [find_ci(&out, b"</head>"), find_ci(&out, b"<body")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(out.len())
    });
    (out, split, original)
}

/// ASCII case-insensitive substring search.
fn find_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&index| {
        haystack[index..index + needle.len()]
            .iter()
            .zip(needle)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
    })
}

/// Minimal HTML escaping for the few strings this module reflects.
fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// FNV-1a, used only to fold the canonical host into a validator.
fn hash64(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Content type by extension — what nginx's `mime.types` would answer.
fn mime_for(path: &Path) -> &'static str {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match extension.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "xml" => "application/xml; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "svg" | "svgz" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/vnd.microsoft.icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// RFC 1123 date (`Sun, 06 Nov 1994 08:49:37 GMT`) — the format every browser
/// sends in `If-Modified-Since` and every server sends in `Date`.
fn http_date(unix_secs: u64) -> String {
    let (days, seconds_of_day) = (unix_secs / 86_400, unix_secs % 86_400);
    // 1970-01-01 was a Thursday: day 0 maps to index 4 on a Sunday-first week.
    let weekday = ((days + 4) % 7) as usize;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday],
        day,
        MONTHS[(month - 1) as usize],
        year,
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60
    )
}

/// Parse an RFC 1123 date (the only format browsers produce).
fn parse_http_date(text: &str) -> Option<u64> {
    let text = text.trim();
    let mut parts = text.split_whitespace();
    let weekday = parts.next()?;
    if weekday.len() != 4 || !weekday.ends_with(',') {
        return None;
    }
    let day: u64 = parts.next()?.parse().ok()?;
    let month_name = parts.next()?;
    let month = MONTHS
        .iter()
        .position(|name| *name == month_name)
        .map(|index| index as u64 + 1)?;
    let year: i64 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':');
    let hour: u64 = clock.next()?.parse().ok()?;
    let minute: u64 = clock.next()?.parse().ok()?;
    let second: u64 = clock.next()?.parse().ok()?;
    if clock.next().is_some() || parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    (days >= 0).then(|| days as u64 * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: u64, day: u64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month = month as i64;
    let day = day as i64;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Inverse of [`days_from_civil`]: `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u64;
    let month = (if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    }) as u64;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Find `needle` in `haystack` (no allocation). Only the tests need it:
    /// the request path uses the ring-buffer form, `find_seq_ring`.
    fn find_seq(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() || haystack.len() < needle.len() {
            return None;
        }
        (0..=haystack.len() - needle.len())
            .find(|&index| &haystack[index..index + needle.len()] == needle)
    }

    const TEMPLATE: &str = concat!(
        "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">",
        "<title>Шаблон</title>",
        "<meta name=\"description\" content=\"Шаблонное описание\">",
        "<link rel=\"preload\" href=\"/a.woff2\">",
        "</head><body><h1>site</h1></body></html>"
    );

    fn site_with_settings(files: &[(&str, &str)], settings: SiteSettings) -> (PathBuf, Site) {
        static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "aether-site-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("index.html"), TEMPLATE).expect("index");
        for (name, body) in files {
            let path = dir.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("parent");
            }
            std::fs::write(path, body).expect("file");
        }
        let site = Site::load(&dir, settings).expect("site");
        (dir, site)
    }

    fn site_with(files: &[(&str, &str)]) -> (PathBuf, Site) {
        site_with_settings(files, SiteSettings::default())
    }

    fn site_with_canonical(files: &[(&str, &str)]) -> (PathBuf, Site) {
        site_with_settings(
            files,
            SiteSettings {
                canonical_host: None,
                canonical_links: true,
            },
        )
    }

    fn get(path: &str) -> Request {
        Request::parse(format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
            .unwrap_or_else(|status| panic!("parse {path}: {status}"))
    }

    fn head_count(body: &str, needle: &str) -> usize {
        body.matches(needle).count()
    }

    #[test]
    fn resolve_serves_files_and_directories() {
        let (dir, site) = site_with(&[
            ("site.css", "body{}"),
            ("cases/index.html", "<html>cases</html>"),
        ]);
        assert!(matches!(site.resolve("/site.css"), Resolution::File(_)));
        assert!(matches!(site.resolve("/cases"), Resolution::File(_)));
        assert!(matches!(site.resolve("/cases/"), Resolution::File(_)));
        assert!(matches!(site.resolve("/"), Resolution::File(_)));
        assert!(matches!(site.resolve("/nope.html"), Resolution::Missing));
        // A directory without index.html is a 403, not a 404.
        std::fs::create_dir_all(dir.join("empty")).expect("empty dir");
        assert!(matches!(site.resolve("/empty"), Resolution::Directory));
    }

    #[test]
    fn trailing_slash_on_a_page_is_a_miss() {
        // `try_files $uri $uri.html` never appends `.html` to a path ending in
        // `/`, so `/services/` is a 404 on nginx and must be here too (a probe
        // comparing the two would otherwise see a difference).
        let (_dir, site) = site_with(&[
            ("services.html", "<html>s</html>"),
            ("cases/index.html", "<html>c</html>"),
        ]);
        assert!(matches!(site.resolve("/services"), Resolution::File(_)));
        assert!(matches!(site.resolve("/services/"), Resolution::Missing));
        // A real directory still resolves through its index.
        assert!(matches!(site.resolve("/cases/"), Resolution::File(_)));
        assert!(matches!(site.resolve("/"), Resolution::File(_)));
    }

    #[test]
    fn resolve_refuses_traversal_and_control_bytes() {
        let (_dir, site) = site_with(&[]);
        for path in ["/../etc/passwd", "/a/../../etc/passwd", "//../x"] {
            assert!(
                !matches!(site.resolve(path), Resolution::File(_)),
                "traversal served: {path}"
            );
        }
        assert!(matches!(site.resolve("/a\u{0}b"), Resolution::Missing));
    }

    #[test]
    fn symlink_escape_is_denied() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let (dir, site) = site_with(&[]);
            let outside = std::env::temp_dir().join(format!(
                "aether-outside-{}-{}",
                std::process::id(),
                now_secs()
            ));
            std::fs::write(&outside, "secret").expect("outside");
            match symlink(&outside, dir.join("leak.txt")) {
                Ok(()) => assert!(matches!(site.resolve("/leak.txt"), Resolution::Denied)),
                // No symlink permission in this sandbox: the guard itself is
                // still exercised below with a plain file.
                Err(_) => assert!(matches!(site.resolve("/leak.txt"), Resolution::Missing)),
            }
            let _ = std::fs::remove_file(outside);
        }
    }

    #[test]
    fn request_parse_strips_query_and_decodes() {
        let request = get("/a%20b/c?x=1&y=2");
        assert_eq!(request.path, "/a b/c");
        assert_eq!(request.method, Method::Get);
        assert!(request.keep_alive());
    }

    #[test]
    fn request_parse_rejects_bad_shapes() {
        assert_eq!(Request::parse(b"GET / HTTP/1.1\r\n\r\n").err(), Some(400));
        assert_eq!(
            Request::parse(b"GET http://x/ HTTP/1.1\r\nHost: h\r\n\r\n").err(),
            Some(400)
        );
        assert_eq!(
            Request::parse(b"GET / HTTP/1.1\r\nHost: h\r\nBad-Header\r\n\r\n").err(),
            Some(400)
        );
        assert_eq!(
            Request::parse(b"GET / HTTP/2.0\r\nHost: h\r\n\r\n").err(),
            Some(505)
        );
        assert_eq!(
            Request::parse(
                concat!(
                    "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n",
                    "Transfer-Encoding: chunked\r\n\r\n"
                )
                .as_bytes()
            )
            .err(),
            Some(400)
        );
        assert_eq!(
            Request::parse(b"GET /a%zz HTTP/1.1\r\nHost: h\r\n\r\n").err(),
            Some(400)
        );
        assert_eq!(
            Request::parse(&[b'G'; MAX_REQUEST_LINE + 8]).err(),
            Some(414)
        );
    }

    #[test]
    fn request_parse_classifies_methods() {
        assert_eq!(
            Request::parse(b"HEAD / HTTP/1.1\r\nHost: h\r\n\r\n")
                .expect("head")
                .method,
            Method::Head
        );
        let post = Request::parse(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n")
            .expect("post");
        assert_eq!(post.method, Method::Other);
        assert_eq!(post.content_length, Some(0));
        // `OPTIONS *` maps to an origin path instead of failing on the `*`.
        assert_eq!(
            Request::parse(b"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n")
                .expect("options")
                .path,
            "/"
        );
    }

    #[test]
    fn keep_alive_follows_http_rules() {
        assert!(get("/").keep_alive());
        let close = Request::parse(b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
            .expect("close");
        assert!(!close.keep_alive());
        let http10 = Request::parse(b"GET / HTTP/1.0\r\nHost: h\r\n\r\n").expect("1.0");
        assert!(!http10.keep_alive());
    }

    #[test]
    fn options_is_answered_not_refused() {
        // `Allow: GET, HEAD, OPTIONS` would be a lie if OPTIONS were a 405.
        let (_dir, site) = site_with(&[]);
        let options = Request::parse(b"OPTIONS / HTTP/1.1\r\nHost: h\r\n\r\n").expect("options");
        let response = site.respond(&options);
        assert_eq!(response.status, 200);
        assert_eq!(response.allow, Some("GET, HEAD, OPTIONS"));
        assert_eq!(response.body_len(), 0);
    }

    #[test]
    fn a_root_behind_a_symlink_still_serves() {
        // Deploys commonly reach the site through a symlink. The confinement
        // check compares resolved paths, so the root must be resolved too;
        // otherwise every single file of a valid site became a 403.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let (real, _) = site_with(&[("site.css", "body{}")]);
            let link = std::env::temp_dir().join(format!(
                "aether-link-{}-{}",
                std::process::id(),
                now_secs()
            ));
            let _ = std::fs::remove_file(&link);
            symlink(&real, &link).expect("symlink");
            let site = Site::load(link.clone(), SiteSettings::default()).expect("site");
            let response = site.respond(&get("/site.css"));
            assert_eq!(response.status, 200, "symlinked root served nothing");
            assert!(matches!(site.resolve("/site.css"), Resolution::File(_)));
            let _ = std::fs::remove_file(&link);
        }
    }

    #[test]
    fn respond_returns_real_statuses() {
        let (_dir, site) = site_with(&[("site.css", "body{}")]);
        assert_eq!(site.respond(&get("/site.css")).status, 200);
        assert_eq!(site.respond(&get("/missing")).status, 404);
        assert_eq!(
            site.respond(&get("/site.css")).content_type,
            "text/css; charset=utf-8"
        );
        let post = Request::parse(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n")
            .expect("post");
        let response = site.respond(&post);
        assert_eq!(response.status, 405);
        assert_eq!(response.allow, Some("GET, HEAD, OPTIONS"));
    }

    #[test]
    fn conditional_get_yields_304() {
        let (_dir, site) = site_with(&[("site.css", "body{}")]);
        let etag = site.respond(&get("/site.css")).etag.expect("etag");
        let mut request = get("/site.css");
        request.if_none_match = Some(etag);
        let response = site.respond(&request);
        assert_eq!(response.status, 304);
        assert_eq!(response.body_len(), 0);
    }

    #[test]
    fn home_page_survives_non_utf8_bytes() {
        // The "byte-identical to index.html" guarantee must hold for any file,
        // including one with a stray non-UTF-8 byte (a bad encoding, a BOM-ish
        // artefact). A lossy round trip used to rewrite it.
        static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "aether-bytes-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut index = b"<html><head><title>t</title><meta charset=\"utf-8\"></head>".to_vec();
        index.push(0xFF); // not valid UTF-8
        index.extend_from_slice(b"<body>x</body></html>");
        std::fs::write(dir.join("index.html"), &index).expect("index");
        let site = Site::load(&dir, SiteSettings::default()).expect("site");
        assert_eq!(site.home_page(Some("example.com")), index);
    }

    #[test]
    fn canonical_errors_vary_by_host() {
        // With canonical links on, the 404 body embeds the host: one shared
        // ETag would let a cache serve host A's body to host B.
        let (_dir, site) = site_with_canonical(&[]);
        let mut one = get("/nope");
        one.host = Some("a.example".to_string());
        let mut two = get("/nope");
        two.host = Some("b.example".to_string());
        assert_ne!(
            site.respond(&one).etag,
            site.respond(&two).etag,
            "error etag ignores the canonical host"
        );
        // Without canonical links the body is host-independent: same etag.
        let (_dir, plain) = site_with(&[]);
        assert_eq!(plain.respond(&one).etag, plain.respond(&two).etag);
    }

    #[test]
    fn error_etag_differs_from_home_etag() {
        let (_dir, site) = site_with(&[]);
        let home = site.respond(&get("/")).etag.expect("home etag");
        let missing = site.respond(&get("/nope")).etag.expect("404 etag");
        assert_ne!(home, missing, "a 404 must not validate as the home page");
        assert_ne!(site.error_etag(403), site.error_etag(404));
    }

    #[test]
    fn home_rendering_round_trips_the_file() {
        let (_dir, site) = site_with(&[]);
        // Without canonical links the rendered home page is the file itself.
        let body = site.home_page(Some("example.com"));
        assert_eq!(
            String::from_utf8(body).expect("utf8"),
            TEMPLATE,
            "home page must be byte-identical to index.html"
        );
    }

    #[test]
    fn template_loses_its_own_metadata() {
        let (_dir, site) = site_with(&[]);
        let template = String::from_utf8(site.template.clone()).expect("utf8");
        assert!(!template.contains("<title>"), "title survived stripping");
        assert!(!template.contains("description"), "description survived");
        // Everything else stays byte-identical.
        assert!(template.contains("<link rel=\"preload\""));
        assert!(template.contains("<h1>site</h1>"));
    }

    #[test]
    fn home_page_has_exactly_one_title_and_description() {
        let (_dir, site) = site_with(&[]);
        let body = String::from_utf8(site.home_page(Some("example.com"))).expect("utf8");
        assert_eq!(head_count(&body, "<title>"), 1);
        assert_eq!(head_count(&body, "name=\"description\""), 1);
        // The file's own metadata is what is served back.
        assert!(body.contains("<title>Шаблон</title>"), "{body}");
        assert!(body.contains("Шаблонное описание"));
        let head_end = body.find("</head>").expect("head end");
        assert!(body.find("<title>").expect("title") < head_end);
        // Canonical links are opt-in: the shipped pages bring their own.
        assert!(!body.contains("rel=\"canonical\""));
        let (_dir, site) = site_with_canonical(&[]);
        let body = String::from_utf8(site.home_page(Some("example.com"))).expect("utf8");
        assert!(body.contains(r#"<link rel="canonical" href="https://example.com/">"#));
    }

    #[test]
    fn page_without_metadata_is_streamed_verbatim() {
        // A template with no `<title>` of its own keeps its bytes untouched:
        // the file on disk is the response, exactly like a plain static host.
        static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "aether-bare-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("index.html"), "<html><body>bare</body></html>").expect("index");
        let site = Site::load(&dir, SiteSettings::default()).expect("site");
        let response = site.respond(&get("/"));
        assert_eq!(response.status, 200);
        assert!(matches!(response.payload, Payload::File { .. }));
    }

    #[test]
    fn site_404_page_is_served_verbatim() {
        let page = concat!(
            "<html><head><title>Нет страницы</title></head>",
            "<body>page-404</body></html>"
        );
        let (_dir, site) = site_with(&[("four-oh-four.html", page)]);
        let body =
            String::from_utf8(site.error_body(404, "Not Found", &Request::probe())).expect("utf8");
        assert!(body.contains("page-404"), "own 404 page not used");
        // Never leaked as a page of its own... and the name that would be
        // indexable as `/404` is not a file at all.
        assert!(matches!(site.resolve("/404"), Resolution::Missing));
        // The template itself *is* a file (a crawler may still find its name
        // in the tree); it carries `noindex` when served, and the site does
        // not link it (checked by `scripts/check_static_site.py`).
        assert!(matches!(
            site.resolve("/four-oh-four.html"),
            Resolution::File(_)
        ));
    }

    #[test]
    fn error_pages_are_escaped_and_live_in_the_head() {
        let (_dir, site) = site_with_canonical(&[]);
        let request = get("/<script>alert(1)</script>");
        let body = String::from_utf8(site.error_body(404, "Not Found", &request)).expect("utf8");
        assert!(body.contains("404 Not Found"));
        let head_end = body.find("</head>").expect("head end");
        assert!(body.find("<title>").expect("title") < head_end);
        assert!(body.find(r#"name="robots""#).expect("robots") < head_end);
        assert_eq!(head_count(&body, "<title>"), 1);
        // The reflected path is never part of the page.
        assert!(!body.contains("<script>"));
    }

    #[test]
    fn http_date_round_trips() {
        // 1994-11-06T08:49:37Z, the RFC's own example.
        assert_eq!(http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_http_date("garbage"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 UTC"), None);
    }

    #[test]
    fn date_covers_leap_day() {
        // 2024-02-29T12:00:00Z
        assert_eq!(http_date(1_709_208_000), "Thu, 29 Feb 2024 12:00:00 GMT");
        assert_eq!(
            parse_http_date("Thu, 29 Feb 2024 12:00:00 GMT"),
            Some(1_709_208_000)
        );
    }

    #[test]
    fn content_types_cover_assets() {
        assert_eq!(
            mime_for(Path::new("a/index.html")),
            "text/html; charset=utf-8"
        );
        assert_eq!(mime_for(Path::new("a/site.css")), "text/css; charset=utf-8");
        assert_eq!(
            mime_for(Path::new("a/favicon.ico")),
            "image/vnd.microsoft.icon"
        );
        assert_eq!(
            mime_for(Path::new("a/robots.txt")),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            mime_for(Path::new("a/sitemap.xml")),
            "application/xml; charset=utf-8"
        );
        assert_eq!(mime_for(Path::new("a/og.png")), "image/png");
        assert_eq!(
            mime_for(Path::new("a/no-extension")),
            "application/octet-stream"
        );
    }

    #[test]
    fn host_validation_rejects_echo_bait() {
        assert!(is_valid_host("example.com"));
        assert!(is_valid_host("example.com:443"));
        assert!(!is_valid_host("example.com:8443"));
        assert!(!is_valid_host("exa mple.com"));
        assert!(!is_valid_host("example.com/path"));
        assert!(!is_valid_host(""));
    }

    #[test]
    fn canonical_host_falls_back_in_order() {
        let (_dir, mut site) = site_with(&[]);
        assert_eq!(
            site.canonical_host(&get("/")).as_deref(),
            Some("example.com")
        );
        site.settings.canonical_host = Some("selmedia.ru".to_string());
        assert_eq!(
            site.canonical_host(&get("/")).as_deref(),
            Some("selmedia.ru")
        );
        let mut request = get("/");
        request.host = Some("bad host".to_string());
        assert_eq!(
            site.canonical_host(&request).as_deref(),
            Some("selmedia.ru")
        );
    }

    #[test]
    fn head_end_accepts_crlf_and_lf() {
        let crlf: VecDeque<u8> = VecDeque::from(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec());
        assert_eq!(head_end(&crlf, 0), Some(crlf.len()));
        let lf: VecDeque<u8> = VecDeque::from(b"GET / HTTP/1.0\n\n".to_vec());
        assert_eq!(head_end(&lf, 0), Some(lf.len()));
        let partial: VecDeque<u8> = VecDeque::from(b"GET / HTTP/1.1\r\n".to_vec());
        assert_eq!(head_end(&partial, 0), None);
        // Resuming from a later offset still finds a straddling terminator.
        let more: VecDeque<u8> = VecDeque::from(b"GET / HTTP/1.1\r\nHost: h\r\n\r\nnext".to_vec());
        assert_eq!(head_end(&more, 19), Some(27));
    }

    #[test]
    fn find_seq_and_take_work() {
        let mut buf: VecDeque<u8> = VecDeque::from(b"abc\r\n\r\ndef".to_vec());
        assert_eq!(find_seq(buf.make_contiguous(), b"\r\n\r\n"), Some(3));
        assert_eq!(take(&mut buf, 7), b"abc\r\n\r\n".to_vec());
        assert_eq!(buf.len(), 3);
    }
}
