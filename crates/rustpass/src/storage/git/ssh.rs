// SPDX-FileCopyrightText: 2026 Zexin Yuan <gpm@yzx9.xyz>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SSH transport for libgit2, built on `russh`.
//!
//! libgit2's own SSH transport (libssh2) knows neither post-quantum user keys
//! nor post-quantum key exchange, and can only trust servers listed in a
//! `known_hosts` file, which Android does not have. This module registers a
//! replacement for `ssh://` and `user@host:path` remotes; libgit2 still drives
//! the git protocol and just reads and writes the byte stream opened here.
//!
//! **Server identity.** A server is trusted only if its host key matches the one
//! the user confirmed and we pinned ([`GitAuth::Ssh`]'s `host_key`), or, with no
//! pin, one recorded in the user's `known_hosts` (desktop). The check happens
//! before authentication, so an unknown or changed server never learns which
//! key we would have offered. The pin names the key's algorithm, and only that
//! algorithm is then negotiated, so a server that later adds a second host key
//! does not look like an attack.
//!
//! **Credentials** reach the transport through a thread-local set by
//! [`AuthScope`]: libgit2 creates transports on the thread that runs the
//! operation, and its own credential callback cannot carry a post-quantum key.

use std::borrow::Cow;
use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use git2::transport::{Service, SmartSubtransport, SmartSubtransportStream, Transport};
use russh::client::{self, Handle, Msg};
use russh::keys::{
    Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Preferred};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::time::{Instant, timeout};

use super::transport::cancelled;
use crate::error::{Error, ErrorCode};
use crate::storage::{CancelToken, GitAuth};

/// Ceiling for the TCP connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Ceiling for the handshake, for authentication, and for any stalled read or
/// write afterwards.
const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// How often a blocked operation looks at its cancel token.
const CANCEL_POLL: Duration = Duration::from_millis(100);
/// Longest slice of server-supplied error text we repeat to the user.
const MAX_REMOTE_TEXT: usize = 200;

/// Opens every host-key error message. libgit2 only carries text, so the error
/// classifiers recognize the condition by this prefix.
pub(crate) const HOST_KEY_ERROR: &str = "SSH server identity";

/// Host key algorithms we accept, most preferred first: post-quantum hybrids,
/// then classic ones. SHA-1 RSA signatures are left out deliberately.
const HOST_KEY_ORDER: &[Algorithm] = &[
    Algorithm::MlDsa44Ed25519,
    Algorithm::MlDsa87P384,
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
];

// ── Per-operation credentials ───────────────────────────────────────────────

#[derive(Clone)]
struct Session {
    auth: GitAuth,
    cancel: Option<CancelToken>,
}

thread_local! {
    static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) };
}

/// Makes `auth` available to SSH transports created on this thread until
/// dropped. Every network operation must hold one.
pub(super) struct AuthScope(Option<Session>);

impl AuthScope {
    pub(super) fn enter(auth: &GitAuth, cancel: Option<&CancelToken>) -> Result<Self, Error> {
        ensure_registered()?;
        let session = Session {
            auth: auth.clone(),
            cancel: cancel.cloned(),
        };
        Ok(Self(SESSION.replace(Some(session))))
    }
}

impl Drop for AuthScope {
    fn drop(&mut self) {
        SESSION.set(self.0.take());
    }
}

/// Register the transport with libgit2, once per process.
#[allow(unsafe_code)]
pub(super) fn ensure_registered() -> Result<(), Error> {
    static REGISTERED: OnceLock<Result<(), String>> = OnceLock::new();
    REGISTERED
        .get_or_init(|| {
            // SAFETY: registration must not race the creation of a transport.
            // Every network operation goes through `AuthScope::enter`, which
            // blocks here until the one registration has finished.
            unsafe {
                git2::transport::register("ssh", |remote| {
                    let session = SESSION.with_borrow(Clone::clone).ok_or_else(|| {
                        git2::Error::from_str("SSH transport used without credentials")
                    })?;
                    Transport::smart(remote, false, Subtransport { session })
                })
            }
            .map_err(|e| e.message().to_string())
        })
        .clone()
        .map_err(|e| Error::new(ErrorCode::StoreError, e))
}

/// Drives the async SSH sessions behind libgit2's blocking calls.
fn runtime() -> Result<&'static Runtime, git2::Error> {
    static RT: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("gpm-ssh")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| fail(format!("cannot start the SSH runtime: {e}")))
}

fn fail(message: impl AsRef<str>) -> git2::Error {
    git2::Error::from_str(message.as_ref())
}

/// Await `fut`, giving up on cancellation or after `limit`.
async fn guarded<T>(
    cancel: Option<&CancelToken>,
    limit: Duration,
    fut: impl Future<Output = T>,
) -> Result<T, git2::Error> {
    let mut fut = std::pin::pin!(fut);
    let deadline = Instant::now() + limit;
    loop {
        if cancelled(cancel) {
            return Err(fail("SSH operation cancelled"));
        }
        if let Ok(value) = timeout(CANCEL_POLL, fut.as_mut()).await {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(fail("SSH connection timeout"));
        }
    }
}

// ── Remote URLs ─────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
struct Target {
    user: Option<String>,
    host: String,
    port: u16,
    path: String,
}

impl Target {
    /// Parse `ssh://[user@]host[:port]/path` or scp-style `[user@]host:path`.
    fn parse(url: &str) -> Option<Self> {
        let url = url.trim();
        let (authority, path, scp) = match url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("ssh") => {
                let (authority, path) = rest.split_at(rest.find('/')?);
                (authority, percent_decode(path)?, false)
            }
            Some(_) => return None,
            None => {
                // An IPv6 literal carries colons of its own.
                let from = url.find(']').unwrap_or(0);
                let colon = from + url.get(from..)?.find(':')?;
                let (authority, rest) = url.split_at(colon);
                (authority, rest.get(1..)?.to_string(), true)
            }
        };
        let (user, host_port) = match authority.rsplit_once('@') {
            // A password in the URL is never used; drop it.
            Some((userinfo, host)) => {
                let user = userinfo.split_once(':').map_or(userinfo, |(user, _)| user);
                (Some(percent_decode(user)?), host)
            }
            None => (None, authority),
        };
        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            let (host, tail) = rest.split_once(']')?;
            (host, tail.strip_prefix(':'))
        } else if scp {
            (host_port, None)
        } else {
            host_port
                .split_once(':')
                .map_or((host_port, None), |(host, port)| (host, Some(port)))
        };
        let port = match port {
            None | Some("") => 22,
            Some(port) => port.parse().ok()?,
        };
        // `/~user/x` means "relative to that user's home", as in git.
        let path = path
            .strip_prefix('/')
            .filter(|rest| rest.starts_with('~'))
            .map_or(path.clone(), str::to_string);
        // A leading dash would be read as an option on the server.
        let bad = host.is_empty() || host.starts_with('-') || path.is_empty() || path == "/";
        if bad || path.starts_with('-') || path.contains(['\0', '\n', '\r']) {
            return None;
        }
        Some(Self {
            user: user.filter(|u| !u.is_empty()),
            host: host.to_string(),
            port,
            path,
        })
    }

    fn command(&self, service: Service) -> String {
        let program = match service {
            Service::UploadPackLs | Service::UploadPack => "git-upload-pack",
            Service::ReceivePackLs | Service::ReceivePack => "git-receive-pack",
        };
        // `!` is special to csh even inside single quotes; git escapes it too.
        let path = self.path.replace('\'', r"'\''").replace('!', r"'\!'");
        format!("{program} '{path}'")
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next()?, bytes.next()?];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

// ── Server identity ─────────────────────────────────────────────────────────

/// A host key as pinned in `repo.json` and shown to the user:
/// `<algorithm> SHA256:<fingerprint>`.
fn describe(key: &PublicKey) -> String {
    format!("{} {}", key.algorithm(), key.fingerprint(HashAlg::Sha256))
}

/// Check that `pin` has the shape [`describe`] produces.
///
/// # Errors
///
/// Returns [`ErrorCode::SshHostKey`] for anything else.
pub(crate) fn validate_host_key(pin: &str) -> Result<(), Error> {
    pinned_algorithms(pin).map(|_| ()).ok_or_else(|| {
        Error::new(
            ErrorCode::SshHostKey,
            format!("{HOST_KEY_ERROR} is not in a recognized format"),
        )
    })
}

/// The algorithms to negotiate for a pinned key, or `None` for a malformed pin.
fn pinned_algorithms(pin: &str) -> Option<Vec<Algorithm>> {
    let (algorithm, fingerprint) = pin.split_once(' ')?;
    ssh_key::Fingerprint::from_str(fingerprint).ok()?;
    let allowed = offers(&[Algorithm::from_str(algorithm).ok()?]);
    (!allowed.is_empty()).then_some(allowed)
}

/// The subset of [`HOST_KEY_ORDER`] that yields one of `keys`. An RSA key's own
/// algorithm carries no hash, so it matches every RSA entry.
fn offers(keys: &[Algorithm]) -> Vec<Algorithm> {
    HOST_KEY_ORDER
        .iter()
        .filter(|a| {
            let rsa = matches!(a, Algorithm::Rsa { .. });
            keys.iter()
                .any(|k| k == *a || (rsa && matches!(k, Algorithm::Rsa { .. })))
        })
        .cloned()
        .collect()
}

/// Keys the user already trusts for this host outside gpm.
#[cfg(not(target_os = "android"))]
fn known_hosts(target: &Target) -> Vec<PublicKey> {
    russh::keys::known_hosts::known_host_keys(&target.host, target.port).map_or_else(
        |_| Vec::new(),
        |keys| keys.into_iter().map(|(_, key)| key).collect(),
    )
}

/// Android has no `known_hosts`.
#[cfg(target_os = "android")]
fn known_hosts(_target: &Target) -> Vec<PublicKey> {
    Vec::new()
}

enum Trust {
    /// Pinned in the repository config, as written by [`describe`].
    Pinned(String),
    /// Listed in `known_hosts`. May be empty, in which case nothing matches.
    Known(Vec<PublicKey>),
}

impl Trust {
    fn accepts(&self, key: &PublicKey) -> bool {
        match self {
            Self::Pinned(pin) => *pin == describe(key),
            Self::Known(keys) => keys.iter().any(|k| k.key_data() == key.key_data()),
        }
    }

    fn algorithms(&self) -> Result<Vec<Algorithm>, git2::Error> {
        match self {
            Self::Pinned(pin) => pinned_algorithms(pin)
                .ok_or_else(|| fail(format!("{HOST_KEY_ERROR} saved for this store is damaged"))),
            Self::Known(keys) => {
                let known = offers(&keys.iter().map(PublicKey::algorithm).collect::<Vec<_>>());
                Ok(if known.is_empty() {
                    HOST_KEY_ORDER.to_vec()
                } else {
                    known
                })
            }
        }
    }

    /// Whether the user has never vouched for this server at all.
    fn is_first_contact(&self) -> bool {
        matches!(self, Self::Known(keys) if keys.is_empty())
    }
}

/// Why a server was refused, and what the user can do about it.
fn rejection(target: &Target, first_contact: bool, seen: Option<&str>) -> String {
    let host = &target.host;
    let seen = seen.unwrap_or("no key of the expected type");
    if first_contact {
        format!(
            "{HOST_KEY_ERROR} for {host} has not been confirmed yet ({seen}). \
             Check it under Settings, SSH key."
        )
    } else {
        format!(
            "{HOST_KEY_ERROR} for {host} has CHANGED (now {seen}). Someone may be \
             intercepting the connection. Only if you know the server's key was \
             replaced, confirm the new one under Settings, SSH key."
        )
    }
}

struct Verifier {
    trust: Trust,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Verifier {
    type Error = russh::Error;

    #[expect(clippy::unused_async_trait_impl)]
    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, russh::Error> {
        // We never offer certificate algorithms, so a certificate is a refusal.
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_key else {
            return Ok(false);
        };
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(describe(key));
        }
        Ok(self.trust.accepts(key))
    }
}

/// Connect and run the key exchange, which includes the host key check.
/// Returns the session, or the refused host key's description if any.
async fn handshake(
    target: &Target,
    trust: Trust,
    cancel: Option<&CancelToken>,
) -> Result<Handle<Verifier>, (git2::Error, Option<String>)> {
    let host = &target.host;
    let algorithms = trust.algorithms().map_err(|e| (e, None))?;
    let socket = guarded(
        cancel,
        CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), target.port)),
    )
    .await
    .map_err(|e| (e, None))?
    .map_err(|e| (fail(format!("unable to connect to {host}: {e}")), None))?;
    let _ = socket.set_nodelay(true);

    let config = Arc::new(client::Config {
        preferred: Preferred {
            key: Cow::Owned(algorithms),
            ..Preferred::DEFAULT
        },
        ..client::Config::default()
    });
    let seen = Arc::new(Mutex::new(None));
    let first_contact = trust.is_first_contact();
    let verifier = Verifier {
        trust,
        seen: Arc::clone(&seen),
    };
    let result = guarded(
        cancel,
        IO_TIMEOUT,
        client::connect_stream(config, socket, verifier),
    )
    .await
    .map_err(|e| (e, None))?;
    result.map_err(|e| {
        let key = seen.lock().ok().and_then(|mut s| s.take());
        let error = match e {
            russh::Error::UnknownKey
            | russh::Error::NoCommonAlgo {
                kind: russh::AlgorithmKind::Key,
                ..
            } => fail(rejection(target, first_contact, key.as_deref())),
            other => fail(format!("SSH handshake with {host} failed: {other}")),
        };
        (error, key)
    })
}

/// Fetch the host key a server presents, without trusting it or logging in, so
/// the user can confirm it. Blocking.
///
/// # Errors
///
/// [`ErrorCode::SshHostKey`] if `url` is not an SSH remote,
/// [`ErrorCode::NetworkError`] if the server cannot be reached.
pub(crate) fn probe_host_key(url: &str) -> Result<String, Error> {
    let target = Target::parse(url)
        .ok_or_else(|| Error::new(ErrorCode::SshHostKey, "Not a valid SSH repository address"))?;
    let rt = runtime().map_err(Error::from)?;
    // Trusting nothing makes the handshake stop right after the key arrives.
    match rt.block_on(handshake(&target, Trust::Known(Vec::new()), None)) {
        Err((_, Some(key))) => Ok(key),
        Err((e, None)) => Err(Error::new(ErrorCode::NetworkError, e.message())),
        Ok(_) => Err(Error::new(
            ErrorCode::SshHostKey,
            format!("{HOST_KEY_ERROR} could not be read"),
        )),
    }
}

// ── The transport ───────────────────────────────────────────────────────────

struct Subtransport {
    session: Session,
}

impl SmartSubtransport for Subtransport {
    fn action(
        &self,
        url: &str,
        service: Service,
    ) -> Result<Box<dyn SmartSubtransportStream>, git2::Error> {
        let target = Target::parse(url).ok_or_else(|| fail("Invalid SSH repository address"))?;
        let rt = runtime()?;
        let stream = rt.block_on(open(&target, service, &self.session))?;
        Ok(Box::new(stream))
    }

    fn close(&self) -> Result<(), git2::Error> {
        Ok(())
    }
}

/// Log in and start the git service, ready to exchange data.
async fn open(target: &Target, service: Service, session: &Session) -> Result<Stream, git2::Error> {
    let GitAuth::Ssh {
        username,
        private_key,
        passphrase,
        host_key,
    } = &session.auth
    else {
        return Err(fail(
            "authentication required: this remote needs an SSH key",
        ));
    };
    let cancel = session.cancel.as_ref();
    // Parse before connecting: a bad key should not cost a round-trip.
    let key = russh::keys::decode_secret_key(private_key, passphrase.as_deref()).map_err(|e| {
        fail(format!(
            "SSH key error: {e}. Ensure the key is in OpenSSH or PEM format and the passphrase \
             is right."
        ))
    })?;
    let trust = match host_key {
        Some(pin) => Trust::Pinned(pin.clone()),
        None => Trust::Known(known_hosts(target)),
    };
    let mut handle = handshake(target, trust, cancel).await.map_err(|(e, _)| e)?;

    let user = target.user.as_ref().unwrap_or(username);
    let is_rsa = key.algorithm().is_rsa();
    let login = async {
        // Never fall back to SHA-1 for a server that does not announce its list.
        let hash = if is_rsa {
            handle.best_supported_rsa_hash().await?.flatten()
        } else {
            None
        };
        let hash = hash.or(is_rsa.then_some(HashAlg::Sha256));
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
        handle.authenticate_publickey(user, key).await
    };
    let accepted = guarded(cancel, IO_TIMEOUT, login)
        .await?
        .map_err(|e| fail(format!("SSH authentication failed: {e}")))?
        .success();
    if !accepted {
        return Err(fail(
            "SSH authentication failed: the server did not accept this key",
        ));
    }

    let channel = guarded(cancel, IO_TIMEOUT, async {
        let channel = handle.channel_open_session().await?;
        channel.exec(true, target.command(service)).await?;
        Ok::<_, russh::Error>(channel)
    })
    .await?
    .map_err(|e| fail(format!("SSH session failed: {e}")))?;
    let (read, write) = channel.split();
    Ok(Stream {
        read,
        write,
        pending: Vec::new(),
        consumed: 0,
        stderr: Vec::new(),
        finished: false,
        cancel: session.cancel.clone(),
        handle: Some(handle),
    })
}

struct Stream {
    read: ChannelReadHalf,
    write: ChannelWriteHalf<Msg>,
    /// Received data not yet handed to libgit2, from `consumed` on.
    pending: Vec<u8>,
    consumed: usize,
    /// What the server said on stderr: the only explanation for a failure such
    /// as a missing repository.
    stderr: Vec<u8>,
    finished: bool,
    cancel: Option<CancelToken>,
    handle: Option<Handle<Verifier>>,
}

impl Stream {
    /// Receive until there is data to return or the server is done.
    async fn fill(&mut self) -> io::Result<()> {
        while !self.finished && self.consumed >= self.pending.len() {
            let msg = guarded(self.cancel.as_ref(), IO_TIMEOUT, self.read.wait())
                .await
                .map_err(|e| io::Error::other(e.message().to_string()))?;
            match msg {
                Some(ChannelMsg::Data { data }) => {
                    self.pending = data.to_vec();
                    self.consumed = 0;
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    let room = MAX_REMOTE_TEXT.saturating_sub(self.stderr.len());
                    self.stderr.extend(data.iter().take(room));
                }
                Some(ChannelMsg::ExitStatus { exit_status }) if exit_status != 0 => {
                    self.finished = true;
                    return Err(io::Error::other(self.remote_failure()));
                }
                Some(ChannelMsg::Failure) => {
                    self.finished = true;
                    return Err(io::Error::other("the SSH server refused to run git"));
                }
                Some(ChannelMsg::Close) | None => self.finished = true,
                // Eof can precede the exit status, which says whether it failed.
                Some(_) => {}
            }
        }
        Ok(())
    }

    fn remote_failure(&self) -> String {
        let text = String::from_utf8_lossy(&self.stderr);
        let text: String = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        match text.trim() {
            "" => "the SSH server ended the git session with an error".to_string(),
            text => format!("the SSH server reported: {text}"),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rt = runtime().map_err(|e| io::Error::other(e.message().to_string()))?;
        rt.block_on(self.fill())?;
        let rest = self.pending.get(self.consumed..).unwrap_or_default();
        let n = (&mut &*rest).read(buf)?;
        self.consumed += n;
        Ok(n)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rt = runtime().map_err(|e| io::Error::other(e.message().to_string()))?;
        rt.block_on(async {
            guarded(
                self.cancel.as_ref(),
                IO_TIMEOUT,
                self.write.data_bytes(buf.to_vec()),
            )
            .await
        })
        .map_err(|e| io::Error::other(e.message().to_string()))?
        .map_err(io::Error::other)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let (Ok(rt), Some(handle)) = (runtime(), self.handle.take()) else {
            return;
        };
        // Say goodbye without making the caller wait for the network; russh
        // also needs a runtime context to tear its channel down.
        let _context = rt.enter();
        rt.spawn(async move {
            let bye = handle.disconnect(russh::Disconnect::ByApplication, "", "");
            let _ = timeout(Duration::from_secs(5), bye).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(url: &str) -> Option<(String, String, u16, String)> {
        Target::parse(url).map(|t| (t.user.unwrap_or_default(), t.host, t.port, t.path))
    }

    #[test]
    fn parses_the_address_forms_git_accepts() {
        for (url, user, host, port, path) in [
            (
                "ssh://git@h.example/o/r.git",
                "git",
                "h.example",
                22,
                "/o/r.git",
            ),
            ("SSH://h:2222/r", "", "h", 2222, "/r"),
            ("ssh://me:secret@h/r", "me", "h", 22, "/r"),
            ("ssh://git@[::1]:2222/r", "git", "::1", 2222, "/r"),
            ("ssh://git@h/~me/r%20s", "git", "h", 22, "~me/r s"),
            ("git@h.example:o/r.git", "git", "h.example", 22, "o/r.git"),
            ("git@h:/abs/r", "git", "h", 22, "/abs/r"),
            ("git@[::1]:o/r", "git", "::1", 22, "o/r"),
        ] {
            let want = (user.into(), host.into(), port, path.into());
            assert_eq!(target(url), Some(want), "{url}");
        }
    }

    #[test]
    fn refuses_addresses_that_could_inject_options_or_commands() {
        for url in [
            "ssh://-oProxyCommand=x/r",
            "git@h:-upload-pack=x",
            "git@h:a\nb",
            "ssh://h/%0a",
            "ssh://h/%zz",
            "ssh://h/",
            "ssh://h",
            "ssh:///r",
            "ssh://h:99999/r",
            "https://h/r",
            "just-a-path",
            "",
        ] {
            assert_eq!(target(url), None, "{url:?}");
        }
    }

    #[test]
    fn repository_path_is_quoted_for_the_remote_shell() {
        let t = Target::parse("git@h:it's; rm -rf $HOME!").unwrap();
        assert_eq!(
            t.command(Service::UploadPack),
            r"git-upload-pack 'it'\''s; rm -rf $HOME'\!''"
        );
        assert!(
            t.command(Service::ReceivePackLs)
                .starts_with("git-receive-pack ")
        );
    }

    fn public_key(pair: &crate::ssh::SshKeyPair) -> PublicKey {
        PublicKey::from_openssh(&pair.public_key).unwrap()
    }

    #[test]
    fn a_pin_trusts_exactly_one_key_and_negotiates_only_its_algorithm() {
        let pinned = public_key(&crate::ssh::generate_post_quantum_keypair(None).unwrap());
        let other = public_key(&crate::ssh::generate_post_quantum_keypair(None).unwrap());
        let pin = describe(&pinned);
        assert!(pin.starts_with("ssh-mldsa44-ed25519 SHA256:"), "{pin}");
        validate_host_key(&pin).unwrap();

        let trust = Trust::Pinned(pin);
        assert!(trust.accepts(&pinned));
        assert!(!trust.accepts(&other));
        assert_eq!(trust.algorithms().unwrap(), [Algorithm::MlDsa44Ed25519]);
        assert!(!trust.is_first_contact());
    }

    #[test]
    fn without_a_pin_only_known_hosts_entries_are_trusted() {
        let known = public_key(&crate::ssh::generate_keypair(None).unwrap());
        let other = public_key(&crate::ssh::generate_keypair(None).unwrap());
        let trust = Trust::Known(vec![known.clone()]);
        assert!(trust.accepts(&known) && !trust.accepts(&other));
        assert_eq!(trust.algorithms().unwrap(), [Algorithm::Ed25519]);

        let nobody = Trust::Known(Vec::new());
        assert!(!nobody.accepts(&known) && nobody.is_first_contact());
    }

    #[test]
    fn rsa_pins_never_allow_sha1_signatures() {
        let pin = format!("ssh-rsa SHA256:{}", "A".repeat(43));
        let allowed = pinned_algorithms(&pin).unwrap();
        assert_eq!(allowed.len(), 2);
        assert!(!allowed.contains(&Algorithm::Rsa { hash: None }));
    }

    #[test]
    fn malformed_pins_are_rejected() {
        for pin in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 SHA256:short",
            "nope SHA256:x",
            "x",
        ] {
            assert_eq!(
                validate_host_key(pin).unwrap_err().code,
                "SSH_HOST_KEY",
                "{pin}"
            );
        }
    }

    #[test]
    fn scp_style_remotes_use_this_transport() {
        let dir = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init(dir.path()).unwrap();
        repo.remote("origin", "git@host.invalid:o/r.git").unwrap();
        let key = crate::ssh::generate_keypair(None).unwrap();
        let auth = GitAuth::from_ssh(&key.private_key, None);
        let _scope = AuthScope::enter(&auth, None).unwrap();
        let mut remote = repo.find_remote("origin").unwrap();
        let err = remote.fetch(&["main"], None, None).unwrap_err();
        assert!(
            err.message().contains("unable to connect to host.invalid"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn a_cancelled_operation_does_not_wait_for_its_timeout() {
        let token = CancelToken::default();
        token.store(true, std::sync::atomic::Ordering::Relaxed);
        let forever = std::future::pending::<()>();
        let result = runtime()
            .unwrap()
            .block_on(guarded(Some(&token), IO_TIMEOUT, forever));
        assert!(result.is_err());
    }
}
