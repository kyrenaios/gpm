// SPDX-FileCopyrightText: 2026 Zexin Yuan <gpm@yzx9.xyz>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The SSH transport against a real OpenSSH server, run unprivileged on a
//! loopback port. Skips when `sshd` is not installed. Post-quantum cases skip
//! when it predates `ssh-mldsa44-ed25519` (OpenSSH 10.6).

#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rustpass::ssh::{SshKeyPair, generate_keypair, generate_post_quantum_keypair};
use rustpass::{GitAuth, Store, probe_ssh_host};
use tempfile::TempDir;

struct Server {
    child: Child,
    dir: TempDir,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn find_sshd() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/sbin", "/usr/bin", "/usr/local/sbin"].map(PathBuf::from))
        .map(|dir| dir.join("sshd"))
        .find(|p| p.is_file())
}

fn write_key(path: &Path, key: &SshKeyPair) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, key.private_key.as_bytes()).expect("write key");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod key");
}

impl Server {
    /// Serve one empty bare repository to `users`. `None` ⇒ skip the test.
    fn start(host_keys: &[&SshKeyPair], users: &[&SshKeyPair], extra: &str) -> Option<Self> {
        let sshd = find_sshd()?;
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        git2::Repository::init_bare(root.join("store.git")).expect("bare repo");
        let mut conf = String::new();
        for (i, key) in host_keys.iter().enumerate() {
            let path = root.join(format!("host{i}"));
            write_key(&path, key);
            writeln!(conf, "HostKey {}", path.display()).expect("write to string");
        }
        let mut authorized = String::new();
        for user in users {
            let cmd = r#"git-shell -c \"$SSH_ORIGINAL_COMMAND\""#;
            writeln!(authorized, "restrict,command=\"{cmd}\" {}", user.public_key)
                .expect("write to string");
        }
        fs::write(root.join("authorized"), authorized).expect("write authorized");
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        write!(
            conf,
            "Port {port}\nListenAddress 127.0.0.1\nAuthorizedKeysFile {}\nPidFile none\n\
             StrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             LogLevel VERBOSE\n{extra}\n",
            root.join("authorized").display()
        )
        .expect("write to string");
        let conf_path = root.join("conf");
        fs::write(&conf_path, conf).expect("write conf");
        let valid = Command::new(&sshd)
            .args(["-t", "-f"])
            .arg(&conf_path)
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !valid {
            return None;
        }
        let child = Command::new(&sshd)
            .args(["-D", "-f"])
            .arg(&conf_path)
            .arg("-E")
            .arg(root.join("log"))
            .stdin(Stdio::null())
            .spawn()
            .expect("start sshd");
        let server = Self { child, dir, port };
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Some(server);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("sshd did not start: {}", server.log());
    }

    fn url(&self, repo: &str) -> String {
        let user = std::env::var("USER").unwrap_or_else(|_| {
            let id = Command::new("id").arg("-un").output().expect("id");
            String::from_utf8_lossy(&id.stdout).trim().to_string()
        });
        let path = self.dir.path().join(repo);
        format!("ssh://{user}@127.0.0.1:{}{}", self.port, path.display())
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
    }
}

macro_rules! server_or_skip {
    ($($arg:expr),+) => {
        match Server::start($($arg),+) {
            Some(server) => server,
            None => {
                eprintln!("skipping: no suitable sshd");
                return;
            }
        }
    };
}

fn auth(key: &SshKeyPair, passphrase: Option<&str>, host_key: &str) -> GitAuth {
    GitAuth::from_ssh(&key.private_key, passphrase).with_host_key(Some(host_key.to_string()))
}

async fn try_clone(url: &str, auth: &GitAuth) -> Result<Store, rustpass::Error> {
    let dir = tempfile::tempdir().expect("tempdir").keep();
    let store = Store::new(dir, None);
    store.clone_only(url, auth).await.map(|()| store)
}

/// Create a store, push it, clone it elsewhere, push from there, pull back.
async fn full_cycle(server: &Server, user: &SshKeyPair, passphrase: Option<&str>) {
    let url = server.url("store.git");
    let host_key = probe_ssh_host(&url).await.expect("probe");
    let auth = auth(user, passphrase, &host_key);

    let id = rustpass::crypto::generate_age_pq_identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let first = Store::new(dir.path().to_path_buf(), None);
    first
        .create_store(Some(&url), &auth, &id.recipient)
        .await
        .expect("create");
    first.save_identity(&id.identity, None).await.expect("save");
    first.push().await.expect("first push");

    let second = try_clone(&url, &auth).await.expect("clone");
    second
        .save_identity(&id.identity, None)
        .await
        .expect("save");
    assert_eq!(
        second.config().await.unwrap().ssh_host_key.as_deref(),
        Some(host_key.as_str()),
        "the confirmed host key must be persisted"
    );
    second.set("web/alice", b"s3cret").await.expect("write");
    second.push().await.expect("second push");

    first.sync().await.expect("pull");
    let secret = first.get("web/alice").await.expect("read back");
    assert_eq!(secret.password(), "s3cret");
}

#[tokio::test]
async fn post_quantum_login_server_key_and_key_exchange() {
    let host = generate_post_quantum_keypair(None).unwrap();
    let plain = generate_post_quantum_keypair(None).unwrap();
    let server = server_or_skip!(
        &[&host],
        &[&plain],
        "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\nKexAlgorithms mlkem768x25519-sha256"
    );
    full_cycle(&server, &plain, None).await;
    assert!(server.log().contains("Accepted publickey"));
}

#[tokio::test]
async fn passphrase_protected_post_quantum_key() {
    let host = generate_post_quantum_keypair(None).unwrap();
    let locked = generate_post_quantum_keypair(Some("pw")).unwrap();
    let server = server_or_skip!(&[&host], &[&locked], "");
    full_cycle(&server, &locked, Some("pw")).await;

    let url = server.url("store.git");
    let pin = probe_ssh_host(&url).await.unwrap();
    let err = try_clone(&url, &auth(&locked, Some("wrong"), &pin))
        .await
        .unwrap_err();
    assert!(err.message.contains("SSH key error"), "{}", err.message);
}

#[tokio::test]
async fn classic_keys_keep_working() {
    let host = generate_keypair(None).unwrap();
    let user = generate_keypair(None).unwrap();
    let server = server_or_skip!(&[&host], &[&user], "");
    full_cycle(&server, &user, None).await;
}

#[tokio::test]
async fn an_unconfirmed_or_changed_server_is_refused_before_login() {
    let host = generate_keypair(None).unwrap();
    let impostor = generate_keypair(None).unwrap();
    let user = generate_keypair(None).unwrap();
    let server = server_or_skip!(&[&host], &[&user], "");
    let other = server_or_skip!(&[&impostor], &[&user], "");
    let url = server.url("store.git");
    let wrong_pin = probe_ssh_host(&other.url("store.git")).await.unwrap();

    let unconfirmed = GitAuth::from_ssh(&user.private_key, None);
    let err = try_clone(&url, &unconfirmed).await.unwrap_err();
    assert_eq!(err.code, "SSH_HOST_KEY");
    assert!(
        err.message.contains("not been confirmed"),
        "{}",
        err.message
    );

    let err = try_clone(&url, &auth(&user, None, &wrong_pin))
        .await
        .unwrap_err();
    assert_eq!(err.code, "SSH_HOST_KEY");
    assert!(err.message.contains("CHANGED"), "{}", err.message);

    let log = server.log();
    assert!(
        !log.contains("publickey"),
        "the user's key must not be offered to an untrusted server: {log}"
    );
}

#[tokio::test]
async fn a_second_host_key_does_not_break_an_existing_pin() {
    let old = generate_keypair(None).unwrap();
    let new = generate_post_quantum_keypair(None).unwrap();
    let user = generate_keypair(None).unwrap();
    let before = server_or_skip!(&[&old], &[&user], "");
    let pin = probe_ssh_host(&before.url("store.git")).await.unwrap();
    // The server is upgraded and now offers a post-quantum key as well.
    let after = server_or_skip!(&[&old, &new], &[&user], "");
    try_clone(&after.url("store.git"), &auth(&user, None, &pin))
        .await
        .expect("the pinned key is still offered");
}

#[tokio::test]
async fn failures_say_what_went_wrong() {
    let host = generate_keypair(None).unwrap();
    let user = generate_keypair(None).unwrap();
    let stranger = generate_keypair(None).unwrap();
    let server = server_or_skip!(&[&host], &[&user], "");
    let url = server.url("store.git");
    let pin = probe_ssh_host(&url).await.unwrap();

    let err = try_clone(&url, &auth(&stranger, None, &pin))
        .await
        .unwrap_err();
    assert!(err.message.contains("did not accept this key"), "{err}");

    let err = try_clone(&server.url("missing.git"), &auth(&user, None, &pin))
        .await
        .unwrap_err();
    assert!(err.message.contains("the SSH server reported"), "{err}");

    let gone = probe_ssh_host("ssh://git@127.0.0.1:1/x").await.unwrap_err();
    assert_eq!(gone.code, "NETWORK_ERROR");
}
