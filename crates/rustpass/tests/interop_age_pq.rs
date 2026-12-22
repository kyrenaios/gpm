// SPDX-FileCopyrightText: 2026 Zexin Yuan <gpm@yzx9.xyz>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Post-quantum interop with the reference `age` CLI, in both directions: a
//! KEM construction that only agrees with itself would pass every in-crate
//! round-trip. Skips when `age-keygen -pq` (age 1.3+) is unavailable.

use std::io::Write;
use std::process::{Command, Stdio};

use rustpass::crypto::{decrypt_bytes, encrypt_to_recipients, generate_age_pq_identity};

fn run(cmd: &mut Command, stdin: &[u8]) -> Option<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(stdin).ok()?;
    let out = child.wait_with_output().ok()?;
    out.status.success().then_some(out.stdout)
}

#[test]
fn age_cli_and_rustpass_read_each_others_post_quantum_files() {
    let Some(keyfile) = run(Command::new("age-keygen").arg("-pq"), b"") else {
        eprintln!("skipping: age-keygen -pq unavailable");
        return;
    };
    let cli_identity = String::from_utf8(keyfile).expect("utf-8 key file");
    let cli_recipient =
        rustpass::recipient::identity_to_recipient(&cli_identity, None).expect("derive recipient");
    assert!(
        cli_identity.contains(&cli_recipient),
        "derived recipient must equal the one age-keygen printed"
    );

    // CLI encrypts, rustpass decrypts.
    let ct = run(
        Command::new("age").args(["-r", &cli_recipient]),
        b"from the cli",
    )
    .expect("age encrypt");
    // Saving an identity strips age-keygen's comment lines first.
    let bare = rustpass::identity::normalize_identity_text(&cli_identity);
    let pt = decrypt_bytes(&ct, bare.as_bytes(), None).expect("rustpass decrypt");
    assert_eq!(pt, b"from the cli");

    // rustpass encrypts (to its own key and the CLI's), CLI decrypts.
    let ours = generate_age_pq_identity();
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, key) in [("cli", cli_identity.as_str()), ("ours", &ours.identity)] {
        let path = dir.path().join(name);
        std::fs::write(&path, key).expect("write identity");
        let ct = encrypt_to_recipients(
            b"from rustpass",
            &[cli_recipient.clone(), ours.recipient.clone()],
        )
        .expect("rustpass encrypt");
        let pt = run(Command::new("age").arg("-d").arg("-i").arg(&path), &ct);
        assert_eq!(
            pt.as_deref(),
            Some(&b"from rustpass"[..]),
            "identity {name}"
        );
    }
}
