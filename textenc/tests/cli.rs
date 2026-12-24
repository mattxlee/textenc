use std::fs;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_textenc")
}

/// Temp file path that removes itself on drop (even on test panic).
struct Tmp(std::path::PathBuf);
impl std::ops::Deref for Tmp {
    type Target = std::path::PathBuf;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl AsRef<std::path::Path> for Tmp {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn tmp(name: &str) -> Tmp {
    let p = std::env::temp_dir().join(format!("textenc-it-{}-{name}", std::process::id()));
    let _ = fs::remove_file(&p);
    Tmp(p)
}

#[test]
fn encrypt_with_generated_password_roundtrips_verify() {
    let input = tmp("plain.txt");
    let output = tmp("enc.json");
    fs::write(&input, b"hello textenc\n").unwrap();
    let out = Command::new(bin())
        .args(["encrypt", "-g", "--password-length", "4"])
        .arg(format!("--input-file={}", input.display()))
        .arg(format!("--output-file={}", output.display()))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    // Password length 4 is below the minimum and must be rejected with exit 1.
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("password-length"));

    let out = Command::new(bin())
        .args(["encrypt", "-g"])
        .arg(format!("--input-file={}", input.display()))
        .arg(format!("--output-file={}", output.display()))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Verify result: verified"));
    assert!(output.exists());
    let _ = fs::remove_file(&input);
    let _ = fs::remove_file(&output);
}

#[test]
fn decrypt_of_malformed_json_fails_cleanly_without_panic() {
    let input = tmp("bad.json");
    let output = tmp("bad.out");
    fs::write(&input, b"this is not json").unwrap();
    let out = Command::new(bin())
        .arg("decrypt")
        .arg(format!("--input-file={}", input.display()))
        .arg(format!("--output-file={}", output.display()))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    // Parse happens before the password prompt, so this must fail cleanly
    // with exit code 1 (no tty needed, no panic).
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");
    let _ = fs::remove_file(&input);
    let _ = fs::remove_file(&output);
}

#[test]
fn verify_false_skips_verification_output() {
    let input = tmp("plain2.txt");
    let output = tmp("enc2.json");
    fs::write(&input, b"data").unwrap();
    let out = Command::new(bin())
        .args(["encrypt", "-g", "--verify=false"])
        .arg(format!("--input-file={}", input.display()))
        .arg(format!("--output-file={}", output.display()))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Verify result"));
    assert!(output.exists());
    let _ = fs::remove_file(&input);
    let _ = fs::remove_file(&output);
}

#[test]
fn decrypt_rejects_crafted_oversized_scrypt_params_without_prompting() {
    // Validation runs before the password prompt, so no tty is needed:
    // a hostile log_n must be rejected with exit 1, not hang/OOM/panic.
    let input = tmp("evil.json");
    let output = tmp("evil.out");
    fs::write(
        &input,
        r#"{"id":"x","description":"t","crypto":{"kdf":"scrypt","kdfparams":{"dklen":32,"salt":"00","log_n":30,"n":1073741824,"r":16,"p":1},"cipher":"aes-128-ctr","ciphertext":"00","cipherparams":{"iv":"00"},"mac":"00"}}"#,
    )
    .unwrap();
    let out = Command::new(bin())
        .arg("decrypt")
        .arg(format!("--input-file={}", input.display()))
        .arg(format!("--output-file={}", output.display()))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("log_n"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));
    assert!(!output.exists());
    let _ = fs::remove_file(&input);
}

#[test]
fn same_input_and_output_file_rejected() {
    let f = tmp("same.txt");
    fs::write(&f, b"precious").unwrap();
    let s = f.to_str().unwrap();
    let out = Command::new(bin())
        .args(["encrypt", "-g", "-i", s, "-o", s])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("same path"));
    // Original content untouched.
    assert_eq!(fs::read(&f).unwrap(), b"precious");
}

#[test]
fn absurd_password_length_rejected_quickly() {
    let input = tmp("len.txt");
    let output = tmp("len.json");
    fs::write(&input, b"data").unwrap();
    let out = Command::new(bin())
        .args(["encrypt", "-g", "--password-length", "4294967295"])
        .arg(format!("--input-file={}", input.display()))
        .arg(format!("--output-file={}", output.display()))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("password-length"));
    assert!(!output.exists());
}

#[test]
fn missing_input_file_fails_cleanly() {
    let out = Command::new(bin())
        .args([
            "encrypt",
            "-g",
            "-i",
            "/nonexistent/textenc-nope.txt",
            "-o",
            "/tmp/x.json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}
