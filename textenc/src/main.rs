use std::io::{Read, Write};
use std::{fs, io};

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use uuid::Uuid;

use rand::{distr::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use textenclib::prelude::*;

/// Minimum length (in characters) for a password used to encrypt new data.
const MIN_PASSWORD_LEN: usize = 8;
/// Maximum accepted `--password-length`: bounds generated-password memory/time.
const MAX_PASSWORD_LEN: u32 = 1024;
/// Refuse to load inputs larger than this (whole-file buffering + hex expansion).
const MAX_INPUT_SIZE: u64 = 256 * 1024 * 1024;
/// Upper bound on estimated scrypt memory (128 * N * r * p bytes) accepted on decrypt.
const MAX_SCRYPT_MEMORY: u128 = 512 * 1024 * 1024;

#[derive(Parser)]
#[command(version, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Encrypt(Encrypt),
    Decrypt(Decrypt),
}

#[derive(Parser)]
struct Encrypt {
    /// Generate a password
    #[arg(short, long, default_value_t = false)]
    generate_password: bool,
    /// Setup the length of the new generated password
    #[arg(long, default_value_t = 20)]
    password_length: u32,
    /// The description for the output file
    #[arg(short, long, default_value = "")]
    description: String,
    /// The file content will be read as the source data to be encrypted
    #[arg(short, long)]
    input_file: String,
    /// The output file will store the encrypted data
    #[arg(short, long)]
    output_file: String,
    /// Verify the encrypted data before exit (disable with --verify=false; the '=' is required, '-v false' is rejected)
    #[arg(
        short,
        long,
        default_value_t = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    verify: bool,
}

#[derive(Parser)]
struct Decrypt {
    /// The file content will be read as the source data to be decrypted
    #[arg(short, long)]
    input_file: String,
    /// The output file will store the decrypted data
    #[arg(short, long)]
    output_file: Option<String>,
}

/// rpassword already strips the trailing newline; only strip a possible
/// CR/LF pair so passwords ending in spaces are preserved as typed.
fn normalize_password_input(input: &str) -> String {
    input.trim_end_matches(['\r', '\n']).to_owned()
}

fn read_password() -> Result<String> {
    eprint!("Enter password: ");
    io::stderr().flush()?;
    let input = rpassword::read_password()?;
    Ok(normalize_password_input(&input))
}

fn validate_new_password(password: &str) -> Result<()> {
    // Length is measured in characters (not bytes): 8 multibyte characters
    // still satisfy this minimum, so length alone is not an entropy check.
    if password.is_empty() {
        bail!("password must not be empty");
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        bail!(
            "password is too short: at least {MIN_PASSWORD_LEN} characters are required to encrypt"
        );
    }
    Ok(())
}

fn check_input_size(path: &str) -> Result<()> {
    let len = fs::metadata(path)?.len();
    if len > MAX_INPUT_SIZE {
        bail!(
            "input file is too large ({len} bytes, limit is {MAX_INPUT_SIZE} bytes); \
             this tool loads the whole file into memory"
        );
    }
    Ok(())
}

/// Lexically normalized absolute form of `path`, resolving `.`/`..` without
/// requiring the final component to exist.
fn normalized_absolute(path: &str) -> std::path::PathBuf {
    use std::path::{Component, PathBuf};
    let p = std::path::Path::new(path);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn same_path(a: &str, b: &str) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => normalized_absolute(a) == normalized_absolute(b),
    }
}

fn ensure_distinct_paths(input_file: &str, output_file: &str) -> Result<()> {
    if same_path(input_file, output_file) {
        bail!(
            "input and output files are the same path ({input_file}); \
             refusing to overwrite the input in place"
        );
    }
    Ok(())
}

/// Read a file, refusing more than MAX_INPUT_SIZE bytes even if the file
/// grows between the metadata check and the read (TOCTOU-safe).
fn read_limited(path: &str) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(path)?
        .take(MAX_INPUT_SIZE + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_INPUT_SIZE {
        bail!(
            "input file is too large (limit is {MAX_INPUT_SIZE} bytes); \
             this tool loads the whole file into memory"
        );
    }
    Ok(data)
}

/// Reject kdf parameters from the (untrusted) input file that would make
/// scrypt allocate absurd amounts of memory or run for an absurd time.
fn validate_crypto(crypto: &Crypto) -> Result<()> {
    // Crypto's fields are private to textenclib, so inspect via its
    // serialized form.
    let v = serde_json::to_value(crypto)?;
    let p = v
        .get("kdfparams")
        .ok_or_else(|| anyhow::anyhow!("missing kdfparams"))?;
    let get = |k: &str| -> Result<u64> {
        p.get(k)
            .and_then(|x| x.as_u64())
            .ok_or_else(|| anyhow::anyhow!("invalid scrypt parameter {k} in input file"))
    };
    let (dklen, log_n, r, p_) = (get("dklen")?, get("log_n")?, get("r")?, get("p")?);
    if !(16..=64).contains(&dklen) {
        bail!("invalid scrypt dklen in input file: {dklen}");
    }
    if log_n > 20 {
        bail!("invalid scrypt log_n in input file: {log_n}");
    }
    if !(1..=32).contains(&r) {
        bail!("invalid scrypt r in input file: {r}");
    }
    if !(1..=8).contains(&p_) {
        bail!("invalid scrypt p in input file: {p_}");
    }
    let memory = 128u128
        .checked_mul(1u128 << log_n)
        .and_then(|m| m.checked_mul(r as u128))
        .and_then(|m| m.checked_mul(p_ as u128))
        .unwrap_or(u128::MAX);
    if memory > MAX_SCRYPT_MEMORY {
        bail!("scrypt parameters in input file require too much memory");
    }
    Ok(())
}

/// Write via a temporary file in the same directory, then rename into place,
/// so an interrupted write never truncates a pre-existing output file.
/// The file is created with 0600 permissions on Unix.
fn write_atomic(output_file: &str, contents: &[u8]) -> Result<()> {
    let tmp_path = format!("{output_file}.tmp{}-{}", std::process::id(), Uuid::new_v4());
    // `mode` only applies when the file is newly created; remove any stale
    // temp file from an earlier run with the same pid first.
    let _ = fs::remove_file(&tmp_path);
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    let renamed: Result<()> = match fs::rename(&tmp_path, output_file) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Windows rename does not overwrite an existing destination.
            // Move the destination aside first and restore it if the
            // replacement rename fails, so the original is never lost.
            let backup_path = format!("{tmp_path}.bak");
            let backed_up = fs::rename(output_file, &backup_path).is_ok();
            match fs::rename(&tmp_path, output_file) {
                Ok(()) => {
                    if backed_up {
                        let _ = fs::remove_file(&backup_path);
                    }
                    Ok(())
                }
                Err(_) => {
                    if backed_up {
                        let _ = fs::rename(&backup_path, output_file);
                    }
                    let _ = fs::remove_file(&tmp_path);
                    Err(e.into())
                }
            }
        }
    };
    renamed?;
    // Make the rename itself durable across a power loss.
    #[cfg(unix)]
    {
        let parent = std::path::Path::new(output_file)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Output {
    id: String,
    description: String,
    crypto: Crypto,
}

/// Encrypt `data` and write the JSON output; returns the output (for its id).
fn encrypt_data(
    password: &str,
    data: &[u8],
    description: &str,
    output_file: &str,
) -> Result<Output> {
    let encrypt = AESEncrypt::new(32, 16);
    let output = Output {
        id: Uuid::new_v4().to_string(),
        description: description.to_owned(),
        crypto: encrypt.encrypt(password, data)?,
    };
    let out_str = serde_json::to_string_pretty(&output)?;
    write_atomic(output_file, out_str.as_bytes())?;
    Ok(output)
}

/// Read, parse and validate an encrypted file (once), so malformed inputs
/// fail fast before any password prompt.
fn parse_and_validate(input_file: &str) -> Result<Output> {
    check_input_size(input_file)?;
    let data = read_limited(input_file)?;
    let json_str = String::from_utf8(data)?;
    let output: Output = serde_json::from_str(&json_str)?;
    validate_crypto(&output.crypto)?;
    Ok(output)
}

/// Decrypt an already-parsed encrypted file. Splitting this from the
/// password prompt makes the decrypt path testable without a tty.
fn decrypt_parsed(output: &Output, password: &str, output_file: Option<&str>) -> Result<Vec<u8>> {
    let decrypted_data = AESDecrypt::decrypt(password, &output.crypto)?;
    if let Some(output_file) = output_file {
        write_atomic(output_file, &decrypted_data)?;
        println!("wrote decrypted data to file {output_file}");
    } else {
        println!("Data is decrypted, but no output file is specified. Nothing is written to disk.");
    }
    Ok(decrypted_data)
}

/// Convenience wrapper used by tests: parse+validate, then decrypt.
#[cfg(test)]
fn decrypt_file(input_file: &str, password: &str, output_file: Option<&str>) -> Result<Vec<u8>> {
    let output = parse_and_validate(input_file)?;
    decrypt_parsed(&output, password, output_file)
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match &cli.command {
        Commands::Encrypt(args) => {
            ensure_distinct_paths(&args.input_file, &args.output_file)?;
            check_input_size(&args.input_file)?;
            let data = read_limited(&args.input_file)?;
            let password = if args.generate_password {
                if args.password_length > MAX_PASSWORD_LEN {
                    bail!(
                        "--password-length must be at most {MAX_PASSWORD_LEN} (got {})",
                        args.password_length
                    );
                }
                if (args.password_length as usize) < MIN_PASSWORD_LEN {
                    bail!(
                        "--password-length must be at least {MIN_PASSWORD_LEN} (got {})",
                        args.password_length
                    );
                }
                rand::rng()
                    .sample_iter(&Alphanumeric)
                    .take(args.password_length as usize)
                    .map(char::from)
                    .collect()
            } else {
                let password = read_password()?;
                validate_new_password(&password)?;
                password
            };
            let output = encrypt_data(&password, &data, &args.description, &args.output_file)?;
            println!("wrote encrypted data to file {}", args.output_file);
            if args.generate_password {
                eprintln!(
                    "warning: the generated password is printed to the terminal below; \
                     store it somewhere safe and clear your terminal history/scrollback"
                );
                println!("uuid: {}\npassword: {}", output.id, password);
            }
            if args.verify {
                let decrypted_data = AESDecrypt::decrypt(&password, &output.crypto)?;
                let verified = decrypted_data == data;
                println!(
                    "Verify result: {}",
                    if verified {
                        "verified"
                    } else {
                        "cannot verify"
                    }
                );
                if !verified {
                    bail!("verification failed: decrypted data differs from the source data");
                }
            }
        }
        Commands::Decrypt(args) => {
            // Parse and validate once, first (fail fast on a bad file),
            // then prompt for the password and decrypt the parsed output.
            if let Some(output_file) = &args.output_file {
                ensure_distinct_paths(&args.input_file, output_file)?;
            }
            let output = parse_and_validate(&args.input_file)?;
            let password = read_password()?;
            decrypt_parsed(&output, &password, args.output_file.as_deref())?;
        }
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:?}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Removes the file on drop, even when a test panics.
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn same_path_detects_aliases() {
        let dir = std::env::temp_dir();
        let f = dir.join(format!("textenc-same-{}", std::process::id()));
        let _g = Cleanup(f.clone());
        fs::write(&f, b"x").unwrap();
        let s = f.to_str().unwrap();
        assert!(same_path(s, s));
        let with_dotdot = dir
            .join("sub")
            .join("..")
            .join(f.file_name().unwrap())
            .to_str()
            .unwrap()
            .to_owned();
        assert!(same_path(s, &with_dotdot));
        assert!(ensure_distinct_paths(s, s).is_err());
        let other = dir.join(format!("textenc-other-{}", std::process::id()));
        let _g2 = Cleanup(other.clone());
        fs::write(&other, b"y").unwrap();
        assert!(ensure_distinct_paths(s, other.to_str().unwrap()).is_ok());
    }

    #[test]
    fn empty_password_rejected() {
        assert!(validate_new_password("").is_err());
    }

    #[test]
    fn short_password_rejected() {
        assert!(validate_new_password("abc123").is_err());
    }

    #[test]
    fn long_password_accepted() {
        assert!(validate_new_password("correct horse battery").is_ok());
    }

    #[test]
    fn huge_scrypt_params_rejected() {
        // Build via serde so the test does not depend on lib field visibility.
        let crypto: Crypto = serde_json::from_str(
            r#"{
                "kdf": "scrypt",
                "kdfparams": {"dklen": 32, "salt": "00", "log_n": 30, "n": 1073741824, "r": 16, "p": 1},
                "cipher": "aes-128-ctr",
                "ciphertext": "00",
                "cipherparams": {"iv": "00"},
                "mac": "00"
            }"#,
        )
        .unwrap();
        assert!(validate_crypto(&crypto).is_err());
    }

    #[test]
    fn normal_scrypt_params_accepted() {
        let crypto: Crypto = serde_json::from_str(
            r#"{
                "kdf": "scrypt",
                "kdfparams": {"dklen": 32, "salt": "00", "log_n": 16, "n": 65536, "r": 16, "p": 1},
                "cipher": "aes-128-ctr",
                "ciphertext": "00",
                "cipherparams": {"iv": "00"},
                "mac": "00"
            }"#,
        )
        .unwrap();
        assert!(validate_crypto(&crypto).is_ok());
    }

    #[test]
    fn oversized_input_rejected() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("textenc-test-{}", std::process::id()));
        let _guard = Cleanup(path.clone());
        fs::write(&path, b"x").unwrap();
        // Sparse-truncate to just over the limit without writing real data.
        let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(MAX_INPUT_SIZE + 1).unwrap();
        let res = check_input_size(path.to_str().unwrap());
        let _ = fs::remove_file(&path);
        assert!(res.is_err());
    }

    fn crypto_with_params(dklen: u64, log_n: u64, r: u64, p: u64) -> Crypto {
        let n = 1u64 << log_n.min(62);
        serde_json::from_str(&format!(
            r#"{{"kdf":"scrypt","kdfparams":{{"dklen":{dklen},"salt":"00","log_n":{log_n},"n":{n},"r":{r},"p":{p}}},"cipher":"aes-128-ctr","ciphertext":"00","cipherparams":{{"iv":"00"}},"mac":"00"}}"#
        ))
        .unwrap()
    }

    #[test]
    fn validate_crypto_rejects_each_bad_branch() {
        // dklen bounds
        assert!(validate_crypto(&crypto_with_params(15, 16, 16, 1)).is_err());
        assert!(validate_crypto(&crypto_with_params(65, 16, 16, 1)).is_err());
        assert!(validate_crypto(&crypto_with_params(16, 16, 16, 1)).is_ok());
        assert!(validate_crypto(&crypto_with_params(64, 16, 16, 1)).is_ok());
        // log_n bound
        assert!(validate_crypto(&crypto_with_params(32, 21, 16, 1)).is_err());
        // r bounds
        assert!(validate_crypto(&crypto_with_params(32, 16, 0, 1)).is_err());
        assert!(validate_crypto(&crypto_with_params(32, 16, 33, 1)).is_err());
        // p bounds
        assert!(validate_crypto(&crypto_with_params(32, 16, 16, 0)).is_err());
        assert!(validate_crypto(&crypto_with_params(32, 16, 16, 9)).is_err());
        // memory bound: log_n=20, r=32, p=8 is within every single bound
        // but needs 128 * 2^20 * 32 * 8 bytes, far over the cap.
        assert!(validate_crypto(&crypto_with_params(32, 20, 32, 8)).is_err());
        // ...while log_n=20, r=1, p=1 (128 MiB) is accepted.
        assert!(validate_crypto(&crypto_with_params(32, 20, 1, 1)).is_ok());
    }

    #[test]
    fn password_length_counts_characters() {
        // 8 multibyte characters satisfy the minimum (documented behavior).
        assert!(validate_new_password("密码密码密码密码").is_ok());
        assert!(validate_new_password("密码密码密码密").is_err());
    }

    #[test]
    fn normalize_password_preserves_trailing_spaces() {
        assert_eq!(normalize_password_input("pw  \n"), "pw  ");
        assert_eq!(normalize_password_input("pw\r\n"), "pw");
        assert_eq!(normalize_password_input("p w"), "p w");
    }

    #[test]
    fn decrypt_file_roundtrips_text_binary_and_empty() {
        for (name, plaintext) in [
            ("text", b"hello textenc\n".as_slice()),
            ("binary", &[0u8, 1, 2, 255, 254, 0, 10][..]),
            ("empty", b"" as &[u8]),
        ] {
            let enc =
                std::env::temp_dir().join(format!("textenc-it-{}-{name}.json", std::process::id()));
            let dec =
                std::env::temp_dir().join(format!("textenc-it-{}-{name}.out", std::process::id()));
            let _enc_guard = Cleanup(enc.clone());
            let _dec_guard = Cleanup(dec.clone());
            encrypt_data(
                "correct horse battery",
                plaintext,
                "test",
                enc.to_str().unwrap(),
            )
            .unwrap();
            // No-output mode: decrypts and returns the plaintext, writes nothing.
            let got = decrypt_file(enc.to_str().unwrap(), "correct horse battery", None).unwrap();
            assert_eq!(got, plaintext, "{name}");
            assert!(!dec.exists());
            // With an output file: content lands on disk.
            decrypt_file(
                enc.to_str().unwrap(),
                "correct horse battery",
                Some(dec.to_str().unwrap()),
            )
            .unwrap();
            assert_eq!(fs::read(&dec).unwrap(), plaintext, "{name}");
            // Wrong password is an error.
            assert!(decrypt_file(enc.to_str().unwrap(), "wrong password!", None).is_err());
            let _ = fs::remove_file(&enc);
            let _ = fs::remove_file(&dec);
            let (_enc_guard, _dec_guard) = (Cleanup(enc.clone()), Cleanup(dec.clone()));
        }
    }

    #[test]
    fn decrypt_file_rejects_oversized_scrypt_params() {
        let enc = std::env::temp_dir().join(format!("textenc-it-{}.json", std::process::id()));
        let json = r#"{"id":"x","description":"t","crypto":{"kdf":"scrypt","kdfparams":{"dklen":32,"salt":"00","log_n":30,"n":1073741824,"r":16,"p":1},"cipher":"aes-128-ctr","ciphertext":"00","cipherparams":{"iv":"00"},"mac":"00"}}"#;
        let _guard = Cleanup(enc.clone());
        fs::write(&enc, json).unwrap();
        let res = decrypt_file(enc.to_str().unwrap(), "whatever123", None);
        let _ = fs::remove_file(&enc);
        assert!(res.is_err());
    }

    #[test]
    fn atomic_write_creates_file_with_content() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("textenc-atomic-{}.out", std::process::id()));
        let _guard = Cleanup(path.clone());
        let path_str = path.to_str().unwrap();
        write_atomic(path_str, b"hello").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"hello");
        // Overwrite via rename as well.
        write_atomic(path_str, b"world").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"world");
        let _ = fs::remove_file(&path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write_atomic(path_str, b"x").unwrap();
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            let _ = fs::remove_file(&path);
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
