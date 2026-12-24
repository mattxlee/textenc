use std::io::Write;
use std::{fs, io};

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use uuid::Uuid;

use rand::{distr::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use textenclib::prelude::*;

/// Minimum length (in characters) for a password used to encrypt new data.
const MIN_PASSWORD_LEN: usize = 8;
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
    #[arg(short, long, default_value = "modify the description")]
    description: String,
    /// The file content will be read as the source data to be encrypted
    #[arg(short, long)]
    input_file: String,
    /// The output file will store the encrypted data
    #[arg(short, long)]
    output_file: String,
    /// Verify the encrypted data before exit (use --verify=false to skip)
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

fn read_password() -> Result<String> {
    print!("Enter password: ");
    io::stdout().flush()?;
    let input = rpassword::read_password()?;
    // rpassword already strips the trailing newline; only strip a possible
    // CR/LF pair so passwords ending in spaces are preserved as typed.
    Ok(input.trim_end_matches(['\r', '\n']).to_owned())
}

fn validate_new_password(password: &str) -> Result<()> {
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
    let tmp_path = format!("{output_file}.tmp{}", std::process::id());
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(contents)?;
        f.flush()?;
    }
    match fs::rename(&tmp_path, output_file) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Windows rename does not overwrite an existing destination.
            let _ = fs::remove_file(output_file);
            match fs::rename(&tmp_path, output_file) {
                Ok(()) => Ok(()),
                Err(_) => {
                    let _ = fs::remove_file(&tmp_path);
                    Err(e.into())
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Output {
    id: String,
    description: String,
    crypto: Crypto,
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match &cli.command {
        Commands::Encrypt(args) => {
            check_input_size(&args.input_file)?;
            let data = fs::read(&args.input_file)?;
            let password = if args.generate_password {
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
            let encrypt = AESEncrypt::new(32, 16);
            let output = Output {
                id: Uuid::new_v4().to_string(),
                description: args.description.clone(),
                crypto: encrypt.encrypt(&password, data.as_slice())?,
            };
            let out_str = serde_json::to_string_pretty(&output)?;
            write_atomic(&args.output_file, out_str.as_bytes())?;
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
            check_input_size(&args.input_file)?;
            let data = fs::read(&args.input_file)?;
            let json_str = String::from_utf8(data)?;
            let output: Output = serde_json::from_str(&json_str)?;
            validate_crypto(&output.crypto)?;
            let password = read_password()?;
            let decrypted_data = AESDecrypt::decrypt(&password, &output.crypto)?;
            if let Some(output_file) = &args.output_file {
                write_atomic(output_file, &decrypted_data)?;
                println!("wrote decrypted data to file {output_file}");
            } else {
                println!(
                    "Data is decrypted, but no output file is specified. Nothing is written to disk."
                );
            }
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
        fs::write(&path, b"x").unwrap();
        // Sparse-truncate to just over the limit without writing real data.
        let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(MAX_INPUT_SIZE + 1).unwrap();
        let res = check_input_size(path.to_str().unwrap());
        let _ = fs::remove_file(&path);
        assert!(res.is_err());
    }

    #[test]
    fn atomic_write_creates_file_with_content() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("textenc-atomic-{}.out", std::process::id()));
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
