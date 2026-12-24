# Text encrypt/decrypt tool

English | [简体中文](README_cn.md) | [日本語](README_ja.md) | [한국어](README_ko.md)

`textenc` is a small command-line tool for password-based file encryption. Give it a file and a password, and it produces a text file holding only the encrypted bytes plus the parameters needed to decrypt; give it that file and the same password later, and it restores the original data. It is implemented in Rust, keeps everything (no accounts, no server, no network), and needs nothing beyond the file and the password to work.

**Use case**: you need to store data on a low-trust system -- a cloud drive, a shared disk, a sync folder, or a repository you do not fully control -- but want to keep it confidential there. `textenc` encrypts the data under a password you keep separately, and the result is a plain-text (JSON) file containing only hexadecimal ciphertext and the parameters needed to decrypt it, so it can be stored, copied, backed up or transmitted anywhere text can go. Whoever holds that file still needs the password to recover the plaintext; conversely, if the password is lost, the data is unrecoverable (there is no key escrow or recovery mechanism). This makes the tool suitable for personal backups, archived documents and configuration secrets kept in untrusted storage -- not for sharing data with others, since anyone you give the file and password to can decrypt it.

## Quick start

Encrypt a file (you will be prompted for a password; 8 characters minimum):

```sh
textenc encrypt --input-file ./hello.txt --output-file ./encrypted.json
```

Decrypt it later with the same password:

```sh
textenc decrypt --input-file ./encrypted.json --output-file ./hello2.txt
```

That is all there is to it. The encrypted file is plain text and only holds the ciphertext, so you can keep it anywhere; without the password nobody can recover the original data. Run `textenc --help` for all options (for example `-g` to generate a random password), and see below for how the encryption works.

This tool encrypts a file with AES-128-CTR and derives the key from a password with scrypt. The cryptographic implementation lives in the external [`textenclib`](https://github.com/mattxlee/textenclib) crate (a git dependency, see `textenc/Cargo.toml`); this repository provides the `textenc` command-line front end.

Usage is simple: specify the input file, the output file, and enter a password. The encrypted output is a JSON file containing the ciphertext and all parameters needed to decrypt it. Input files are read as raw bytes, so binary files work as well as text.

Crypto parameters used by the current code (`textenc/src/main.rs` calls `AESEncrypt::new(32, 16)`):

- scrypt key derivation: `dklen = 32`, `log_n = 16` (`n = 65536`), `r = 16`, `p = 1`, with a random 32-byte salt. Only the first 16 bytes of the derived key are used as the AES-128 key.
- AES-128-CTR encryption with a random 16-byte IV.
- `mac` is SHA3-256 of the AES key concatenated with the ciphertext, hex-encoded. It is checked on decryption (a mismatch is reported as `wrong password`).

# How encryption works

```mermaid
flowchart TD
    P["Password (UTF-8 bytes)"] --> K["scrypt(password, salt)<br/>log_n=16, r=16, p=1, dklen=32"]
    S["Random 32-byte salt<br/>(OS RNG)"] --> K
    K -->|"first 16 bytes"| KEY["AES-128 key"]
    IV["Random 16-byte IV<br/>(OS RNG)"] --> AES["AES-128-CTR<br/>(big-endian counter)"]
    KEY --> AES
    DATA["Plaintext file bytes"] --> AES
    AES --> CT["Ciphertext (hex)"]
    KEY --> MAC["MAC = SHA3-256(key ‖ ciphertext)"]
    CT --> MAC
    CT --> OUT["JSON output: salt, IV, ciphertext, mac, kdf/cipher params"]
    MAC --> OUT
```

1. **Key derivation**: a fresh random 32-byte salt and a fresh random 16-byte IV are generated from the operating system's RNG (`OsRng`) for every encryption. The password, together with the salt, is fed to scrypt with `log_n = 16` (`N = 65536`), `r = 16`, `p = 1`, producing a 32-byte derived key; only its first 16 bytes are used as the AES-128 key.
2. **Encryption**: the file bytes are encrypted with AES-128 in CTR mode (`Ctr128BE`), i.e. each counter block is AES-encrypted and XORed with the plaintext. CTR is a stream mode, so encryption and decryption are the same operation, and the ciphertext has exactly the same length as the plaintext.
3. **Integrity**: `mac = SHA3-256(key ‖ ciphertext)` is stored next to the ciphertext. On decryption the MAC is recomputed and compared before any plaintext is produced (see limitations below); a mismatch aborts with `wrong password`.
4. **Output**: the hex-encoded salt, IV, ciphertext and MAC are written as JSON together with the KDF/cipher parameter set, plus the `id` (UUID v4) and `description` fields added by `textenc`.

## Resistance to brute-force attacks

Because the output file contains everything needed for decryption except the password, anyone who obtains it can try passwords **offline**, on their own hardware, with no rate limiting, lockout or server-side throttling to stop them. The only defences are (a) making each guess expensive and (b) making the password itself hard to guess:

- **Memory-hard, deliberately slow KDF (scrypt)** -- this is the main defence. Every password guess must run scrypt with `N = 65536, r = 16, p = 1`, which needs roughly `128 · N · r · p ≈ 128 MiB` of memory and a few hundred milliseconds of CPU (about 0.3 s per encryption measured on a typical laptop for this tool; decryption costs the same). The large memory footprint is scrypt's key property: it makes massive parallel guessing on GPUs/ASICs impractical because each simultaneous attempt needs its own ~128 MiB, and it caps how many guesses per second one machine can make regardless of CPU count.
- **Random per-file salt (32 bytes)** -- the salt is stored in the file, but it defeats precomputation: rainbow tables built for one salt are useless against another, the same password yields unrelated keys for different files, and cracking many files costs as much scrypt work per file as cracking one file.
- **Password entropy is the other half of the defence** -- a KDF only multiplies the cost per guess; it cannot save a guessable password. A generated password (`-g`, default 20 alphanumeric characters) carries about 119 bits of entropy (`log2(62^20)`), which puts exhaustive search far out of reach even with the offline advantage. Conversely, a short or dictionary password remains crackable -- scrypt just makes it slower. Encryption enforces only a **minimum password length of 8 characters** (no complexity check), so prefer `-g` or a long, unique passphrase.
- **Random IV per encryption** -- CTR security collapses if a key/IV pair is ever reused (the XOR of the two ciphertexts then leaks the XOR of the plaintexts). A fresh 128-bit random IV per file makes reuse negligible in practice.

### Limitations to be aware of

- **No attempt limit or delay on `decrypt`** beyond the inherent scrypt cost: the CLI prompts once per invocation and can be scripted, so online-style throttling does not exist here -- again, protection rests entirely on scrypt cost × password entropy.
- **Homebrew MAC instead of AEAD/HMAC** -- CTR provides no integrity by itself, so integrity is bolted on as `SHA3-256(key ‖ ciphertext)` with the same key used both for encryption and MAC, and the comparison on decryption is a plain `!=` (not constant-time). For a local tool this detects wrong passwords and tampering, but a standard AEAD (e.g. AES-GCM or ChaCha20-Poly1305) with separate keys would be the more conventional choice. Note also that CTR is malleable: without the MAC check an attacker could flip ciphertext bits to flip plaintext bits.
- **Parameters are fixed in code** (`AESEncrypt::new(32, 16)` in `textenc/src/main.rs`), not user-configurable, so the cost level cannot be raised on slower/future hardware without rebuilding. Decryption, however, reads `log_n`/`r`/`p`/`dklen` from the file, so files remain decryptable if the defaults later change.
- **Key length nuance** -- scrypt derives 32 bytes but only the first 16 are used (AES-128), so the remaining derived bytes contribute nothing beyond the first 16.

# Examples

Run `textenc --help` (or `textenc encrypt --help` / `textenc decrypt --help`) to get help information. The available version is `textenc 0.1.0`.

## Encrypt

Follow the steps to encrypt your file and enter your password.

1. Run `textenc encrypt --input-file ./hello.txt --output-file ./encrypted.json`

2. Enter the password (input is hidden while typing)

3. Done. The file `encrypted.json` will store the encrypted data with required parameters, along with a generated `id` (UUID v4) and `description`

Encrypt options:

| Option | Short | Default | Description |
| --- | --- | --- | --- |
| `--generate-password` | `-g` | off | Generate a random password instead of prompting |
| `--password-length <PASSWORD_LENGTH>` | | `20` | Length of the generated password (alphanumeric characters) |
| `--description <DESCRIPTION>` | `-d` | `` (empty) | Description stored in the output file |
| `--input-file <INPUT_FILE>` | `-i` | required | File content will be read as the source data to be encrypted |
| `--output-file <OUTPUT_FILE>` | `-o` | required | Output file will store the encrypted data |
| `--verify` | `-v` | on | Verify the encrypted data before exit |

**Password generation**

You can also use the `-g` option to generate a new password. When the encryption is complete, the `uuid` and the generated password will be printed to the console. Make sure to write down the password and keep it safe. Use `--password-length` to change the length of the generated password (default: 20 alphanumeric characters); it has no effect unless `-g` is given. Passwords shorter than 8 characters are refused when encrypting (this applies to `--password-length` as well as manually entered passwords); decryption imposes no minimum, so files encrypted with shorter passwords in older versions still decrypt. Input files larger than 256 MiB are also refused, because the tool loads the whole file into memory.

Example:

```sh
textenc encrypt --input-file ./hello.txt --output-file ./encrypted.json -g
```

**Verification**

After encryption, the program will immediately decrypt the output data and compare it to the source data to verify the encryption's accuracy. The result (`Verify result: verified` or `Verify result: cannot verify`) will be printed to the console. Verification is enabled by default (`-v` / `--verify`); use `--verify=false` (note the `=` is required; `-v false` is rejected) to skip it, though it is highly recommended to keep it enabled.

## Decrypt

Follow the steps to decrypt your file.

1. Run `textenc decrypt --input-file ./encrypted.json --output-file ./hello2.txt`

2. Enter the password

3. Done. The file `hello2.txt` will store the decrypted data

Decrypt options:

| Option | Short | Default | Description |
| --- | --- | --- | --- |
| `--input-file <INPUT_FILE>` | `-i` | required | File content will be read as the source data to be decrypted |
| `--output-file <OUTPUT_FILE>` | `-o` | optional | Output file will store the decrypted data |

Note: `--output-file` is optional for `decrypt`. If it is omitted, the data is decrypted (and the MAC checked) but nothing is written to disk; the program only prints `Data is decrypted, but no output file is specified. Nothing is written to disk.`

## Example of output file

An actual output produced by the current code (encrypting a short text file; the `ciphertext` is hex-encoded and grows with the input size):

```json
{
  "id": "1eca8b36-bd6b-49d7-b6cc-f6022dcc32e1",
  "description": "test file",
  "crypto": {
    "kdf": "scrypt",
    "kdfparams": {
      "dklen": 32,
      "salt": "096132a13a90bda2b4e21009b627dc28e5d63b9ae4dfb23435fde34d65e643c3",
      "log_n": 16,
      "n": 65536,
      "r": 16,
      "p": 1
    },
    "cipher": "aes-128-ctr",
    "ciphertext": "46ac535e20a614176617a373",
    "cipherparams": {
      "iv": "a41cf0fd053d7182551d84a3d67cb9a2"
    },
    "mac": "5add10e5665d6d8bfca8e8f65fc250d5b03f1a8d596bad85b17be300da5c6bba"
  }
}
```

# How to compile?

* Install Rust

* Run `cargo build` from the workspace root. The binary is produced at `target/debug/textenc` (or `target/release/textenc` with `cargo build --release`).

# How to test?

* Install Rust

* Run `cargo test`
