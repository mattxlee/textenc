# 文本加密/解密工具

[English](README.md) | 简体中文 | [日本語](README_ja.md) | [한국어](README_ko.md)

`textenc` 是一个小巧的命令行文件加密工具：给它一个文件和一个口令，它生成一个只包含密文及解密所需参数的文本文件；之后拿着这个文件和同一口令，就能还原原始数据。它用 Rust 编写，完全本地运行（没有账号、没有服务器、不联网），除了文件和口令之外不需要任何其他东西。

**使用场景**：需要把数据放到低信任的系统里——例如云盘、共享磁盘、同步文件夹，或一个自己无法完全控制的仓库——同时又希望在那里保持机密性。`textenc` 用你单独保管的口令加密数据，产物是一个纯文本（JSON）文件，只包含十六进制密文和解密所需的参数，因此可以放在任何能存文本的地方存储、复制、备份或传输。拿到这个文件的人仍需要口令才能还原明文；反过来，如果口令丢失，数据也无法恢复（没有密钥托管或找回机制）。这适合个人备份、归档文档、以及存放在不受信任存储中的配置密钥——但不适合与他人共享数据，因为你把文件和口令交给谁，谁就能解密。

## 快速开始

加密一个文件（会提示输入口令，至少 8 个字符）：

```sh
textenc encrypt --input-file ./hello.txt --output-file ./encrypted.json
```

之后用同一口令解密：

```sh
textenc decrypt --input-file ./encrypted.json --output-file ./hello2.txt
```

就这么简单。加密文件是纯文本，只包含密文，可以放在任何地方保存；没有口令，任何人都无法还原原文。运行 `textenc --help` 查看全部选项（例如 `-g` 生成随机口令），加密原理见下文。

本工具使用 AES-128-CTR 加密文件，并用 scrypt 从口令派生密钥。密码学实现位于外部 [`textenclib`](https://github.com/mattxlee/textenclib) crate（一个 git 依赖，见 `textenc/Cargo.toml`）；本仓库提供 `textenc` 命令行前端。

使用方法很简单：指定输入文件、输出文件，然后输入口令。加密输出是一个 JSON 文件，包含密文及解密所需的全部参数。输入文件按原始字节读取，因此二进制文件也可以加密，不限于文本。

当前代码采用的密码学参数（`textenc/src/main.rs` 调用 `AESEncrypt::new(32, 16)`）：

- scrypt 密钥派生：`dklen = 32`、`log_n = 16`（`n = 65536`）、`r = 16`、`p = 1`，盐（salt）为随机 32 字节。派生密钥只取前 16 字节作为 AES-128 密钥。
- AES-128-CTR 加密，IV 为随机 16 字节。
- `mac` 是 AES 密钥与密文拼接后取 SHA3-256，再十六进制编码。解密时会校验该值（不匹配时报告 `wrong password`）。

# 加密原理

```mermaid
flowchart TD
    P["口令（UTF-8 字节）"] --> K["scrypt(口令, 盐)<br/>log_n=16, r=16, p=1, dklen=32"]
    S["随机 32 字节盐<br/>(操作系统随机源)"] --> K
    K -->|"前 16 字节"| KEY["AES-128 密钥"]
    IV["随机 16 字节 IV<br/>(操作系统随机源)"] --> AES["AES-128-CTR<br/>(大端计数器)"]
    KEY --> AES
    DATA["明文文件字节"] --> AES
    AES --> CT["密文（十六进制）"]
    KEY --> MAC["MAC = SHA3-256(密钥 ‖ 密文)"]
    CT --> MAC
    CT --> OUT["JSON 输出：盐、IV、密文、mac、kdf/cipher 参数"]
    MAC --> OUT
```

1. **密钥派生**：每次加密都从操作系统的随机数发生器（`OsRng`）生成新的随机 32 字节盐和 16 字节 IV。口令与盐一起送入 scrypt（`log_n = 16`，即 `N = 65536`；`r = 16`，`p = 1`），得到 32 字节派生密钥；只取其前 16 字节作为 AES-128 密钥。
2. **加密**：文件字节用 AES-128 的 CTR 模式（`Ctr128BE`）加密，即对每个计数器块做 AES 加密后与明文异或。CTR 是流模式，因此加密和解密是同一个操作，且密文与明文长度完全相同。
3. **完整性**：`mac = SHA3-256(密钥 ‖ 密文)` 与密文一起存储。解密时先重新计算并比对 MAC，通过后才产生明文（见下文局限性说明）；不匹配则以 `wrong password` 中止。
4. **输出**：十六进制编码的盐、IV、密文和 MAC 与 KDF/密码参数集一同写为 JSON，另外还包含 `textenc` 添加的 `id`（UUID v4）和 `description` 字段。

## 抗暴力破解攻击

由于输出文件包含解密所需的全部信息（口令除外），任何拿到该文件的人都可以在自己的硬件上**离线**尝试口令，没有任何限速、锁定或服务端节流可以阻止。仅有的防线是：(a) 让每次猜测的成本足够高；(b) 让口令本身足够难猜：

- **内存硬、故意缓慢的 KDF（scrypt）**——这是主要防线。每次口令猜测都必须运行 scrypt（`N = 65536, r = 16, p = 1`），需要约 `128 · N · r · p ≈ 128 MiB` 内存和数百毫秒 CPU（实测本工具在普通笔记本上每次加密约 0.3 秒；解密成本相同）。scrypt 的关键特性就是大内存占用：每个并行尝试都需要自己约 128 MiB 内存，这使在 GPU/ASIC 上进行大规模并行猜测变得不切实际，并限制了单台机器无论 CPU 数量多少每秒能猜多少次。
- **每个文件独立的随机盐（32 字节）**——盐本身存储在文件中，但它能挫败预计算：针对一个盐构建的彩虹表对另一个盐毫无用处，同一口令在不同文件上得到互不相关的密钥，破解多个文件的 scrypt 工作量与文件数量成正比，与破解单个文件没有区别。
- **口令熵是防线的另一半**——KDF 只是把每次猜测的成本乘大，救不了可猜的口令。自动生成的口令（`-g`，默认 20 个字母数字字符）约有 119 位熵（`log2(62^20)`），即使在离线优势下穷举也遥不可及。反之，短口令或字典口令仍然可被破解——scrypt 只是让它更慢。加密时目前只强制**口令至少 8 个字符**（无复杂度检查），请优先使用 `-g` 或长且唯一的口令短语。
- **每次加密使用随机 IV**——如果一个密钥/IV 对被重复使用，CTR 的安全性就会崩溃（两份密文的异或就会泄露两份明文的异或）。每文件使用新的 128 位随机 IV，使实际重用概率可忽略。

### 需要注意的局限性

- **`decrypt` 没有尝试次数限制或延迟**（超出 scrypt 本身的成本）：CLI 每次调用只提示一次口令，且可以被脚本自动化，因此不存在在线式节流——防护完全取决于 scrypt 成本 × 口令熵（两者相乘）。
- **自拼的 MAC 而非 AEAD/HMAC**——CTR 本身不提供完整性，因此完整性靠 `SHA3-256(密钥 ‖ 密文)` 外挂实现，加密和 MAC 共用同一密钥，解密时的比较是普通 `!=`（非常量时间）。对本地工具而言这能检测错误口令和篡改，但更常规的选择是带独立密钥的标准 AEAD（例如 AES-GCM 或 ChaCha20-Poly1305）。另需注意 CTR 具有可延展性：如果没有 MAC 校验，攻击者翻转密文比特就能翻转对应明文比特。
- **参数在代码中固定**（`textenc/src/main.rs` 中的 `AESEncrypt::new(32, 16)`），用户不可配置，因此在较慢或未来的硬件上不重新编译就无法提高成本等级。不过解密时会从文件读取 `log_n`/`r`/`p`/`dklen`，所以将来即使默认值改变，旧文件仍可解密。
- **密钥长度的细节**——scrypt 派生 32 字节，但只使用前 16 字节（AES-128），其余派生字节不提供额外安全性。

# 使用示例

运行 `textenc --help`（或 `textenc encrypt --help` / `textenc decrypt --help`）获取帮助信息。当前版本为 `textenc 0.1.0`。

## 加密

按以下步骤加密文件并输入口令。

1. 运行 `textenc encrypt --input-file ./hello.txt --output-file ./encrypted.json`

2. 输入口令（输入时不回显）

3. 完成。文件 `encrypted.json` 将保存带所需参数的加密数据，以及生成的 `id`（UUID v4）和 `description`

加密选项：

| 选项 | 短选项 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--generate-password` | `-g` | 关闭 | 生成随机口令，而不是提示输入 |
| `--password-length <PASSWORD_LENGTH>` | | `20` | 生成的口令长度（字母数字字符） |
| `--description <DESCRIPTION>` | `-d` | ``（空） | 存储在输出文件中的描述 |
| `--input-file <INPUT_FILE>` | `-i` | 必填 | 文件内容将作为待加密的源数据读取 |
| `--output-file <OUTPUT_FILE>` | `-o` | 必填 | 输出文件将存储加密数据 |
| `--verify` | `-v` | 开启 | 退出前验证加密数据 |

**口令生成**

也可以使用 `-g` 选项生成新口令。加密完成后，`uuid` 和生成的口令会打印到控制台。请务必记下口令并妥善保管。使用 `--password-length` 可更改生成口令的长度（默认 20 个字母数字字符）；不带 `-g` 时该选项无效。加密时口令长度不足 8 个字符会被拒绝（手动输入和 `--password-length` 均适用）；解密不设最低要求，因此旧版本用短口令加密的文件仍可解密。超过 256 MiB 的输入文件也会被拒绝，因为本工具会把整个文件读入内存。

示例：

```sh
textenc encrypt --input-file ./hello.txt --output-file ./encrypted.json -g
```

**验证**

加密后，程序会立即解密输出数据并与源数据比对，以验证加密的正确性。结果（`Verify result: verified` 或 `Verify result: cannot verify`）会打印到控制台。验证默认开启（`-v` / `--verify`）；如需跳过可使用 `--verify=false`（注意必须带 `=`，`-v false` 空格形式会被拒绝），但强烈建议保持开启。

## 解密

按以下步骤解密文件。

1. 运行 `textenc decrypt --input-file ./encrypted.json --output-file ./hello2.txt`

2. 输入口令

3. 完成。文件 `hello2.txt` 将保存解密后的数据

解密选项：

| 选项 | 短选项 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--input-file <INPUT_FILE>` | `-i` | 必填 | 文件内容将作为待解密的源数据读取 |
| `--output-file <OUTPUT_FILE>` | `-o` | 可选 | 输出文件将存储解密后的数据 |

注意：`decrypt` 的 `--output-file` 是可选的。如果省略，数据会被解密（并校验 MAC），但不会写入磁盘；程序只会打印 `Data is decrypted, but no output file is specified. Nothing is written to disk.`。

## 输出文件示例

当前代码的实际输出（加密一个短文本文件；`ciphertext` 为十六进制编码，随输入大小增长）：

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

# 如何编译？

* 安装 Rust

* 在工作区根目录运行 `cargo build`。二进制文件生成在 `target/debug/textenc`（使用 `cargo build --release` 时为 `target/release/textenc`）。

# 如何测试？

* 安装 Rust

* 运行 `cargo test`
