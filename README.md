# rust-fw-manifest-guard

面向固件与软件更新场景的离线清单验证器（Offline Update Manifest Verifier），提供 **Ed25519 门限签名校验（RFC 8032 `verify_strict`）**、**反回滚 / 过期 / 设备兼容性校验**、**Flash 区间溢出与重叠检查**、**严格 JSON 子集与规范化签名防混淆**、**本地载荷流式 SHA-256 与符号链接/重解析点防御**，以及 **OASIS SARIF v2.1.0** 结构化输出 CLI。

## 1. 问题背景

该项目受 **HPE Integrated Lights-Out 7 (iLO 7) Firmware Update Manager (FUM)** 内存破坏漏洞（[`GHSA-xw5c-c862-hrw3`](https://github.com/advisories/GHSA-xw5c-c862-hrw3) / [`CVE-2026-155716`](https://nvd.nist.gov/vuln/detail/CVE-2026-155716)）以及 [IETF SUIT (RFC 9019 / RFC 9124)](https://datatracker.ietf.org/doc/html/rfc9019)、[TUF 规范](https://theupdateframework.github.io/specification/latest/)、[RFC 8032 (Ed25519)](https://datatracker.ietf.org/doc/html/rfc8032) 启发，聚焦于更新器在解包或写入固件**之前**的离线清单与策略静态核验。

> 注：本地情报源将该公告记录为 `severity=high` / `cvss=9.1`；本工具不复现或修补任何供应商闭源固件管理器内部漏洞，仅对通用 JSON 更新清单与本地载荷执行防御性校验。

## 2. 复用开源库与精简自研范围

### 直接依赖（全部为纯 Rust，无 C/C++ `build.rs` 依赖）

`Cargo.lock` 共锁定 **47** 个 `[[package]]` 条目（主包 `fw-manifest-guard 0.1.0` + **46** 个外部 crate）。直接依赖锁定版本如下：

| Crate | 锁定版本 | 用途 |
| --- | --- | --- |
| [`ed25519-dalek`](https://docs.rs/ed25519-dalek/latest/ed25519_dalek/) | `2.2.0` | RFC 8032 Ed25519 密钥解析与 `verify_strict` 严格验签（拦截延展签名 `S >= L`） |
| [`sha2`](https://docs.rs/sha2/latest/sha2/) | `0.10.9` | 载荷文件流式 SHA-256 摘要校验 |
| [`hex`](https://docs.rs/hex/latest/hex/) | `0.4.3` | 严格十六进制编解码 |
| [`serde`](https://docs.rs/serde/latest/serde/) | `1.0.230` | 数据模型序列化与反序列化 |
| [`serde_json`](https://docs.rs/serde_json/latest/serde_json/) | `1.0.157` | JSON 与 SARIF v2.1.0 输出 |
| [`semver`](https://docs.rs/semver/latest/semver/) | `1.0.28` | `firmware_version` 语义化版本校验与降级提示 |
| [`walkdir`](https://docs.rs/walkdir/latest/walkdir/) | `2.5.1` | `audit-dir` 有界目录遍历（`follow_links(false)`） |
| [`getrandom`](https://docs.rs/getrandom/latest/getrandom/) | `0.2.17` | 仅用于 `demo` 与测试临时目录名的操作系统 CSPRNG 随机源 |

### 自研精简胶水代码

- `src/strict_json.rs`：有界（默认最大 `4 MiB`、嵌套深度 `<= 32`）严格 JSON 子集解析器，拦截重复键（含 `\uXXXX` 解码后冲突）、浮点数、`-0`、UTF-8 BOM、尾部垃圾数据与越界整数，并生成去除顶层 `signatures` 后的规范化签名载荷字节。
- `src/verifier.rs`：`FMG001`..`FMG012` 规则引擎、无溢出整数比例/区间运算、Windows 保留设备名/ADS/路径穿越检查、符号链接与 Windows Reparse Point 拦截、分块流式 SHA-256 校验。
- `src/rules.rs`：规则元数据定义与 OASIS SARIF v2.1.0 输出构造器。
- `src/demo.rs`：运行时临时生成 3 对 Ed25519 密钥与合成载荷（运行结束后自动清理临时目录），对比弱校验基线与本工具在 1 个正常场景 + 11 个攻击场景上的表现。
- `src/main.rs`：基于 `std::env::args` 的轻量命令行入口（无额外 CLI 解析依赖）。

## 3. 规则清单（`FMG001`..`FMG012`）

| 规则 ID | 默认级别 | 检查内容 |
| --- | --- | --- |
| `FMG001` | `error` | 签名缺失、未达门限 `threshold`、或重复 `key_id` 凑数（同一 `key_id` 最多计数一次） |
| `FMG002` | `error` | 未知/已吊销/根策略重复冲突密钥、算法非精确 `Ed25519`、公钥/签名长度异常，或 `verify_strict` 失败（含 `S' = S + L` 延展签名） |
| `FMG003` | `error` | 反回滚违规：`sequence_number < min_sequence_number` 或 `security_version < min_security_version` |
| `FMG004` | `error` | 新鲜度/TTL 违规：时间窗倒置、已过期、超最大 TTL，或签发时间超过当前时间 `now + 300s` |
| `FMG005` | `error` | 设备类别 `device_class` 或硬件兼容列表 `hardware_compat` 超出根策略白名单（防跨设备混刷） |
| `FMG006` | `error` | 不安全或重复的 `target_path`（`..`、`.`、绝对路径、反斜杠、`:` 盘符/流、控制字符、尾随点/空格、Windows 保留名 `CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`、大小写不敏感重复） |
| `FMG007` | `error` | Flash 边界违规：`flash_offset + size_bytes` 的 `u64` 溢出、未知/零大小/重叠分区、越界写入或同分区载荷重叠 |
| `FMG008` | `error` | 载荷大小、解压比或摘要格式违规：`size_bytes == 0` 或超限、`declared_uncompressed_bytes < size_bytes`、`compression="none"` 大小不一致、`u128` 整数解压比越界、非 64 位十六进制 SHA-256 |
| `FMG009` | `error` | 解析器混淆/规范化违规：重复键、嵌套深度 `> 32`、浮点数、`-0`、UTF-8 BOM、尾部垃圾或文件超 `4 MiB` |
| `FMG010` | `error` | 指定 `--payload-dir` 时本地载荷缺失、路径经过/指向符号链接或重解析点、规范化越界、大小不匹配或 SHA-256 不匹配 |
| `FMG011` | `warning`（`allow_unsigned=true` 为 `error`） | 根策略卫生问题：`allow_unsigned=true`、`threshold == 0` 或 `< 2`、根策略重复 `key_id`、唯一有效未吊销密钥数低于 `threshold`、TTL > 365 天、解压比 > 20 |
| `FMG012` | `note` | 信息性提示：`firmware_version` 非法 semver 或低于 `--installed-version`，以及清单/载荷/签名中的未知扩展字段（仍纳入规范化签名字节） |

## 4. 规范化 JSON 子集说明

为避免签名验证与清单消费之间的解析器差异（Parser Confusion），本工具采用**确定性严格 JSON 子集**而非完整 [RFC 8785 (JCS)](https://datatracker.ietf.org/doc/html/rfc8785)：

- 仅允许 `null`、布尔、整数（`[i64::MIN, u64::MAX]`）、UTF-8 字符串、数组与对象。
- 拒绝任何浮点数（`.`、`e`、`E`）和 `-0`，因此无需处理 IEEE-754 浮点序列化差异。
- 对象键按 Rust `String`（UTF-8 / Unicode 标量值）字典序排列，而非 RFC 8785 的 UTF-16 代码单元顺序；对于纯 ASCII 键名两者一致。
- 签名输入字节为去除顶层 `signatures` 字段后的紧凑规范化 JSON。

## 5. CLI 用法与退出码

- 退出码：`0` 校验通过（无阻塞发现）；`2` 存在 `error`（或在 `--strict` 下存在 `warning`）或校验未通过；`1` 参数错误、文件缺失、IO 错误或无法解析的 JSON 语法 / `schema_version` 错误。
- 支持子命令：
  - `fw-manifest-guard --version`
  - `fw-manifest-guard rules`
  - `fw-manifest-guard demo`
  - `fw-manifest-guard check-root --root <path> [--format json|sarif] [--strict]`
  - `fw-manifest-guard verify --root <path> --manifest <path> [--payload-dir <dir>] [--now <epoch>] [--installed-version <semver>] [--format json|sarif] [--strict]`
  - `fw-manifest-guard audit-dir --root <path> --dir <path> [--now <epoch>] [--format json|sarif] [--strict]`

## 6. 示例夹具与私钥卫生

- `examples/clean/`（`root.json`、`manifest.json`、`payloads/firmware.bin`）：由构建期一次性内存临时 Ed25519 密钥对签发后立即丢弃私钥，仓库不包含任何私钥或 PEM 文件。
- `examples/vulnerable/manifest_tampered_sig.json`：使用同批临时公钥对应的合法签名后将第二个签名标量篡改为 `S' = S + L`，专门验证 `verify_strict` 对延展签名的拦截能力。
- `examples/weak/root_weak.json`：使用 RFC 8032 第 7.1 节公开测试向量公钥，演示 `FMG011` 检查项。
- `examples/vulnerable/manifest_dup_key.json`、`manifest_unsigned_bad.json`、`manifest_overflow_traversal.json`：演示 `FMG001`..`FMG009`、`FMG012` 告警。

## 7. 本地实测构建、测试与 CLI 冒烟结果

测试环境：`rustc 1.93.0 (254b59607 2026-01-19)`、`cargo 1.93.0 (083ac5135 2025-12-15)`、`stable-x86_64-pc-windows-msvc`。本机未安装 `rustfmt` 与 `clippy` 组件，未执行这两项检查。

```text
cargo test --locked
  - 0 warnings
  - unittests src\lib.rs: 0 passed; 0 failed; 0 ignored
  - unittests src\main.rs: 0 passed; 0 failed; 0 ignored
  - tests\integration.rs: 11 passed; 0 failed; 0 ignored (0.70s)
  - doc-tests: 0 passed; 0 failed; 0 ignored
  - exit code: 0

cargo build --locked
  - 0 warnings, exit code: 0
```

CLI 冒烟实测摘要（二进制 `fw-manifest-guard`）：

| 命令 | 退出码 | 实测输出摘要 |
| --- | --- | --- |
| `--version` | `0` | `0.1.0` |
| `rules` | `0` | `12` 条规则（`FMG001`..`FMG012`） |
| `demo` | `0` | `benign=1`, `fp=0`, `attacks=11`, `naive_accepted=11`, `guard_caught=11`, `guard_missed=0`, `temp_cleaned=true`, 覆盖 `FMG001`..`FMG010` |
| `check-root --root examples/clean/root.json --strict` | `0` | `ok=true`, `total=0` |
| `check-root --root examples/weak/root_weak.json --strict` | `2` | `ok=false`, `error=1`, `warning=5`, `total=6`（`FMG011=6`） |
| `verify --root examples/clean/root.json --manifest examples/clean/manifest.json --payload-dir examples/clean/payloads --strict` | `0` | `ok=true`, `total=0` |
| `verify --root examples/clean/root.json --manifest examples/vulnerable/manifest_unsigned_bad.json --format sarif --strict` | `2` | SARIF `2.1.0`, `rules=12`, `results=10`（`FMG001=1, FMG003=2, FMG004=2, FMG005=2, FMG008=2, FMG012=1`） |
| `verify --root examples/clean/root.json --manifest examples/vulnerable/manifest_tampered_sig.json --strict` | `2` | `ok=false`, `total=2`（`FMG001=1, FMG002=1`） |
| `audit-dir --root examples/clean/root.json --dir examples/vulnerable --format sarif --strict` | `2` | SARIF `2.1.0`, `rules=12`, `results=18`（`FMG001=3, FMG002=2, FMG003=2, FMG004=2, FMG005=2, FMG006=1, FMG007=2, FMG008=2, FMG009=1, FMG012=1`） |
| `verify --root examples/clean/root.json --manifest examples/does_not_exist.json` | `1` | 返回文件缺失错误 |

## 8. 参考资料（均已核验 HTTP 200）

- [GitHub Advisory: GHSA-xw5c-c862-hrw3](https://github.com/advisories/GHSA-xw5c-c862-hrw3)
- [NVD: CVE-2026-155716](https://nvd.nist.gov/vuln/detail/CVE-2026-155716)
- [RFC 9019 — A Firmware Update Architecture for Internet of Things (SUIT)](https://datatracker.ietf.org/doc/html/rfc9019)
- [RFC 9124 — A Manifest Information Model for Firmware Updates in IoT Devices](https://datatracker.ietf.org/doc/html/rfc9124)
- [RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA)](https://datatracker.ietf.org/doc/html/rfc8032)
- [RFC 8259 — The JavaScript Object Notation (JSON) Data Interchange Format](https://datatracker.ietf.org/doc/html/rfc8259)
- [RFC 8785 — JSON Canonicalization Scheme (JCS)](https://datatracker.ietf.org/doc/html/rfc8785)
- [The Update Framework (TUF) Specification](https://theupdateframework.github.io/specification/latest/)
- [OASIS SARIF Version 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- Docs.rs：[`ed25519-dalek`](https://docs.rs/ed25519-dalek/latest/ed25519_dalek/)、[`sha2`](https://docs.rs/sha2/latest/sha2/)、[`hex`](https://docs.rs/hex/latest/hex/)、[`serde`](https://docs.rs/serde/latest/serde/)、[`serde_json`](https://docs.rs/serde_json/latest/serde_json/)、[`semver`](https://docs.rs/semver/latest/semver/)、[`walkdir`](https://docs.rs/walkdir/latest/walkdir/)、[`getrandom`](https://docs.rs/getrandom/latest/getrandom/)

## 9. 诚实限制与非目标

- **非 Bootloader / TPM / HSM**：不提供硬件可信根、单调计数器持久化存储、密钥托管或安全启动实现。
- **非完整 CBOR/COSE RFC 9124 二进制解析器**：仅处理自定义 JSON 更新清单结构，不解析 CBOR/COSE 二进制 SUIT envelope。
- **JSON 规范化为受限子集**：禁止浮点与 `-0`，键排序遵循 UTF-8 / Unicode 标量值顺序而非完整 RFC 8785。
- **不对压缩包实际解压**：`FMG008` 仅基于清单声明的 `size_bytes` 与 `declared_uncompressed_bytes` 执行整数安全比例校验，不防范声明值造假后的流式解压炸弹。
- **不修补底层固件解析器漏洞**：针对类似 `CVE-2026-155716` 的供应商闭源固件更新器内存破坏缺陷，需依赖供应商安全补丁与网络隔离。
- **静态检查工具限制**：本机未安装 `rustfmt` 与 `clippy`，CI 目前运行 `cargo test --locked` 与 `cargo run --locked -- demo`（跨 Linux/Windows 矩阵）。

## 10. 许可证

MIT License（见 [LICENSE](./LICENSE)）。
