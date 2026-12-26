# 06 · 依赖清单与项目索引

本文列出工作区结构、主要第三方依赖、源码目录与常用构建命令。

## 1. 工作区 Crate

| Crate | 路径 | 职责 |
| --- | --- | --- |
| `soga-bin` | `crates/soga-bin` | 可执行文件入口、参数解析、信号处理、热重载、多节点监督、内存分配器配置 |
| `soga-common` | `crates/soga-common` | HTTP 客户端与 ETag 缓存、日志轮转、NTP 校时 |
| `soga-config` | `crates/soga-config` | 默认配置、配置合并与校验、`nodes` DSL、兼容键迁移 |
| `soga-crypto` | `crates/soga-crypto` | AEAD、流密码、混合密钥交换、防重放过滤器 |
| `soga-panel` | `crates/soga-panel` | 面板客户端、用户与规则解析、ETag 缓存、提交与状态上报 |
| `soga-proxy` | `crates/soga-proxy` | 代理协议、传输层、多路复用、认证流水线、缓冲与中继 |
| `soga-core` | `crates/soga-core` | 连接分发、DNS、路由、审计、证书、限流、访问日志、`soga_panel` 对接 |

## 2. 主要依赖

### 运行时与异步

- `tokio`：异步运行时、网络、定时器与同步原语。
- `tokio-util`：取消令牌、编解码与 IO 辅助。
- `futures-util` / `futures-channel`：异步组合与通道。
- `crossbeam-channel`：阻塞场景下的消息传递。

### HTTP、TLS 与网络

- `reqwest`：面板与远程规则源的 HTTP 客户端。
- `hyper` / `hyper-util` / `http` / `http-body-util`：HTTP 服务与客户端组件。
- `rustls` / `tokio-rustls` / `ring`：TLS 与密码学底层实现，不依赖系统 OpenSSL。
- `quinn` / `quinn-proto`：QUIC 传输。
- `instant-acme` / `rcgen` / `x509-parser`：ACME 证书申请与解析。
- `socket2`：底层套接字选项。

### 密码学

- `aes`、`aes-gcm`、`chacha20`、`chacha20poly1305`、`blake2`、`blake3`、`sha1`、`sha2`、`sha3`、`hmac`、`hkdf`。
- `x25519-dalek`、`ed25519-dalek`、`ml-kem`、`curve25519-dalek`：密钥交换与签名算法。
- `cipher`、`ctr`、`cfb-mode`、`ofb`、`salsa20`、`rc4`、`des`、`blowfish`、`cast5`、`idea`、`rc2` 等：传统流密码支持。

### 配置与数据

- `serde` / `serde_json` / `toml` / `serde-saphyr`：配置与协议数据序列化。
- `indexmap`、`hashbrown`、`dashmap`：高效映射与并发映射。
- `ipnet`、`url`、`percent-encoding`、`form_urlencoded`、`idna`、`base64`。
- `regex`、`aho-corasick`、`memchr`、`roxmltree`：文本与规则处理。

### 数据库与观测

- `mysql_async`：MySQL 直连面板模式。
- `redis`：全局限流与跨节点同步。
- `tracing` / `tracing-subscriber` / `tracing-appender`：结构化日志。
- `sysinfo`：节点状态采集。
- `u64` 时间、系统时钟与 `time` 相关依赖。

### 平台

- `libc`：文件描述符限制、信号与系统调用。
- `tikv-jemallocator`（Linux）：低内存占用与后台回收。
- `mimalloc` 或其他分配器未启用时回退到系统分配器。

## 3. 源码目录

```text
.
├── .github/workflows/        CI 与 Release 工作流
├── crates/
│   ├── soga-bin/
│   ├── soga-common/
│   ├── soga-config/
│   ├── soga-core/
│   ├── soga-crypto/
│   ├── soga-panel/
│   └── soga-proxy/
├── docs/                     01–06 技术文档
├── release/                  systemd 服务、管理脚本与配置模板
├── scripts/                  发布打包脚本
├── install.sh                一键安装脚本
├── Cargo.toml                工作区与依赖声明
└── Cargo.lock                依赖锁定文件
```

## 4. 构建与验证

```bash
# 检查工作区
cargo check --workspace --all-targets --locked

# 运行测试
RUSTFLAGS="-D warnings" cargo test --workspace --locked

# 构建发布版本
RUSTFLAGS="-D warnings" cargo build --release --locked

# 查看版本
./target/release/soga -v

# 生成发布包
./scripts/package-release.sh ./target/release/soga amd64 dist
```

发布可执行文件默认使用 Thin LTO、单代码生成单元、panic=abort 并剥离调试符号。

## 5. 文档索引

| 文档 | 内容 |
| --- | --- |
| [01 · 运行时入口、通用基础设施与配置系统](01-bin-common-config.md) | 启动流程、信号、多节点监督、配置优先级与配置项 |
| [02 · 核心网络引擎、DNS 路由、审计与证书](02-core-network-routing-cert.md) | 连接分发、DNS、路由、嗅探审计、ACME、访问日志 |
| [03 · 限流、Redis 协同与密码学原语](03-core-limits-redis-crypto.md) | 本地限流、全局限流、在线 IP 缓存、加密与防重放 |
| [04 · 面板对接与数据同步](04-panel-integrations.md) | 面板类型、鉴权位置、拉取/提交协议、ETag 与同步周期 |
| [05 · 代理协议与传输层](05-proxy-protocols-and-transports.md) | 协议、传输、多路复用、认证流水线与连接生命周期 |
| 06 · 依赖清单与项目索引 | 本文 |

## 6. 版本与许可

- 版本：`3.1.0`
- 许可证：MIT（见根目录 `LICENSE`）
