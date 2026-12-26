# AGENTS.md

本文件面向在本仓库中工作的 AI 编码代理，说明项目性质、仓库结构、构建与测试方式和工作约定。

## 项目性质

- 本仓库是 `soga v3.1.0` 的 Rust 实现（7-Crate Cargo Workspace，Rust 2024 Edition），采用 [MIT 许可证](./LICENSE)，免费开源、非商业。
- 全部功能对所有使用者一致开放：代码里没有激活、付费解锁或按用户数计费的逻辑，面板下发的用户列表会被完整加载。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `crates/soga-bin` | 守护进程入口、CLI 参数解析、`SIGUSR1` 热重载、多节点监督器 |
| `crates/soga-common` | ETag `304` HTTP 客户端、按天轮转日志、NTPv4 校时客户端 |
| `crates/soga-config` | 内嵌 `default.conf`、多层优先级配置合并、`nodes=` DSL |
| `crates/soga-crypto` | AEAD、流密码、X25519 + ML-KEM-768、布隆过滤器 |
| `crates/soga-panel` | 10 种面板对接、ETag 缓存、审计规则归一化 |
| `crates/soga-proxy` | 入/出站协议、传输层、抗洪认证流水线 |
| `crates/soga-core` | `Dispatcher`、`CopyBuffer`、UDP 会话、DNS / 路由 / 审计、ACME、限流 |
| `docs/` | 01–06 模块架构与协议技术文档 |
| `release/` | systemd 服务单元、`soga.sh` 多实例管理脚本、配置模板 |
| `scripts/package-release.sh` | 发布打包与 SHA-256 生成 |

## 构建与测试

CI 在 `ubuntu-24.04` 上执行，`RUSTFLAGS="-D warnings"` 是硬性要求：

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --locked
RUSTFLAGS="-D warnings" cargo build --release --locked
./target/release/soga -v
```

## 工作约定

- 配置键的增删必须同步以下位置：`crates/soga-config/src/default.conf`、`crates/soga-config/src/conf/mod.rs` 中的 `ALL_165_KEYS` 与内嵌配置字节数断言、`docs/01-bin-common-config.md` §2.3 配置表、`release/soga.conf`、`release/soga.sh` 的 `SC_KEYS` / `F_LABELS` / `F_REQUIRED` / `F_DEFAULTS`。
- `README.md` 与 `docs/` 中的计数（`.rs` 文件数、LOC、测试数、配置键数）随代码更新；测试数以 `cargo test --workspace --locked` 的实际输出为准。
- 新增或修改公共 API 时，同步文档注释与 `docs/` 对应章节。
