# `soga v3.1.0` (Rust 版)

**免费开源 · 非商业项目** — 采用 [MIT 许可证](./LICENSE)，全部功能对所有使用者一致开放，没有需要激活或付费解锁的部分。

高性能、低内存占用的多协议多面板代理服务端 **7-Crate Cargo Workspace (Rust 2024 Edition)** 实现（共 **273 个 `.rs` 源文件 / `146,114` 行源码**，零伪代码，纯 Rust TLS/密码学栈无 OpenSSL 外部依赖，`RUSTFLAGS="-D warnings"` 零警告编译，**488/488** 单元与多协议集成测试全绿通过）。

---

## 一键安装

```bash
# 安装 / 更新最新版（自动识别 amd64 / arm64）
bash <(curl -Ls https://raw.githubusercontent.com/rosalgee4-lgtm/soga-rust/main/install.sh)

# 安装指定版本（兼容 3.1.0 或 v3.1.0）
bash <(curl -Ls https://raw.githubusercontent.com/rosalgee4-lgtm/soga-rust/main/install.sh) 3.1.0

# 一键安装并直接写入配置并启动
bash <(curl -Ls https://raw.githubusercontent.com/rosalgee4-lgtm/soga-rust/main/install.sh) type=xboard server_type=vless node_id=1 webapi_url=https://example.com webapi_key=xxx
```

需要 `root` 用户和 `systemd`（支持 `linux/amd64` 与 `linux/arm64`）。安装内容：

| 路径 | 说明 |
| --- | --- |
| `/usr/local/soga/soga` | `soga` 主程序 |
| `/etc/soga/soga.conf` | `default` 实例配置，重装/更新时保留 |
| `/etc/soga/{blockList,whiteList,dns.yml,routes.toml}` | 审计、路由与 DNS 规则文件，重装/更新时保留 |
| `/etc/systemd/system/soga.service`、`soga@.service` | `systemd` 默认服务与多实例模板服务 |
| `/usr/bin/soga` | 多实例管理脚本（与 `soga-cmd` 命令及菜单一致，源绑定本仓库） |
| `~/.soga/config.json` | 实例清单、安装分支与更新检查缓存 |

安装时会自动补齐基础依赖（`wget`、`curl`、`tar`、`socat`、`cron`、`tzdata`）并安装 `acme.sh`。

也可以从本仓库 [Releases](https://github.com/rosalgee4-lgtm/soga-rust/releases) 手动下载对应架构安装包（`soga-linux-amd64.tar.gz` 或 `soga-linux-arm64.tar.gz`）：

```bash
tar -xzf soga-linux-amd64.tar.gz -C /usr/local/
mkdir -p /etc/soga
cp -n /usr/local/soga/{soga.conf,routes.toml,dns.yml,blockList,whiteList} /etc/soga/
cp /usr/local/soga/soga.service /usr/local/soga/soga@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now soga
```

---

## 管理命令

```text
soga                              - 显示管理菜单 (功能更多)
soga list                         - 列出已有的实例及状态
soga new <name> [k1=v1 ...]       - 新建实例
soga remove <name> [name...]      - 移除实例
soga rename <old_name> <new_name> - 重命名实例
soga start [name]                 - 启动实例
soga stop [name]                  - 停止实例
soga restart [name]               - 重启实例
soga enable [name]                - 设置实例开机自启
soga disable [name]               - 取消实例开机自启
soga log [name]                   - 查看实例日志(默认 1000 行)
soga log [name] -f                - 持续输出实例日志
soga config [name]                - 查看实例配置文件
soga config [name] k1=v1 k2=v2    - 修改或新增配置
soga update [version]             - 安装/更新 soga
soga uninstall                    - 完全卸载 soga
soga self-update                  - 更新管理脚本
soga version                      - 查看版本
```

直接执行 `soga` 进入交互菜单：支持安装/更新、完全卸载、切换安装分支（稳定版/开发版）、更新管理脚本、新增实例（带快速配置向导），以及每个实例的启动/停止/重启/重载、状态与日志、开机自启、快速配置和编辑配置文件。菜单提示处也可直接输入实例名进入该实例的管理菜单。

### 多实例与单进程多节点

- **单进程多协议多节点（推荐，内存更省）**：在同一 `soga.conf` 中配置 `nodes = v2ray:1,2;vless:3;trojan:4;ss:5;hysteria:6;anytls:7;mieru:8;socks:9`，单进程共享 DNS 缓存、Geo 库、Redis 连接池与出站健康检查。
- **`systemd` 多实例隔离**：
  - 内置 `default` 实例：`/etc/soga/soga.conf`，服务名 `soga`
  - 自定义实例 `<name>`：`/etc/soga/<name>/soga.conf`，服务名 `soga@<name>`（实例名仅限字母和数字）

```bash
soga new node2 node_id=2
soga start node2
soga enable node2
soga log node2 -f
```

---

## 从源码构建与打包

```bash
# 编译 Release 可执行文件（Thin-LTO + Linux tikv-jemallocator 低内存调优）
RUSTFLAGS="-D warnings" cargo build --release --locked

# 运行全工作区测试套件
RUSTFLAGS="-D warnings" cargo test --workspace --locked

# 生成标准发布包 dist/soga-linux-amd64.tar.gz（含 SHA-256）
./scripts/package-release.sh ./target/release/soga amd64 dist
```

推送 `v*` tag（或手动触发 GitHub Actions `Release` 工作流）后，GitHub Actions 会自动编译 `soga-linux-amd64.tar.gz`、`soga-linux-arm64.tar.gz` 与 `SHA256SUMS` 并发布到 [Releases](https://github.com/rosalgee4-lgtm/soga-rust/releases)，一键安装脚本与 `soga update` 直接从该处拉取。

---

## 仓库目录结构

```text
.
├── .github/workflows/
│   ├── ci.yml                # Push / PR 零警告编译与全量测试 CI
│   └── release.yml           # Tag / 手动触发 Linux amd64 & arm64 自动编译与 Release 打包发布
├── crates/
│   ├── soga-bin/             # 守护进程入口、tikv-jemallocator 内存调优、CLI、SIGUSR1 热重载与多节点监督器
│   ├── soga-common/          # ETag 304 HTTP 客户端、按天轮转结构化日志、7 源成对共识 NTPv4 客户端
│   ├── soga-config/          # 内嵌 165 键 default.conf、5 层优先级配置合并与 nodes= 多协议 DSL
│   ├── soga-crypto/          # ring 硬件汇编 AEAD、24 种流密码、X25519 + ML-KEM-768 后量子密钥交换、分片双代布隆过滤器
│   ├── soga-panel/           # 10 大面板 (WebAPI + MySQL 直连)、ETag 零拷贝缓存、审计规则归一化
│   ├── soga-proxy/           # 11 大入/出站代理协议、13 大传输层 (含 ECH / REALITY PQ / XHTTP / Tunnel)、8 级抗洪认证流水线
│   └── soga-core/            # 中央 Dispatcher、自适应缩容 CopyBuffer、零空闲 UDP 栈、DNS/路由/审计/内置 ACME/本地与 Redis 8.0+ 限流
├── docs/                     # 01–06 模块架构与协议技术文档
├── install.sh                # 一键安装与配置脚本（对接本仓库 Releases 与管理脚本）
├── release/                  # systemd 服务单元、soga.sh 多实例管理脚本与默认配置模板
└── scripts/
    └── package-release.sh    # 标准 soga-linux-<arch>.tar.gz 打包与 SHA-256 生成脚本
```

---

## 7-Crate Cargo Workspace 模块与测试覆盖（`488/488` 全绿）

| Crate | 目录 | `.rs` 文件数 | 代码行数 (LOC) | 单元/集成测试 | 核心实现内容 |
| --- | --- | ---: | ---: | ---: | --- |
| **`soga-bin`** | `crates/soga-bin` | 6 | 2,244 | 15 | 10 阶段启动引导、`tikv-jemallocator 0.8.0`（`_rjem_malloc_conf` 10ms 脏页异步归还与 8-arena 限制）、CLI 参数解析、`RLIMIT_NOFILE`、`SIGUSR1` 事务级热重载、`nodes=` 多协议 `PanelRunner` / `NodeRunner`、`sysinfo 0.40` 状态采集 |
| **`soga-common`** | `crates/soga-common` | 5 | 2,267 | 14 | `reqwest 0.13` `Arc<[u8]>` ETag `304` 零拷贝客户端、按天轮转 `DualWriter` 与历史日志清理器、7 源成对共识 NTPv4 校时客户端 |
| **`soga-config`** | `crates/soga-config` | 11 | 3,446 | 13 | 内嵌 `default.conf`（165 项配置键：154 活跃 + 11 兼容迁移）、5 层优先级合并、`nodes=` DSL、`DNS_*` 动态环境变量捕获 |
| **`soga-crypto`** | `crates/soga-crypto` | 5 | 3,185 | 16 | `ring` + RustCrypto 双后端 AEAD、24 种传统流密码、`X25519 + ML-KEM-768` (FIPS 203) 后量子混合密钥交换、双代分片布隆重放过滤器（只读预检与写入分离） |
| **`soga-panel`** | `crates/soga-panel` | 27 | 13,066 | 25 | 全面板对接（`soga-v1`、`xboard`、`ppanel` v1+v2、`v2board`、`xiaov2board`、`sspanel-uim` WebAPI/MySQL + `#` 偏移端口、`proxypanel`、`v2raysocks`、`whmcs` WebAPI/DB）、PHP 空数组兼容与面板审计规则归一化 |
| **`soga-proxy`** | `crates/soga-proxy` | 151 | 78,926 | 238 | 八级万人单端口快速认证流水线、`DrainStream` / `DeferredWriteStream`、11 大入/出站协议（VMess `reduce_memory` 二分表、VLESS Vision + `mlkem768x25519plus` 1-RTT/0-RTT 原生加密、Trojan、SS/SS2022 EIH、SSR 流密码 + 4 种 AEAD + `simple_obfs_*` / `tls1.2_ticket_fastauth`、Hysteria2 Brutal/0-Mbps BBR + QUIC ECH、AnyTLS、Mieru TCP/UDP、SOCKS5 同端口免计费 `UDP_ASSOCIATE`、HTTP、Tunnel Smux/Yamux）、13 大传输层与 Mux.Cool/XUDP/UoT |
| **`soga-core`** | `crates/soga-core` | 68 | 42,980 | 167 | 中央 `Dispatcher`、30s 空闲缩容 `CopyBuffer`（`4 KiB -> 16,000 B -> 4 KiB`）、零驻留缓冲 `UdpSession` + SwissTable NAT、保序 `dns.yml`（空键兼容 + `default_dns` 系统回退 + `NXDOMAIN` 后备切换）、`routes.toml`（含 `node_id:` 直绑、12 出站协议 + 4 负载均衡）、TLS/HTTP/QUIC/BT 嗅探、双阶段白名单 `AuditEngine`、内置 `instant-acme` + 7 家 DNS-01 服务商、三层独立 TCP/UDP 漏桶、Redis 8.0+ `HSETEX` 分布式 IP/TCP/全局注水限速、`soga-panel` Protobuf `v1` `/soga/submitAccessLog` 及本地/ClickHouse 访问日志 |
| **合计** | `Cargo.toml` | **273** | **146,114** | **488** | **零 `todo!()` / 零 `unimplemented!()`，`RUSTFLAGS="-D warnings"` 零警告编译** |

---

## 核心架构与性能优化

### 1. 运行时架构
- **7-Crate 模块化架构**：拆分为 `soga-bin`、`soga-common`、`soga-config`、`soga-core`、`soga-crypto`、`soga-panel`、`soga-proxy` 七个职责清晰的子 crate；纯 Rust 密码学与 TLS 栈（`rustls 0.23` + `ring 0.17` + `RustCrypto` + `quinn 0.11`），仅动态链接系统 `glibc` 基础库，无 OpenSSL 依赖。
- **单进程多协议 `nodes=` 架构**：支持 `nodes = v2ray:1,2;vless:3;trojan:4;ss:5;hysteria:6;anytls:7;mieru:8;socks:9` 单进程共享 DNS 缓存、Geo 规则库、Redis 连接池与路由健康检查。
- **事务级 `SIGUSR1` 热重载**：先校验新配置完整性，失败不中断现有监听；用户列表与规则通过 `ArcSwap` 无锁原子替换。

### 2. CPU 与内存深度优化

| 优化维度 | 底层工程实现 |
| --- | --- |
| **Linux `tikv-jemallocator` 即时内存归还** | Linux 默认启用 `tikv-jemallocator 0.8.0`（`jemalloc 5.4.0`），配置 `background_thread:true,dirty_decay_ms:10,muzzy_decay_ms:0,narenas:8`：将 arena 上限控制在 8 个，空闲脏页 10ms 由后台线程异步归还内核，突发流量结束后 `RES` 内存立即回落。 |
| **万人单端口 8 级抗洪认证流水线** | ① `ArcSwap` 增量 KDF 预展开；② 握手前双 `DashMap` 滑动窗口 IP 封禁；③ AEAD 验签前只读查询双代分片布隆过滤器（防垃圾包污染重放表）；④ 持久化 `IpUserCache` O(1) 命中；⑤ 同源 IP `InflightIpMap` 单飞选举合并并发试解密；⑥ 全局 `TRIAL_SEMAPHORE = N_CPU` + 5s 排队淘汰；⑦ `spawn_blocking` 每 50 用户断连轮询提前退出；⑧ SS 18B 帧头 / Mieru 4B `SHA256` 标签快速筛除。 |
| **TCP/UDP 自适应缓冲与零拷贝** | ① UDP `ZeroIdleUdpListener` 挂起期零驻留等待缓冲 + `Bytes::slice_ref` 零拷贝切片 + 平坦 SwissTable 自动缩容 NAT 表；② TCP `CopyBuffer` 空闲满 30s 自动从 `16,000 B` 缩回 `4 KiB`；③ VLESS Vision 在 TLS 1.3 `ApplicationData` 阶段切换裸 TCP 直通拼接；④ VMess MD5 采用平面有序 `Vec<u64>` 二分表并支持 `v2ray_reduce_memory` 窗口压缩。 |
| **Redis 8.0+ 跨节点全局限速与连接限制** | 数据面纯本地 64B `AtomicU64` GCRA 漏桶零 Redis RTT；控制面通过 `soga_speed_{db}` 字节流 Pub/Sub 帧驱动渐进式最大最小公平注水算法，并利用 Redis 8.0+ `HSETEX ... FIELDS` 字段级独立 TTL 原子命令维护全局在线 IP/TCP 配额。 |

---

## 文档导航

| 章节 | 文档路径 | 覆盖范围 |
| --- | --- | --- |
| **01** | [01-bin-common-config.md](docs/01-bin-common-config.md) | `soga-bin`, `soga-common`, `soga-config`（CLI、Tokio 运行时、热重载、165 项配置表、NTPv4） |
| **02** | [02-core-network-routing-cert.md](docs/02-core-network-routing-cert.md) | `soga-core` 网络数据面（`Dispatcher`、`CopyBuffer`、UDP 会话栈、`dns.yml`、`routes.toml`、嗅探、审计、内置 ACME） |
| **03** | [03-core-limits-redis-crypto.md](docs/03-core-limits-redis-crypto.md) | `soga-core` 限流控制面与 `soga-crypto`（三级漏桶、Redis 8.0+ 全局限流、ML-KEM-768 后量子密钥交换、布隆过滤器） |
| **04** | [04-panel-integrations.md](docs/04-panel-integrations.md) | `soga-panel`（10 大面板 WebAPI / MySQL 直连契约、ETag `304` 零拷贝缓存、同步状态机） |
| **05** | [05-proxy-protocols-and-transports.md](docs/05-proxy-protocols-and-transports.md) | `soga-proxy`（8 级抗洪流水线、11 大代理协议、13 大传输层、ECH / REALITY PQ / XHTTP / Tunnel / Mux.Cool / XUDP / UoT） |
| **06** | [06-dependencies-and-index.md](docs/06-dependencies-and-index.md) | 第三方依赖清单、源码目录与 7-Crate 模块索引 |

---

## License

[MIT](./LICENSE)
