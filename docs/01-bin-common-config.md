# 01 · 运行时入口、通用基础设施与配置系统

本文介绍 `soga-bin`、`soga-common`、`soga-config` 三个 crate 的结构与使用方式。

## 1. 运行时入口（`crates/soga-bin`）

`soga-bin` 生成服务端可执行文件 `soga`，负责进程启动、参数解析、日志初始化、信号处理、多节点监督与退出清理。

### 1.1 启动顺序

1. 解析命令行参数与内置配置覆盖项。
2. 读取配置文件（默认 `/etc/soga/soga.conf`），与内嵌默认配置、环境变量、命令行覆盖项合并。
3. 初始化日志系统并输出启动信息。
4. 初始化 TLS 加密提供者。
5. 启动 Tokio 运行时，构建共享的 `Services`（DNS、路由、审计、限流、证书、访问日志等）。
6. 启动 `PanelRunner`，按 `nodes` 配置为每个节点创建 `NodeRunner`。
7. 等待退出信号，执行优雅关闭并刷新未提交的流量数据。

常用命令行参数：

| 参数 | 说明 |
| --- | --- |
| `-c <path>` | 指定配置文件路径 |
| `-v` / `--version` | 输出版本号 |
| `-<key>=<value>` / `--<key> <value>` | 覆盖配置项（键名必须存在于默认配置模板，或为 `DNS_*` 动态键） |
| `-b <path>` | 覆盖黑名单规则文件路径 |
| `-w <path>` | 覆盖白名单文件路径 |
| `-d <path>` | 覆盖 DNS 配置文件路径 |
| `-r <path>` | 覆盖路由配置文件路径 |

### 1.2 信号处理与热重载

- `SIGINT` / `SIGTERM` / `SIGHUP`：优雅停机退出，停止接收新请求，刷新流量统计，关闭监听器与后台任务后退出。
- `SIGUSR1`：事务级热重载配置与日志级别。新配置先经过解析与校验；校验失败时保留旧配置与全部监听器。校验通过后，同步更新日志级别，未变化的拓扑原地更新用户表、审计规则和限流配置，不中断已有连接；只有端口、传输或证书参数变化时才重建对应监听器。

### 1.3 多节点监督

- `PanelRunner` 持有面板客户端并为 `conf.nodes` 中的每个节点维护一个 `NodeRunner`。
- 每个 `NodeRunner` 管理独立的 `NodeRuntime`，负责首次拉取、定时拉取用户与规则、定时上报流量/在线 IP/节点状态，以及退出时的最终流量刷新。
- 拉取与上报间隔优先使用面板下发的值，其次使用配置中的 `check_interval` / `submit_interval`，并由 `random_interval_range` 引入随机抖动。
- 节点状态采集包括 CPU、内存、交换分区、磁盘、网络流量与运行时间等信息。

### 1.4 资源与内存

- Linux 构建使用 `tikv-jemallocator`，配置后台回收线程并限制 arena 数量，使突发流量后的空闲内存及时归还系统。
- 启动时尝试把打开文件描述符软限制提升到硬限制，以支撑大量并发连接。
- 日志按天轮转并按保留天数清理历史文件。

## 2. 通用基础设施（`crates/soga-common`）

### 2.1 HTTP 客户端

`http.rs` 封装共享的 `reqwest::Client`，统一处理状态码校验、错误信息截断、JSON 请求以及 ETag 条件请求。`fetch_with_etag` 使用 `Arc<[u8]>` 保存最近一次响应，服务端返回 `304 Not Modified` 时直接复用缓存内容。

### 2.2 日志

日志模块基于 `tracing` / `tracing-subscriber` / `tracing-appender`：

- 控制台与文件双路输出，文件按天切分（`soga-YYYY-MM-DD.log`）。
- 支持运行时调整日志级别。
- 定时清理超过保留天数的日志文件。
- 统一日志格式，包含时间、级别、目标模块与消息。

### 2.3 时间同步

NTPv4 客户端从多个公共时间源采样，采用成对一致性筛选剔除异常源，维护全局时钟偏移量。校对后的时间用于面板签名、日志时间与限流时间桶计算。

## 3. 配置系统（`crates/soga-config`）

### 3.1 配置来源与优先级

从低到高依次为：

```text
内嵌 default.conf < soga.conf < 环境变量 < 命令行覆盖项 < 专用路径参数（-b/-w/-d/-r）
```

- 环境变量名与配置键同名且大小写不敏感。
- `DNS_*` 形式的动态环境变量会被收集为 ACME DNS-01 凭据，不要求出现在默认配置模板中。
- 未知的配置文件键会被忽略；未知的命令行覆盖键会返回参数错误。

### 3.2 默认配置

默认配置内嵌在 `crates/soga-config/src/default.conf`，共 165 个键：154 个当前配置项与 11 个兼容迁移项。主要分组：

| 分组 | 典型键 |
| --- | --- |
| 面板对接 | `type`、`api`、`server_type`、`sub_type`、`webapi_url`、`webapi_key`、`node_id`、`nodes` |
| 数据库对接 | `db_host`、`db_port`、`db_name`、`db_user`、`db_password` |
| 监听与 TLS | `listen`、`tcp_timeout`、`udp_timeout`、`tls_*`、`cert_*` |
| DNS 与路由 | `default_dns`、`dns_cache_time`、`dns_strategy`、`dns_config_url`、`routes_url` |
| 日志与访问日志 | `log_level`、`log_file_dir`、`access_log_*` |
| 限流 | `node_speed_limit`、`user_speed_limit`、`user_tcp_limit`、`dy_limit_*` |
| Redis 协同 | `redis_ip_limit_*`、`redis_tcp_limit_*`、`redis_speed_limit_*` |
| 审计与嗅探 | `domain_sniff`、`sniff_timeout`、`block_list_*`、`white_list_*` |
| 协议参数 | `vmess_*`、`ss_*`、`ssr_*`、`trojan_*`、`anytls_*`、`mieru_*` |
| 隧道 | `tunnel_*` |

### 3.3 多节点 DSL

`nodes` 支持在单个进程中声明多个不同协议与节点：

```ini
nodes=vless:1,2;trojan:3;ss:5;hysteria:6;anytls:7;mieru:8;socks:9
```

每一项形如 `<server_type>:<node_id>[,<node_id>...]`，解析结果会去重并保持声明顺序。也可以使用 `server_type` + `node_id` 的单项写法。

### 3.4 兼容迁移与校验

- 11 个旧配置键在加载时自动迁移到新的键名，并在日志中提示替代项。
- 数值类配置会进行范围钳位；非法枚举回退到默认值；空地址的 Redis / ClickHouse 等配置会自动降级为未启用。
- 启动时会校验面板类型、API 模式、证书参数与协议组合是否合法。

### 3.5 最小配置示例

```ini
type=xboard
api=webapi
server_type=vless
node_id=1
webapi_url=https://panel.example.com/
webapi_key=replace-with-api-key
listen=0.0.0.0
log_level=info
```

## 4. 构建与测试

```bash
RUSTFLAGS="-D warnings" cargo build --release --locked
RUSTFLAGS="-D warnings" cargo test --workspace --locked
./target/release/soga -v
```
