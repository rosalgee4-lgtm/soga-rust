# 04 · 面板对接与数据同步

本文介绍 `crates/soga-panel` 支持的面板类型、通信接口与节点同步流程。

## 1. 总体结构

`Panel` 是面板客户端的统一入口，以静态枚举区分面板类型与 API 模式。每种面板实现共享的拉取、提交和状态上报接口：

- `pull`：获取节点配置、用户列表、审计规则与白名单。
- `submit`：提交用户流量、在线 IP 与审计日志。
- `submit_status`：提交节点状态与系统负载。
- `submit_access_log`（可选）：向 `soga_panel` 提交访问日志。

`Panel` 内部维护 ETag 缓存和连接池，多个节点监督器共用同一个客户端实例。

## 2. 支持的面板

| 面板 | API 模式 | 鉴权位置与字段 | 主要接口 |
| --- | --- | --- | --- |
| `soga-v1` | WebAPI | 请求头 `api-key`、`node-id`、`node-type` | `/api/v1/{node,users,audit_rules,white_list}` 与对应提交接口 |
| `xboard` | WebAPI | 查询参数 `token`、`node_id`、`node_type` | `/api/v1/server/UniProxy/*` |
| `v2board` | WebAPI | 查询参数 `token`、`node_id`、`node_type` | `/api/v1/server/UniProxy/*` |
| `xiaov2board` | WebAPI | 查询参数 `token`、`node_id`、`node_type`（`sub_type=v2node` 时为 `v2node`） | `/api/v2/server/config` 与 `/api/v1/server/UniProxy/*` |
| `ppanel` | WebAPI | 查询参数 `secret_key` | `/v2/server/{id}` 与 `/v1/server/*` |
| `sspanel-uim` | WebAPI | 查询参数 `key`、`node_id` | `/mod_mu/nodes/{id}/info`、`/mod_mu/users` 等 |
| `sspanel-uim` | DB | MySQL 连接参数 `db_host`、`db_port`、`db_name`、`db_user`、`db_password` | 直连数据库表读写 |
| `proxypanel` | WebAPI | 请求头 `key` 与 `timestamp` | `/api/{v2ray/v1,trojan/v1,vnet/v2}/*` |
| `v2raysocks` | WebAPI | 查询参数 `token`、`node_id`、`node_type`、`act` | `/modules/addons/v2raysocks_nodes/web_api.php/` |
| `whmcs` | WebAPI | 查询参数 `token`、`node_id`、`node_type`、`act` | `/web_api/` |
| `whmcs` | DB | MySQL 连接参数与 `whmcs_*` 本地参数 | 直连数据库表读写 |
| `dj` | 任意 | 不支持 | 初始化时返回错误 |

配置 `type` 选择面板类型，`api=webapi|db` 选择通信方式，`sub_type` 用于区分面板子类型。

## 3. 拉取接口

拉取结果统一转换为 `NodeConfig`、`Vec<ProxyUser>`、审计规则与白名单。不同面板字段名不同，解析时做归一化：

- 节点配置包括端口、协议、传输方式、TLS 设置、路径、SNI、混淆参数与节点 DNS 规则。
- 用户记录包括用户 ID、凭据、速率上限、设备数上限与 TCP 连接上限。
- 用户凭据按协议映射：

| 协议组 | 凭据类型 |
| --- | --- |
| VMess、VLESS | UUID |
| Trojan、Shadowsocks、SSR、Hysteria2、AnyTLS | 密码 |
| Mieru、SOCKS5 | 用户名 + 密码 |

## 4. 提交接口

节点周期性地提交以下数据：

- **流量**：按用户汇总的上行与下行字节数。
- **在线 IP**：按用户汇总的活跃客户端地址列表。
- **审计日志**：触发的规则 ID 与用户 ID。
- **节点状态**：CPU、内存、交换分区、磁盘、网络字节数与运行时间。

提交前可应用两个最小流量阈值：

- `submit_traffic_min_traffic`：过滤流量记录。
- `submit_alive_ip_min_traffic`：过滤在线 IP 记录。

`submit_real_ip` 决定在线 IP 使用客户端原始地址还是掩码后的地址。

## 5. 同步节奏

- 拉取周期优先取面板返回值，其次取 `check_interval`；上报周期优先取面板返回值，其次取 `submit_interval`。
- `random_interval_range` 为每个周期加入随机偏移，避免大量节点同时请求面板。
- 拉取失败时按重试间隔继续尝试并记录警告，不会中断其他节点。
- 每个节点在退出前执行一次带超时的流量刷新，避免丢失最后一个周期的数据。

## 6. ETag 缓存与错误处理

- 对配置、用户、规则等 GET 请求保存 ETag 与响应体；收到 `304` 时直接复用缓存。
- 响应状态码不在成功范围内时返回包含截断错误体的错误，便于排查面板接口问题。
- 对空数组、`null` 字段与 PHP 风格的数组编码做兼容处理。
- 数据库模式为每个节点维护独立连接池，并对查询设置超时。

## 7. 相关配置

| 键 | 说明 |
| --- | --- |
| `type` / `api` / `sub_type` | 面板类型与 API 模式 |
| `webapi_url` / `webapi_key` | WebAPI 地址与密钥 |
| `db_*` | 数据库连接参数 |
| `check_interval` / `submit_interval` | 拉取与上报周期 |
| `random_interval_range` | 周期随机抖动范围 |
| `submit_real_ip` | 是否提交真实客户端 IP |
| `submit_traffic_min_traffic` / `submit_alive_ip_min_traffic` | 最小流量过滤阈值 |
