# 02 · 核心网络引擎、DNS 路由、审计与证书

本文介绍 `crates/soga-core` 的网络数据面、DNS、路由、审计、证书与访问日志模块。

## 1. 节点运行时与连接分发

### 1.1 NodeRuntime 生命周期

`NodeRuntime` 由一个节点描述（`node_id`、`server_type`）和面板下发的节点配置、用户列表、审计规则、白名单构成。运行时启动时完成以下步骤：

1. 加载完整用户列表到 `CoreUserStore`，并以无锁快照方式提供给协议入站使用。
2. 解析监听地址；`listen=all` 会枚举可用单播地址。
3. 准备 TLS/证书材料并构建入站配置（协议、传输、混淆、TLS、fallback 等）。
4. 绑定 TCP/UDP/QUIC 监听器，注册用户认证、限流与审计组件。
5. 保存当前拓扑标识，用于后续热更新比较。

再次拉取到新配置时：

- 端口、传输协议、TLS 结构与证书指纹均未变化：原地更新用户、规则、DNS 路由与限流配置，已有连接保持不变。
- 仅证书更新：原地替换 TLS 配置，不重新绑定监听器。
- 拓扑发生变化：保留未提交流量与 IP 缓存，先关闭旧监听器释放端口，再绑定并启动新的监听器。

删除用户时，其已有长连接会被取消；新增用户立即进入用户表。

### 1.2 连接分发与缓冲

`Dispatcher` 是 TCP/UDP 连接的统一入口。它根据嗅探结果、目标地址、用户名与规则选择出站，并记录访问日志、连接计数与流量计数。

- TCP 中继使用自适应 `CopyBuffer`，空闲收缩后从 `4 KiB` 起步，活跃时扩展到 `16,000 B`，长时间空闲再缩回 `4 KiB`。
- UDP 使用零空闲等待缓冲、`Bytes::slice_ref` 零拷贝切片与平坦 `SwissTable` NAT 会话表，按空闲时间清理会话。
- 入站连接在转发前完成协议认证、用户查找、设备/IP 限制检查与审计判定。

## 2. DNS 子系统

### 2.1 dns.yml

`dns.yml` 采用顶层上游地址键映射格式（无顶层 `dns:` 包裹），配合 `default_dns`、`dns_cache_time` 与 `dns_strategy` 工作，每组上游可独立指定解析策略（`strategy`）与匹配规则列表（`rules`）：

```yaml
"https://1.1.1.1/dns-query,https://8.8.8.8/dns-query":
  strategy: ipv4_first
  rules:
    - google.com
    - cloudflare.com

"tls://dns.example.com:853":
  strategy: ipv6_first
  rules:
    - example.com
    - example.org
```

支持的上游形式包括：

- `local`：使用系统解析器。
- `udp://8.8.8.8:53` 或 `8.8.8.8`：UDP DNS。
- `tcp://1.1.1.1:53`：TCP DNS。
- `tls://dns.example.com:853`、`tcp-tls://...`：DNS over TLS。
- `https://.../dns-query`：DNS over HTTPS（RFC 8484）。

同组多个上游并行竞速；系统 DNS 失败时可回退到 `default_dns`；NXDOMAIN 等结果按策略处理。解析结果进入缓存，缓存时长由 `dns_cache_time` 控制。

### 2.2 出站路由

`routes.toml` 定义出站组与路由规则，支持按域名、IP、端口、协议、嗅探结果与节点标签匹配。出站类型覆盖直连、阻断与多种代理协议，并支持按权重/哈希/延迟等模式在多个出站之间均衡。

当 `enable = true` 且定义了非空 `[[routes]]` 规则列表时，按 `soga v3.1.0` 路由语义，**未命中任何规则的流量会直接报 `no route matches` 并关闭连接，不会隐式回退 `direct`**。若需默认直连兜底，可在顶层配置 `default_out = "direct"`，或在 `[[routes]]` 末尾添加 `rules = ["*"]` + `out = "direct"`。

示例：

```toml
enable = true
default_out = "direct"

[[outs]]
name = "proxy"
type = "vless"
server = "proxy.example.com"
port = 443
uuid = "00000000-0000-0000-0000-000000000000"
flow = "xtls-rprx-vision"
xudp = true
tls = true
sni = "proxy.example.com"

[[routes]]
rules = ["domain:example.com", "domain:example.net"]
out = "proxy"

[[routes]]
rules = ["geoip:private"]
out = "direct"

[[routes]]
rules = ["*"]
out = "direct"
```

出站健康检查会定期探测可用性，连续失败时把该出站移出候选集合，恢复后再加入。

- `xudp`（布尔值，默认 `false`）：面向 `vmess` 与 `vless` 出站的逐包多目标 UDP 多路复用（XUDP）开关。默认关闭（`false`）时，标准 VMess 与不带 Vision 的 VLESS UDP 连接按协议原始头部绑定至首个目标地址；开启 `xudp = true` 后，每个 UDP 数据报均携带独立目标地址进行封装转发。

## 3. 协议嗅探与流量审计

- 支持对 TLS ClientHello、HTTP 请求行与 QUIC Initial 报文进行嗅探，提取域名。
- 通过嗅探得到的域名可用于路由、白名单/黑名单匹配与访问日志记录。
- `AuditEngine` 根据规则执行域名/IP/端口匹配，支持 BitTorrent 识别与私有地址限制。
- 黑白名单支持本地文件与远程 URL，规则变更可热加载。

## 4. 证书与 ACME

证书模式包括：

- `http`：HTTP-01 验证，可配合外部 `acme.sh` 使用。
- `dns`：内置 DNS-01 验证。
- 自签证书模式。
- 手动指定 `cert_file` / `key_file`。

内置 ACME 客户端基于 `instant-acme`，支持自动续期与证书轮换。DNS-01 服务商包括 Cloudflare、AliDNS、DNSPod、TencentCloud、GoDaddy、Namecheap 与 NameSilo；凭据可从配置项、环境变量（`DNS_*`）或命令行读取，并在 DNS 传播完成后提交验证。

证书轮换时仅替换 TLS 配置，不中断当前监听端口。

## 5. 访问日志

访问日志有三种去向，可同时启用：

1. **本地文件**：按小时轮转，每行 8 个字段，使用 `|` 分隔，包含时间、节点、用户、客户端 IP、目标、出站、上传/下载字节数等信息。
2. **ClickHouse**：批量写入，支持自动建表与 TLS。
3. **soga_panel**：向配置的 `soga_panel_url` 批量提交访问日志（Protobuf 线格式，`X-Data-Version: v1`），并与 `soga_panel_key` 一起用于远端日志服务的鉴权；未配置 URL 时不启用。

`soga_panel` 还会定时拉取 `/soga/getConfig`，用于动态开关访问日志。远端返回的日志提交地址不会覆盖本地配置的地址，避免配置被远端改写。

## 6. 相关配置

| 键 | 作用 |
| --- | --- |
| `domain_sniff` | 启用的嗅探类型（`tls`、`http`、`quic`） |
| `sniff_timeout` | 嗅探超时（毫秒） |
| `forbidden_bit_torrent` | 是否禁止 BitTorrent 流量 |
| `ban_private_ip` | 是否禁止访问私有地址 |
| `block_list_url` / `white_list_url` | 远程规则源 |
| `cert_mode` / `cert_domain` | 证书获取方式与域名 |
| `access_log_enable` / `access_log_mode` | 访问日志开关与模式 |
