# 05 · 代理协议与传输层

本文介绍 `crates/soga-proxy` 支持的代理协议、传输方式、多路复用与认证流水线。

## 1. 模块结构

```
crates/soga-proxy/src/
├── protocol/      入站与出站协议实现
├── transport/     TCP、TLS、REALITY、WebSocket、HTTP/2、gRPC、XHTTP、QUIC 等
├── mux/           Mux.Cool 多路复用
├── chain/         入站到出站的处理链
├── candidates.rs  用户候选与认证流程
├── buffer.rs      自适应缓冲
└── drain.rs       连接排空与关闭
```

## 2. 支持的协议

| 协议 | 方向 | 主要特性 |
| --- | --- | --- |
| VMess | 入站 / 出站 | AEAD 认证、reduce memory 模式、可选 TLS 传输 |
| VLESS | 入站 / 出站 | UUID 认证、Vision 流控、X25519 + ML-KEM-768 密钥交换 |
| Trojan | 入站 / 出站 | 密码认证、TLS 传输、可回落 |
| Shadowsocks | 入站 / 出站 | AEAD 与 2022 系列、EIH、插件与混淆 |
| ShadowsocksR | 入站 / 出站 | 多种流密码与 AEAD、多种混淆方式 |
| Hysteria2 | 入站 / 出站 | QUIC、Brutal / 0 Mbps BBR 拥塞控制、ECH |
| AnyTLS | 入站 / 出站 | TLS 会话内多路复用与填充 |
| Mieru | 入站 / 出站 | TCP / UDP 会话、认证标签与混淆 |
| SOCKS5 | 入站 / 出站 | 用户名密码认证、TCP 与 UDP ASSOCIATE |
| HTTP | 入站 / 出站 | HTTP 代理与 CONNECT |
| Tunnel | 入站 / 出站 | 基于 WebSocket 或其他传输的隧道模式 |

## 3. 传输层

- **TCP**：直接监听与拨号，支持 `tcp_timeout` 与连接跟踪。
- **TLS**：由 `rustls` + `ring` 实现，支持 ALPN、TLS 版本与密码套件配置、证书热加载。
- **REALITY**：基于 TLS 握手特征的传输，支持入站与出站。
- **WebSocket / HTTP-Upgrade**：支持自定义路径、Host 与请求头。
- **HTTP/2 与 gRPC**：支持 h2 流与 gRPC 风格接口。
- **XHTTP**：支持分片上行与下行、流式与包传输模式。
- **QUIC**：用于 Hysteria2 等 UDP 协议，支持 ECH 与连接迁移参数配置。
- **Tunnel**：在已有传输之上建立逻辑隧道，支持 Smux / Yamux 等复用方式。
- **Proxy Protocol**：支持 v1/v2，用于向下游传递真实客户端地址。
- **混淆层**：`simple_obfs`、`ssr_obfs` 等用于兼容相关协议的要求。

## 4. 多路复用与 UDP

- **Mux.Cool**：VLESS/VMess/Trojan 等协议可在一条加密连接上复用多个逻辑流。
- **XUDP**：在 Mux.Cool 会话内承载 UDP 数据报，维护每个目标地址的 NAT 映射。
- **UoT（UDP over TCP）**：将 UDP 数据封装在 TCP 流中转发。
- **原生 UDP**：Shadowsocks、SOCKS5、Hysteria2、Mieru 等协议直接承载 UDP 数据报。
- **NAT 表**：按会话维护目标地址与最后活跃时间，定时清理空闲项。

## 5. 认证流水线

单端口多用户协议（Shadowsocks、VMess AEAD、Mieru 等）在握手包不携带明文用户 ID 时，需要从候选用户中找出匹配项。认证流程按以下顺序逐层筛选：

1. 从 `ArcSwap` 快照读取当前用户表与预计算结果。
2. 通过封禁跟踪器检查源 IP 的失败计数与封禁状态。
3. 在 AEAD 验签前用只读布隆过滤器排除明显无效的握手。
4. 查询持久化的 IP-用户缓存，优先尝试对应候选用户。
5. 同一源 IP 的并发认证通过单飞机制合并，避免重复解密。
6. 全局 `TRIAL_SEMAPHORE` 限制并发试验数量，防止扫描耗尽 CPU。
7. 将全表扫描放入阻塞线程池，并在每处理一批候选后检查连接是否已关闭，提前退出。
8. 在尝试解密前按协议特征快速排除不匹配的包（如 Shadowsocks 帧头长度、Mieru 标签）。

认证成功后才创建用户会话、记录流量并进入转发阶段；失败按策略累计计数并触发封禁。

## 6. 会话生命周期

- 入站连接首先完成协议握手与认证，得到用户 ID 与目标地址。
- 通过 `Dispatcher` 选择出站并建立上游连接。
- 中继阶段按方向复制数据并统计上/下行字节数。
- 连接关闭时更新连接计数、设备 IP 记录与访问日志；异常关闭不会跳过清理。
- 用户被删除时，其会话会被主动取消并释放资源。

## 7. 相关配置

| 键 | 说明 |
| --- | --- |
| `listen` | 监听地址，`all` 表示枚举全部可用地址 |
| `tcp_timeout` / `udp_timeout` | TCP/UDP 空闲超时 |
| `auto_out_ip` | 自动探测出站地址 |
| `proxy_protocol` / `udp_proxy_protocol` / `force_proxy_protocol` | Proxy Protocol 行为 |
| `tls_*` | TLS 版本、ALPN 与密码套件 |
| `vmess_*` / `ss_*` / `ssr_*` | 协议参数 |
| `tunnel_*` | 隧道与复用参数 |
| `user_ip_limit_cidr_prefix_v4` / `v6` | 设备 IP 去重粒度 |
