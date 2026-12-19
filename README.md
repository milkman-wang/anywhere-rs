# anywhere-rs

The Rust libraries of Anywhere for multi-platform.

| Crate | Entry point |
| --- | --- |
| `anywhere-core` | [Models, settings, protocols, DNS and routing](crates/core/src/lib.rs) |
| `anywhere-data` | [Catalog, subscriptions and updates](crates/data/src/lib.rs) |
| `anywhere-engine` | [Packet tunnel and forwarding](crates/engine/src/lib.rs) |
| `anywhere-platform` | [TUN descriptor, packet port and configuration](crates/platform/src/lib.rs) |
| `anywhere-android` | [UniFFI exports](crates/android/src/lib.rs) and [Android integration](crates/android/README.md) |
| `anywhere-bindgen` | [Kotlin binding generator](crates/bindgen/src/main.rs) |
| `anywhere-ip` | [User-space TCP/IP stack for TUN devices](crates/ip/README.md) |
| `anywhere-quic` | [Client-side QUIC stack](crates/quic/README.md) |
| `anywhere-crypto` | [BoringSSL primitives that `boring` does not expose](crates/crypto/README.md) |

All crates share the workspace version. 除 `anywhere-crypto` 的 BoringSSL 绑定和 Linux 命令入口中用于配置 TUN 的一处 ioctl 代码外，工作区禁止使用 `unsafe`。

## Build

Use Rust 1.89 or newer, CMake, a C/C++ compiler and libclang.

```sh
cargo build --locked --release -p anywhere-platform --bin anywhere-tun
cargo run --locked -p anywhere-platform --bin anywhere-tun -- --help
```

## Linux CLI

默认从标准输入接收已配置的双向 TUN 描述符，无 PI、原始 IP 包。路由器也可用 `--tun NAME` 附加现有的持久 TUN。两种模式都由启动器配置接口和路由，并负责让出站流量绕过 TUN。

下面以 Passwall 为例。先在目标网络命名空间创建接口并配置双栈地址。策略路由将待代理的 `0x50005731` 流量送入该设备，防火墙放行出站标记低 8 位为 `0xff` 的流量。这两条规则需由 Passwall 配置。

```sh
ip tuntap add dev psw-tun mode tun
ip link set dev psw-tun mtu 1500 txqueuelen 1000 up
ip addr add 172.19.0.1/30 dev psw-tun
ip -6 addr add fdfe:dcba:9876::1/126 dev psw-tun
printf '%s\n' '{"proxyMode":"strictGlobal","quicPolicy":"unblocked","blockWebRTC":false}' >settings.json

anywhere-tun --proxy node.json --settings settings.json --check &&
anywhere-tun --proxy node.json --settings settings.json --tun psw-tun --vnet-hdr \
  --fwmark 0xff --no-dns-intercept --stats-file /tmp/anywhere-stats.json
```

- 重启只需重放最后一条启动命令。接口不存在、类型不符、被占用或卸载配置失败时退出。使用 `--tun` 时程序配置 TUN 的帧格式，不创建或删除接口。使用标准输入和 `--vnet-hdr` 时，启动器须先设置 `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR`、`TUNSETVNETHDRSZ(10)` 和 `TUNSETOFFLOAD(TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)`，不启用 UDP 分段。
- `--fwmark` 接受十进制或 `0x` 十六进制 u32。请授予 `CAP_NET_ADMIN`。启动时验证权限，拨号时逐个设置，失败不发包。指定标记后，系统解析读取 `/etc/hosts` 和 `/etc/resolv.conf` 的 nameserver，使用带标记的 DNS 连接，不调用 libc NSS 或展开 search 后缀。建议节点使用完整域名或 IP。IPv6 可用裸地址、方括号地址，链路本地地址需带作用域，如 `fe80::1%eth0`。
- `--no-dns-intercept` 移除内置 DNS 服务和假 IP 映射。配合 `strictGlobal` 和支持 UDP 的代理节点，UDP 53 按原目的地址转发，包括 10.8.0.1 和 Google 双栈 DNS。节点域名解析独立于隧道内的 DNS 流量。
- `--stats-file PATH` 每 5 秒原子替换一次 JSON 文件，可用 `--stats-interval SECONDS` 指定正整数秒。目录须已存在，写失败会报错并在下次重试。`SIGUSR1` 始终打印快照，同时立即更新已指定的文件。若统计文件与任一输入配置同路径，程序会拒绝启动。
- `--check` 与启动、`SIGHUP` 共用配置加载流程。支持 `--proxy FILE` 或 `--direct`，可附加 `--settings FILE`、`--network FILE`、`--routing FILE`（ARB1/ARB2）。成功打印单行 JSON 摘要，失败写入 stderr 并以非零状态退出。它不打开 TUN、创建网络连接或验证远端凭据。`SIGUSR2` 刷新网络路径和 DNS 缓存，`SIGTERM` 或 `SIGINT` 退出。
- `--tun-writers 0` 使用同一任务读写，`1` 至 `4` 指定独立写任务数，所有任务共享同一个描述符。默认按可用 CPU 数选择，单核为 0，双核启用 `--vnet-hdr` 时为 2、原始 IP 模式为 1，三核及以上为 2。用 `SIGUSR1` 查看发送缓冲占用、输出积压、阻塞和丢包计数。`tcpWriters` 按写任务累计成功提交的 TCP 卸载帧数、载荷切片数和载荷字节数（含重传）。取两次快照的增量，用 `bytes / frames` 看实际平均载荷，用 `chunks / frames` 看合并效果。
- Linux 直连 QUIC（含 HY2、Nowhere、XHTTP-h3）默认使用未连接的 UDP socket，按对端地址和端口过滤收包，避免 RFS 将收包软中断持续引到读线程所在核。RPS 仍可能选中同一核。用环境变量 `ANYWHERE_QUIC_CONNECTED=1` 启动可恢复连接模式。通过 `SIGUSR1` 查看 `quic[].udp.connected`、`sourceMismatchDrops`（用户态错源丢弃）和 `drops`（内核丢弃）。迁移探测期间另见 `candidateUdp`。普通 UDP 转发和经其他代理承载的 QUIC 不切换模式。

### Linux QUIC 与 HY2 调优

启动前设置以下环境变量，修改后重启进程。无需修改节点 JSON。

- 直连 QUIC 默认尝试 UDP GRO 和 GSO。设 `ANYWHERE_QUIC_GRO=0` 或 `ANYWHERE_QUIC_GSO=0` 可分别关闭。内核不支持时保留普通 UDP 路径。这里的卸载发生在外层 UDP socket，与 TUN 的 `--vnet-hdr` 独立。
- `ANYWHERE_HY2_CONNECTIONS=1` 至 `8` 指定每条 HY2 路由的连接上限。默认多核 BBR 为 2，单核或 Brutal 为 1。并发时按需建连，单条 TCP 流或 UDP 关联始终使用同一条连接。Brutal 上下行声明值均除以配置上限，空闲连接的份额不会转给其他连接。
- Linux HY2 默认从每流 1 MiB、每连接 1.5 MiB 的接收窗口起步，按消费速度和 RTT 增长到最多 12 和 24 MiB，每流发送缓冲上限为 4 MiB。窗口是流控额度，内存按需分配。可用 `SIGUSR1` 查看 `quic[].largestStreamWindow` 和 `receiveWindow`（字节）。
- 对照测试时，取消设置 `ANYWHERE_HY2_BUFFERS` 使用默认值。设为 `small` 恢复第七轮的小窗口，初值相同，每流和每连接接收上限分别为 2 和 3 MiB，每流发送上限为 2 MiB。设为 `legacy` 恢复第六轮参数，BBR 每流接收从 2 增至 4 MiB、每连接固定 8 MiB，Brutal 分别固定为 2 和 4 MiB，两者每流发送上限均为 4 MiB。
- 用 `SIGUSR1` 查看 `hy2Connections`，按 `quic[].hy2PoolId` 分组，对比每个 `id` 的 `packetsReceived` 和 `packetsSent` 增量。`udp.groEnabled` 表示内核接受了设置。同一 socket 上的 `ΔrecvSegments / ΔrecvMessages` 大于 1 才表示采样期间确实有合并，`ΔgsoSegments` 表示通过 GSO 发出的原始数据报数。

On Windows there is no TUN descriptor. The host app implements [`PacketPort`](crates/platform/src/port.rs) for a Wintun session and starts the tunnel with `TunDevice::start_port`. The device calls `receive` on its own thread: it blocks until packets arrive and returns how many it delivered, or `Ok(0)` once the port is closed. `close` must wake a blocked `receive`. `try_send` never blocks and returns `WouldBlock` while the send ring is full. The device closes the port when it stops or adopts another one, and `wait` returns only after the device has released the port.

The platform's `protect` hook receives a borrowed socket, through `rustix::fd`, to pin outbound sockets to the physical interface; sockets to loopback addresses are never protected. New files inherit the ACL of their directory, so keep the data directory private to the user. UDP flows do not share a source port across peers, because Winsock has no `SO_REUSEPORT`. Build the library crates on Windows with `-p`, because `anywhere-android` and the `anywhere-tun` command are Unix-only.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## License

GPL-3.0-only. See [LICENSE](LICENSE).
