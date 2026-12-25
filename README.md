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

All crates share the workspace version. Unsafe code is confined to the BoringSSL bindings in `anywhere-crypto` and the Linux CLI's TUN configuration ioctls.

## Build

Use Rust 1.89 or newer, CMake, a C/C++ compiler and libclang.

```sh
cargo build --locked --release -p anywhere-platform --bin anywhere-tun
cargo run --locked -p anywhere-platform --bin anywhere-tun -- --help
```

## Socket listeners

Run a local SOCKS5 proxy on Unix without a TUN device. A bare port binds to 127.0.0.1. Use brackets for IPv6 literals.

```sh
anywhere-tun --direct --socks 1080
# Or require RFC 1929 authentication and use a proxy node
anywhere-tun --proxy node.json --socks 127.0.0.1:1080 --socks-auth 'user:pass'
```

CONNECT and UDP ASSOCIATE preserve domain names for routing and for proxies that resolve names remotely. A direct route or an IP fallback rule may perform a local lookup. Each UDP association uses its own port, accepts the TCP peer's IP and the requested or first valid source port, and ends when the control connection closes. Fragmented SOCKS datagrams and BIND are unsupported. Passwords are visible in process arguments and travel in cleartext. Keep this listener on a trusted network.

Accept Shadowsocks 2022 clients over TCP and UDP with `--ss-server FILE`. It combines with every other listener and uses the configured route, or connects directly with `--direct`:

```json
{
  "listen": "[::]:23333",
  "method": "2022-blake3-aes-128-gcm",
  "password": "<openssl rand -base64 16>",
  "users": [{"name": "phone", "password": "<openssl rand -base64 16>"}],
  "tcp": true,
  "udp": true
}
```

`users`, `tcp` and `udp` are optional. With users, a client's password is `server password:user password`, and the method must be an AES one. The other methods, `2022-blake3-aes-256-gcm` and `2022-blake3-chacha20-poly1305`, need 32-byte keys. The clocks of both sides may differ by 30 seconds at most. The file is read once at startup, and `--check` validates it.

Accept Trojan, VLESS or AnyTLS clients over TLS 1.3 or REALITY with `--server FILE`. It combines with the other listeners in the same way:

```json
{
  "protocol": "vless",
  "listen": "[::]:443",
  "users": [{"name": "phone", "uuid": "<uuidgen>", "flow": "xtls-rprx-vision"}],
  "certificate": "/etc/ssl/fullchain.crt",
  "key": "/etc/ssl/private.key",
  "alpn": ["h2", "http/1.1"]
}
```

`protocol` is `trojan`, `vless` or `anytls`. Trojan and AnyTLS users have a `password` instead of `uuid` and `flow`. `name`, `flow` and `alpn` are optional, and a VLESS user with a flow must use it for TCP. All three carry UDP: VLESS as XUDP or plain packets, and AnyTLS as UDP over TCP. VLESS also accepts Mux.Cool. A renewed certificate is picked up within ten minutes, and other changes need a restart. A client with wrong credentials is disconnected. There is no fallback to a web server and no transport other than raw TCP.

For REALITY, replace `certificate`, `key` and `alpn` with:

```json
"reality": {
  "target": "www.example.com:443",
  "server_names": ["www.example.com"],
  "private_key": "<xray x25519>",
  "short_ids": ["<openssl rand -hex 8>"]
}
```

`target` must speak TLS 1.3 and have a certificate for every name. Each connection also opens one to it. Clients need the public key, one of the names and a short ID, which `""` makes optional. Everyone else is connected to the target and sees its certificate. The server answers clients itself, with records as long as those of the target. It connects to the target for each name at startup and once a day to learn which records follow a handshake. It accepts clients with and without X25519MLKEM768. ML-DSA-65, the PROXY protocol, limits on the client's version or clock, and rate limits for other visitors are not supported.

With `"protocol": "hysteria2"` the same option accepts Hysteria 2 clients over UDP:

```json
{
  "protocol": "hysteria2",
  "listen": "[::]:443",
  "users": [{"name": "phone", "password": "<openssl rand -base64 16>"}],
  "certificate": "/etc/ssl/fullchain.crt",
  "key": "/etc/ssl/private.key",
  "up_mbps": 500,
  "down_mbps": 500,
  "obfuscation": {"type": "salamander", "password": "<openssl rand -base64 16>"}
}
```

The client sends the password alone. `up_mbps` and `down_mbps` are the server's own limits, unlimited by default. A client that states its bandwidth is sent the lower of both with Brutal, and others get BBR, as does everyone with `"ignore_client_bandwidth": true`. `obfuscation` is `salamander` or `gecko`. Anyone without a valid password sees an HTTP/3 server that answers 404. Each UDP session relays per destination. Port hopping works with a firewall redirect, and there is no masquerade.

On Linux, `--tproxy PORT` binds transparent TCP and UDP sockets on `[::]` for both families. Specify `--tproxy 0.0.0.0:12345` for IPv4 only. Grant `CAP_NET_ADMIN` and allow binding privileged ports for UDP replies when required. The listener reads the original destination and sends replies from that address and port. Each flow retains its reply socket until it expires or closes.

```sh
printf '%s\n' '{"proxyMode":"strictGlobal","quicPolicy":"unblocked","blockWebRTC":false}' >settings.json
anywhere-tun --proxy node.json --settings settings.json --tproxy 12345 --socks 1080 \
  --fwmark 0xff --no-dns-intercept --stats-file /tmp/anywhere-stats.json
```

With listeners, add `--tun NAME` or `--stdin-tun` to include TUN. With neither listener nor a named device, stdin must be a configured TUN descriptor. Socket listeners forward DNS as ordinary traffic. Only TUN uses built-in DNS interception and synthetic address mapping, disabled by `--no-dns-intercept`. All inputs share routing, outbound sessions, limits and traffic counters.

### Linux policy routing

This example intercepts forwarded LAN traffic arriving on `br-lan`. Choose unused marks, priorities and a routing table. Load the kernel's nftables TPROXY support, start the listeners first and allow marked packets through the input firewall. Adapt exclusions for local networks and services. If Passwall manages interception, configure the equivalent rules there and avoid installing a second set.

```sh
for family in -4 -6; do
    ip "$family" route add local default dev lo table 100
    ip "$family" rule add priority 100 fwmark 0x1/0xffffffff lookup 100
done
nft -f - <<'NFT'
table inet anywhere {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname != "br-lan" return
        meta mark & 0xff == 0xff return
        fib daddr type { local, broadcast, multicast } return
        ip daddr { 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } return
        ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } return
        meta l4proto tcp counter tproxy to :12345 meta mark set 0x1 accept
        meta l4proto udp counter tproxy to :12345 meta mark set 0x1 accept
    }
}
NFT
```

Keep mark 0x1 through routing and exempt outbound mark 0xff from other capture rules. This example leaves router-originated traffic alone. Remove the example with `nft delete table inet anywhere`, then use `ip -4` and `ip -6` to delete the matching rule and local route.

Direct TCP and raw TCP directions of VLESS Vision use nonblocking pipes and `splice` where available on Linux. The relay drains any buffered prefix first and falls back to buffered copies on unsupported systems. Compare deltas of `splicedBytes` with `uploadedBytes` and `downloadedBytes` in an isolated transfer. The splice counter includes both directions. Framed traffic and TUN packets never contribute to it.

### Ordered rules

`--rules FILE` replaces `--routing` with an ordered list and any number of nodes. The first rule whose conditions all hold picks the outbound. Unmatched flows use the node from `--proxy`, or go direct with `--direct`. `--check` validates the file and SIGHUP reloads it.

```json
{
  "geosite": "/usr/share/v2ray/geosite.dat",
  "geoip": "/usr/share/v2ray/geoip.dat",
  "domainStrategy": "IPIfNonMatch",
  "outbounds": { "video": { "serverAddress": "...", "serverPort": 443, "outbound": {} } },
  "rules": [
    { "name": "bt", "protocol": ["bittorrent"], "outbound": "direct" },
    { "name": "tv", "source": ["192.168.1.50"], "network": "tcp", "port": "80,443", "outbound": "video" },
    { "name": "streaming", "domain": ["geosite:netflix", "domain:example.com"], "outbound": "video" },
    { "name": "lan", "inbound": ["tproxy"], "ip": ["geoip:private"], "outbound": "direct" }
  ]
}
```

- `outbound`: `direct`, `block`, `default` or a key of `outbounds`, whose values have the format of `--proxy`.
- `domain`: `full:`, `domain:` (with subdomains), `regexp:`, `geosite:name` or `geosite:name@attribute`. A bare word matches any part of the name.
- `ip` and `source`: addresses, prefixes, `first-last` ranges, `geoip:name` or `geoip:!name`. With both `domain` and `ip`, either may match.
- `inbound`: `tproxy` (also TUN), `socks` or `server`. `protocol`: `http`, `tls`, `quic` or `bittorrent`.
- `domainStrategy`: `AsIs` never resolves names for `ip` rules, `IPIfNonMatch` does so when nothing else matched and `IPOnDemand` does so first. The node always receives the original name or address.

Unknown fields, outbounds and categories are errors.

On a Linux test host, run the regular tests with `cargo test -p anywhere-platform`. Run [the privileged TPROXY test](crates/platform/tests/tproxy.sh) as root with the path to the `anywhere-tun` **test executable** as its argument. It needs unshare, ip and nft and creates a temporary network namespace.

## Linux TUN and configuration

By default the [command](crates/platform/src/bin/anywhere-tun/unix.rs) reads raw IP packets from a bidirectional TUN descriptor on standard input, without PI or virtio headers. Use `--tun NAME` to attach a persistent TUN across restarts. The host owns the interface and routes.

For example, configure Passwall to route packets marked `0x50005731` to this device and exempt outbound marks ending in `0xff`. Run the following in the target network namespace.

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

Restart with the same command. A missing, busy or incompatible interface or a failed offload request stops startup. With `--tun` the command configures the frame format. With stdin and `--vnet-hdr` the host must set `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR`, `TUNSETVNETHDRSZ(10)` and `TUNSETOFFLOAD(TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)`. Leave UDP segmentation off.

- `--fwmark` accepts decimal or hexadecimal (`0x`) u32 values. Grant `CAP_NET_ADMIN`. The command checks permission at startup and fails a dial if marking fails. With a mark, system resolution uses /etc/hosts and marked queries to nameservers in /etc/resolv.conf, without NSS or search suffixes. Use fully qualified names or IP literals. IPv6 literals may be bracketed. Include the interface for link-local addresses such as `fe80::1%eth0`.
- `--no-dns-intercept` removes the TUN DNS service and synthetic address mapping. With `strictGlobal` and a UDP-capable proxy, UDP port 53 retains its destination, including 10.8.0.1 and Google DNS. Proxy hostname resolution is independent.
- `--stats-file PATH` atomically replaces a JSON snapshot every five seconds. Set a positive `--stats-interval SECONDS` to change the interval. Use an existing directory and a path distinct from configuration files. Write failures are logged and retried at the next interval. SIGUSR1 prints and publishes immediately.
- `--log-level LEVEL` sets what goes to standard error: `error`, `warn` (the default), `info` or `off`. Each entry is one line with its cause and the steps that led to it. Every minute prints up to three entries for the same cause and 60 in all, then counts the rest. Times use the fixed offset in `TZ` or `/etc/TZ`, or UTC with a `Z`.
- `--check` uses the same loader as startup and SIGHUP. Choose `--direct` or `--proxy FILE`, optionally adding `--settings FILE`, `--network FILE` and `--routing FILE` (ARB1 or ARB2). It prints a JSON summary on success or exits nonzero with a diagnostic. It opens no devices or sockets and cannot verify remote credentials. SIGUSR2 refreshes paths and DNS caches. SIGTERM or SIGINT stops the command.
- `--tun-writers 0` shares one task for reads and writes. Values 1 through 4 create separate writers on the same descriptor. The default is 0 on one CPU, 1 on two CPUs without offload and 2 otherwise. SIGUSR1 shows buffered bytes, backlog, stalls and drops. Each tcpWriters entry counts submitted TCP offload frames, payload chunks and bytes including retransmissions. Divide byte and chunk deltas by the frame delta to measure payload size and coalescing.

### Linux QUIC and Hysteria 2

Set these environment variables before startup. No node configuration changes are needed.

- Direct QUIC (including Hysteria 2, Nowhere and XHTTP-h3) uses unconnected UDP sockets and filters by peer address and port. This avoids steering all receive work to the reader CPU through RFS. RPS can still select that CPU. Set `ANYWHERE_QUIC_CONNECTED=1` for connected sockets. Inspect `quic[].udp.connected`, `sourceMismatchDrops`, kernel `drops` and migration `candidateUdp` with SIGUSR1. Ordinary UDP relays and tunneled QUIC are unaffected.
- Direct QUIC tries UDP GRO and GSO independently of TUN offload and falls back on unsupported kernels. Disable either with `ANYWHERE_QUIC_GRO=0` or `ANYWHERE_QUIC_GSO=0`.
- `ANYWHERE_HY2_CONNECTIONS` limits connections per route to 1–8. Defaults are 2 for multicore BBR and 1 for single-core or Brutal. Connections open on demand. A stream or association stays on one connection. Brutal divides both advertised rates by the limit without redistributing idle shares.
- Receive windows grow from 1 MiB per stream and 1.5 MiB per connection to 12 and 24 MiB based on consumption and RTT. Send buffers are capped at 4 MiB per stream. Credit is allocated on demand. Sample `quic[].largestStreamWindow` and `receiveWindow` in bytes.
- Leave `ANYWHERE_HY2_BUFFERS` unset for defaults. For comparisons, `small` keeps the initial windows and caps receive credit at 2 and 3 MiB and sends at 2 MiB. With `legacy`, BBR grows from 2 to 4 MiB per stream with a fixed 8 MiB connection window. Brutal uses fixed 2 and 4 MiB windows. Both cap sends at 4 MiB.
- Check `hy2Connections` and compare `packetsReceived` and `packetsSent` deltas per connection ID grouped by `hy2PoolId`. `udp.groEnabled` indicates kernel support. A ratio of received segments to messages above one on the same socket confirms coalescing. `gsoSegments` counts original datagrams sent with GSO.

## Windows

On Windows there is no TUN descriptor. The host app implements [`PacketPort`](crates/platform/src/port.rs) for a Wintun session and starts the tunnel with `TunDevice::start_port`. The device calls `receive` on its own thread: it blocks until packets arrive and returns how many it delivered, or `Ok(0)` once the port is closed. `close` must wake a blocked `receive`. `try_send` never blocks and returns `WouldBlock` while the send ring is full. The device closes the port when it stops or adopts another one, and `wait` returns only after the device has released the port.

The platform's `protect` hook receives a borrowed socket, through `rustix::fd`, to pin outbound sockets to the physical interface. Windows skips protection for loopback addresses. New files inherit the ACL of their directory, so keep the data directory private to the user. UDP flows do not share a source port across peers, because Winsock has no `SO_REUSEPORT`. Build the library crates on Windows with `-p`, because `anywhere-android` and the `anywhere-tun` command are Unix-only.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## License

GPL-3.0-only. See [LICENSE](LICENSE).
