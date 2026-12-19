#!/bin/sh
# Run as root. All routes and rules disappear when the network namespace exits.
set -eu
exec unshare --net sh -eu -s -- "${1:-./anywhere-tun-tests}" <<'NETNS'
ip link set lo up
for family in -4 -6; do
    ip "$family" rule add priority 100 fwmark 0x1 lookup 100
    ip "$family" route add local default dev lo table 100
done
nft -f - <<'NFT'
table inet anywhere_test {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname "lo" meta l4proto { tcp, udp } th dport 25381 counter tproxy to :25380 meta mark set 0x1 accept
    }
}
NFT
"$1" --ignored --exact unix::inbound_tests::linux::nft_tproxy_tcp_udp_dual_stack --nocapture
nft list table inet anywhere_test
NETNS
