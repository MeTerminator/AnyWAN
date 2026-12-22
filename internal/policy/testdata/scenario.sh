#!/bin/sh
# Disposable VM only. Compile policy.test for the guest and boot an isolated
# initramfs with anywan_disposable_test=1 and no network devices.
set -eu
grep -qw anywan_disposable_test=1 /proc/cmdline || exit 2
export ANYWAN_VM_TEST=isolated-test-guest
for ns in g n c srv; do
 ip netns add $ns
 ip -n $ns link set lo up
done
g(){ ip netns exec g "$@"; }
n(){ ip netns exec n "$@"; }
c(){ ip netns exec c "$@"; }
s(){ ip netns exec srv "$@"; }
pair(){
 ip link add tmp1 type veth peer name tmp2
 ip link set tmp1 netns $1
 ip link set tmp2 netns $4
 ip -n $1 link set tmp1 name $2
 ip -n $4 link set tmp2 name $5
 ip -n $1 link set $2 up
 ip -n $4 link set $5 up
 [ "$3" = "-" ] || ip -n $1 address add $3 dev $2
 [ "$6" = "-" ] || ip -n $4 address add $6 dev $5
}
pair g br-lan 192.168.1.1/24 c eth0 192.168.1.50/24
pair g aw1 - n aw1 -
pair g pppoe-wan 172.16.3.2/24 srv ppp 172.16.3.1/24
pair n cell0 172.16.4.2/24 srv mob 172.16.4.1/24
n ip link add wlan0 type dummy
n ip link set wlan0 up
n ip addr add 192.168.1.100/24 dev wlan0
n ip route add default via 192.168.1.1 dev wlan0
n ip route add default via 172.16.4.1 dev cell0 table 112 onlink
n iptables -P FORWARD DROP
s ip addr add 8.8.8.8/32 dev lo
s ip route add 192.168.1.0/24 via 172.16.3.2 dev ppp
g sysctl -w net.ipv4.ip_forward=1
g sysctl -w net.ipv6.conf.all.forwarding=1
g ip -6 addr add 2001:db8:1::1/64 dev br-lan nodad
c ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
c ip -6 route add default via 2001:db8:1::1
g ip -6 addr add 2001:db8:2::1/64 dev pppoe-wan nodad
s ip -6 addr add 2001:db8:2::2/64 dev ppp nodad
s ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1
g ip route add default via 172.16.3.1
g nft 'add table inet fw4'
g nft 'add chain inet fw4 forward { type filter hook forward priority 0; policy drop; }'
g nft 'add rule inet fw4 forward iifname "pppoe-wan" ct state established accept'
g nft 'add rule inet fw4 forward oifname "pppoe-wan" accept'
g nft 'add chain inet fw4 prerouting { type nat hook prerouting priority dstnat; }'
g nft 'add rule inet fw4 prerouting iifname "pppoe-wan" ip daddr 172.16.3.2 icmp type echo-request dnat ip to 192.168.1.50'
g nft 'add rule inet fw4 forward iifname "pppoe-wan" ct status dnat accept'
c ip route add default via 192.168.1.1
# Let per-link IPv6 address detection and neighbor discovery settle.
c ping6 -c 2 -W 2 2001:db8:1::1
g ping6 -c 2 -W 2 2001:db8:2::2
c ping6 -c 1 -W 1 2001:db8:2::2
c ping -c 1 -W 1 8.8.8.8
g env STEP=prepare /policy.test
n env STEP=node /policy.test &
pid=$!
trap 'touch /tmp/test_done; wait $pid' EXIT
for i in $(seq 1 20); do
 if [ -f /tmp/node_ready ]; then break; fi
 sleep .2
done
test -f /tmp/node_ready
g env STEP=activate /policy.test

g env STEP=healthy /policy.test
g ip rule

g ip neigh add 8.8.8.8 lladdr "$(n cat /sys/class/net/aw1/address)" dev aw1
n ip neigh add 192.168.1.50 lladdr "$(g cat /sys/class/net/aw1/address)" dev aw1
g ping -I 10.231.1.1 -c 1 -W 1 8.8.8.8
c ping -c 1 -W 1 8.8.8.8
if c ping6 -c 1 -W 1 2001:db8:2::2 >/dev/null; then exit 1; fi
s ping -I 8.8.8.8 -c 1 -W 1 172.16.3.2
# The fixture uses veth for the tunnel. Proxy its ARP so it behaves like
# an actual TUN device, which has no link-layer addressing.
if n ping -c 1 -W 1 10.231.1.1 >/dev/null; then exit 1; fi
n iptables -nvL ANYWAN_FWD
n iptables -t nat -nvL ANYWAN_NAT
g nft list chain inet fw4 forward | grep 'counter packets 1 .*anywan-out'
g nft list chain inet fw4 forward | grep 'counter packets 1 .*anywan-in'
g nft flush chain inet fw4 forward
g env STEP=healthy /policy.test >/dev/null && exit 1
g nft 'add rule inet fw4 forward accept' 
g env STEP=deactivate /policy.test
g env STEP=cleanup /policy.test
g nft list ruleset | grep -q anywan && exit 1
g ip rule | grep -qE '^81[01]:' && exit 1
c ping -c 1 -W 1 8.8.8.8
c ping6 -c 1 -W 1 2001:db8:2::2
touch /tmp/test_done
trap - EXIT
wait "$pid"
test "$(n cat /proc/sys/net/ipv4/conf/cell0/forwarding)" = 0
n iptables -S | grep ANYWAN && exit 1
n iptables -t nat -S | grep ANYWAN && exit 1
n ip rule | grep -qE '^81[23]:' && exit 1
echo POLICY_GATEWAY_NODE_PASS
