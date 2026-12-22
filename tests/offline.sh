#!/bin/sh
# For a throwaway QEMU RAM guest only (no NIC, alpine virt). DO NOT run on a router.
set -eu
[ "${ANYWAN_VM:-}" = isolated ] && [ -e /anywan ] || exit 78
modprobe bridge
for ns in g n n2 c srv; do
 ip netns add $ns
 ip -n $ns link set lo up
done
g(){ ip netns exec g "$@"; }
n(){ ip netns exec n "$@"; }
c(){ ip netns exec c "$@"; }
s(){ ip netns exec srv "$@"; }
pair(){
 ip link add tmp1 type veth peer name tmp2
 ip link set tmp1 netns "$1"
 ip link set tmp2 netns "$4"
 ip -n "$1" link set tmp1 name "$2"
 ip -n "$4" link set tmp2 name "$5"
 ip -n "$1" link set "$2" up
 ip -n "$4" link set "$5" up
 [ "$3" = "-" ] || ip -n "$1" address add "$3" dev "$2"
 [ "$6" = "-" ] || ip -n "$4" address add "$6" dev "$5"
}
pair g lan1 - c eth0 192.168.1.3/24
pair g lan2 - n wlan0 192.168.1.100/24
g ip link add br-lan type bridge
g ip link set lan1 master br-lan
g ip link set lan2 master br-lan
g ip link set br-lan up
g ip addr add 192.168.1.1/24 dev br-lan
pair g lan3 - n2 wlan0 192.168.1.101/24
g ip link set lan3 master br-lan
pair n2 cell0 172.16.5.2/24 srv mobile2 172.16.5.1/24
ip -n n2 route add default via 192.168.1.1 dev wlan0
ip -n n2 route add default via 172.16.5.1 dev cell0 table 113 onlink
pair g pppoe-wan 172.16.3.2/24 srv ppp 172.16.3.1/24
pair n cell0 172.16.4.2/24 srv mob 172.16.4.1/24
n ip route add default via 192.168.1.1 dev wlan0
n ip route add default via 172.16.4.1 dev cell0 table 112 onlink
n iptables -P FORWARD DROP
s ip addr add 203.0.113.6/32 dev lo
s ip route add 192.168.1.0/24 via 172.16.3.2 dev ppp
s env ANYWAN_VM=isolated /echoip &
g sysctl -w net.ipv4.ip_forward=1
g ip route add default via 172.16.3.1
g nft 'add table inet fw4'
g nft 'add chain inet fw4 forward { type filter hook forward priority 0; policy drop; }'
g nft 'add rule inet fw4 forward iifname "pppoe-wan" ct state established accept'
g nft 'add rule inet fw4 forward oifname "pppoe-wan" accept'
c ip route add default via 192.168.1.1
c ping -c 1 -W 1 203.0.113.6
ip netns exec g /anywan gateway &
gp=$!
sleep 1
admin(){ /anywan admin "$1"; }
client(){ c wget -T 4 -qO- http://203.0.113.6:8080/cgi-bin/ip; }
admin status
[ "$(client)" = 192.168.1.3 ]
code=$(admin pair | jq -er .credential)
printf '{"name":"备用手机","lan":"wlan0","uplink":"cell0","gateway":"192.168.1.1","credential":"%s"}' "$code" > /node.json
ip netns exec n /anywan node -config /node.json &
np=$!
for i in $(seq 1 20); do
 sleep 1
 if admin status | jq -e '.nodes[0].online' >/dev/null;then break;fi
done
admin status
g ip rule
n ip rule
n iptables -nvL
g ip -s link show aw1
n ip -s link show awNode
id=$(admin status | jq -er '.nodes[0] | select(.online==true and .name=="备用手机")|.id')
[ "$(admin status|jq -r .active)" = wan ]
[ "$(client)" = 192.168.1.3 ]
switch(){ echo "{\"id\":\"$1\"}" | admin switch | tee /last | jq -e --arg id "$1" '.active==$id'; }
switch "$id" || { cat /last;exit 1; }
c ping -c 2 -W 2 203.0.113.6
via=$(client)
echo NODE_SOURCE=$via
[ "$via" = 172.16.4.2 ]
fixed=$(c env http_proxy=http://192.168.1.1:1080 wget -T 4 -qO- http://203.0.113.6:8080/cgi-bin/ip)
echo PROXY_SOURCE=$fixed
[ "$fixed" = 172.16.3.2 ]
udp=$(c env ANYWAN_VM=isolated /echoip udp)
echo UDP_SOURCE=$udp
[ "$udp" = 172.16.4.2 ]
upload=$(c env ANYWAN_VM=isolated /echoip upload)
echo CONNECT_UPLOAD=$upload
[ "$upload" = 172.16.3.2/1048576 ]
# Removing WAN must cause a proxy error even though the node still works.
g ip link set pppoe-wan down
g cat /proc/sys/net/ipv4/conf/all/rp_filter
g cat /proc/sys/net/ipv4/conf/aw1/rp_filter
failure=$(c env ANYWAN_VM=isolated /echoip fail)
echo WAN_DOWN_HTTP_STATUS=$failure
[ "$failure" = 502 ]
[ "$(client)" = 172.16.4.2 ]
g ip link set pppoe-wan up
g ip route replace default via 172.16.3.1
g nft list chain inet fw4 forward
n iptables -nvL ANYWAN_FWD
# An additional interface must not be selected on registration.
code2=$(admin pair | jq -er .credential)
printf '{"name":"Linux 节点","lan":"wlan0","uplink":"cell0","gateway":"192.168.1.1","credential":"%s"}' "$code2" > /node2.json
ip netns exec n2 /anywan node -config /node2.json &
np2=$!
for i in $(seq 1 20); do
 sleep 1
 if admin status | jq -e '.nodes[]|select(.name=="Linux 节点" and .online)' >/dev/null;then break;fi
done
admin status
id2=$(admin status | jq -er '.nodes[]|select(.name=="Linux 节点" and .online)|.id')
[ "$(admin status|jq -r .active)" = "$id" ]
[ "$(client)" = 172.16.4.2 ]
switch "$id2"
second=$(client)
echo SECOND_NODE_SOURCE=$second
[ "$second" = 172.16.5.2 ]
echo "{\"id\":\"$id2\"}" | admin revoke | jq -e '.active=="wan" and (.nodes|length)==1'
[ "$(client)" = 192.168.1.3 ]
wait "$np2" || :
switch "$id"
switch wan
[ "$(client)" = 192.168.1.3 ]
switch "$id"
[ "$(client)" = 172.16.4.2 ]
kill -9 "$np"
sleep 21
admin status
[ "$(admin status | jq -r .active)" = wan ]
[ "$(client)" = 192.168.1.3 ]
echo "{\"id\":\"$id\"}" | admin revoke | jq -e '.nodes==[]'
kill "$gp"
wait "$gp"
echo E2E_PASS
