#!/bin/bash
# 検証用ネットワーク: LAN --- [VPN サーバー] --- WAN --- c3 / NAT ルーター --- c1, c2
set -e
for n in lan nat c1 c2 c3; do ip netns add $n; ip -n $n link set lo up; done
ip link add wan0 type bridge; ip addr add 203.0.113.1/24 dev wan0; ip link set wan0 up
join() { ip link add $1 type veth peer name eth0 netns $2; ip link set $1 master $3 up; ip -n $2 link set eth0 up; }
join vnat nat wan0; join vc3 c3 wan0
ip -n nat addr add 203.0.113.2/24 dev eth0; ip -n c3 addr add 203.0.113.3/24 dev eth0
ip -n nat link add br0 type bridge; ip -n nat addr add 10.0.0.1/24 dev br0; ip -n nat link set br0 up
for i in 1 2; do
  ip link add p$i netns nat type veth peer name eth0 netns c$i
  ip -n nat link set p$i master br0 up; ip -n c$i link set eth0 up
  ip -n c$i addr add 10.0.0.1$i/24 dev eth0; ip -n c$i route add 203.0.113.1 via 10.0.0.1
done
# インターネット上のサーバー役。VPN サーバーの通常の経路には載せず、既定の経路の先にあるように見せる
ip -n nat addr add 198.51.100.10/32 dev lo; ip route replace 198.51.100.10 via 203.0.113.2 table 99; ip rule del to 198.51.100.10 2>/dev/null || true; ip rule add to 198.51.100.10 lookup 99
ip netns exec nat sysctl -qw net.ipv4.ip_forward=1
ip netns exec nat nft 'table ip n { chain p { type nat hook postrouting priority 100; oifname "eth0" masquerade; }; }'
ip link add lan0 type veth peer name eth0 netns lan; ip addr add 192.168.50.1/24 dev lan0; ip link set lan0 up
ip -n lan link set eth0 up; ip -n lan addr add 192.168.50.10/24 dev eth0; ip -n lan addr add 192.168.50.66/24 dev eth0
