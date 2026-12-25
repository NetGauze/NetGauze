# BMP with the Multiple Labels Capability

`frr-to-collector.pcap` is a complete BMPv3
([RFC 7854](https://datatracker.ietf.org/doc/html/rfc7854)) session, from SYN to
FIN, exported by FRR 10.7.0 to a collector on port 1790. The monitored router has
a peer that advertises the Multiple Labels Capability (code 8,
[RFC 8277](https://datatracker.ietf.org/doc/html/rfc8277)).
`frr-to-collector-bmp.json` is the expected output.

| # | Message | Content |
|---|---|---|
| 1 | Initiation | |
| 2 | Peer Up | Loc-RIB instance peer |
| 3 | Peer Down | `10.10.10.10`, before its session is established |
| 4 | Peer Up | `10.10.10.10`, the received OPEN has the capability |
| 5 | Route Monitoring | announces `10.3.1.0/24`, RD `65001:1`, label 100 |
| 6 | Route Monitoring | announces `2001:db8:3::/64`, RD `65001:1`, label 100 |
| 7 | Route Monitoring | withdraws `10.3.1.0/24` |
| 8 | Route Monitoring | withdraws `2001:db8:3::/64` |
| 9 | Peer Down | `10.10.10.10` |

Message 4 is why this capture exists. The OPEN received from the peer has the
capability with a count of 3 for four address families, followed by other
capabilities. A decoder that does not honor the length octet of the capability
loses the whole Peer Up. FRR does not support the capability and does not have it
in the OPEN it sent, so it is not negotiated and each route has one label.

## Lab

```
exabgp1 (10.10.10.10, AS 65001) --BGP--> frr1 (10.10.10.11, AS 65002) --BMP--> collector (10.10.10.20:1790)
```

The collector only accepts the connection and discards what it reads. The BGP
session, its configuration, and the ExaBGP version are described in
[`bgp/multiple-labels`](../../bgp/multiple-labels/README.md), where it is
`exabgp-to-frr.pcap`. For BMP, start `bgpd` with `-M bmp` and add to `frr1`:

```
router bgp 65002
 bmp targets BMP1
  bmp connect 10.10.10.20 port 1790 min-retry 1000 max-retry 2000
  bmp monitor ipv4 vpn post-policy
  bmp monitor ipv6 vpn post-policy
```

Stop FRR last to close the BMP session. Wireshark does not decode port 1790 as
BMP by default: use `tshark -d tcp.port==1790,bmp -r frr-to-collector.pcap`.
