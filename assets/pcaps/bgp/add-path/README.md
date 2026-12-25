# ADD-PATH

BGP sessions with additional paths
([RFC 7911](https://datatracker.ietf.org/doc/html/rfc7911)), captured in a lab
with FRR 10.7.1 and GoBGP 4.7.0. Each pcap is one complete TCP session, from SYN
to FIN. Files are named `<client>-to-<server>`, after the side that opens the TCP
connection. `<name>-bgp.json` is the expected output for both directions.

| Pcap | Client announces | Server announces | Path Identifiers |
|---|---|---|---|
| `frr-to-frr.pcap` | send and receive | receive | only from the client |
| `gobgp-to-frr.pcap` | receive | send and receive | only from the server |

A Path Identifier is used only if its sender announces that it can send multiple
paths, and the receiver that it can receive them. So in `frr-to-frr.pcap`, the
routes of `r1` have one, and the routes of `r2` don't.

In both sessions `r1` announces two paths for `10.1.0.0/24` and
`2001:db8:1::/64`, with the Path Identifiers 2 and 3, and then withdraws the
second one.

## Lab

```
s1 (.11, AS 65011) --> r1 (.21, AS 65001) --> r2 (.22, AS 65001)
s2 (.12, AS 65012) -->                    <-- g1 (.23, AS 65001, GoBGP)
```

Arrows point from the side that opens the TCP connection. All nodes are on one
bridge with `10.12.12.0/24` and `fd00:12:12:12::/64`. `s1` and `s2` announce the
same prefixes. FRR announces that it can receive multiple paths by default, and
`r1` sends them with:

```
router bgp 65001
 address-family ipv4 unicast
  neighbor 10.12.12.22 addpath-tx-all-paths
  neighbor 10.12.12.23 addpath-tx-all-paths
```

The same is configured for IPv6 unicast. `g1` receives them with:

```
[neighbors.afi-safis.add-paths.config]
  receive = true
```
