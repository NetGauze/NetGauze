# BGP-LS

BGP-LS sessions ([RFC 9552](https://datatracker.ietf.org/doc/html/rfc9552)),
captured in a lab with FRR 10.7.1. Each pcap is one complete TCP session, from
SYN to FIN. Files are named `<client>-to-<server>`, after the side that opens the
TCP connection. `<name>-bgp.json` is the expected output for both directions.

| Pcap | Next hop | Routes |
|---|---|---|
| `frr-to-frr-ipv4.pcap` | 4 octets | 18 from IS-IS |
| `frr-to-frr-ipv6.pcap` | 16 octets | 18 from IS-IS |
| `speaker-to-frr-ipv6.pcap` | 32 octets, global and link-local | 1 node |

## `frr-to-frr-ipv4.pcap` and `frr-to-frr-ipv6.pcap`

`r1` announces two nodes, four links, ten prefixes, and two SRv6 SIDs
([RFC 9514](https://datatracker.ietf.org/doc/html/rfc9514)), and withdraws two of
the links when `r2` leaves. NetGauze doesn't decode the SRv6 SIDs and SRv6 TLVs
yet, so they are `Unknown` in the output.

## `speaker-to-frr-ipv6.pcap`

FRR didn't use a next hop of 32 octets for its own BGP-LS routes, so this route
is sent by a script. FRR accepts it, and shows the link-local address as the next
hop.

## Lab

```
r2 (.12) --IS-IS-- r1 (.11) --> rr1 (.21) <-- speaker (.31)
                            --> rr2 (.22)
```

Arrows point from the side that opens the TCP connection. All nodes are in AS
65001 and on one bridge with `10.11.11.0/24` and `fd00:11:11:11::/64`. `r1` peers
with `rr1` over IPv6 and with `rr2` over IPv4. `r1`, with `r2` having the same
IS-IS and SRv6 configuration except for `distribute link-state`:

```
interface eth0
 ip router isis 1
 ipv6 router isis 1
 link-params
 exit-link-params
 isis circuit-type level-2-only
 isis network point-to-point
!
segment-routing
 srv6
  locators
   locator MAIN
    prefix fcbb:bbbb:1::/48
    format usid-f3216
!
router isis 1
 net 49.0001.0000.0000.0001.00
 is-type level-2-only
 topology ipv6-unicast
 distribute link-state
 segment-routing srv6
  locator MAIN
!
router bgp 65001
 neighbor fd00:11:11:11::21 remote-as 65001
 neighbor 10.11.11.22 remote-as 65001
 neighbor 10.11.11.22 advertisement-interval 1
 address-family link-state
  neighbor fd00:11:11:11::21 activate
  neighbor 10.11.11.22 activate
```

With the same settings for both peers, FRR sent the IPv4 next hop to the IPv6
peer as well. The different `advertisement-interval` keeps them apart.
