# BGP Multiple Labels Capability

BGP sessions where one or both peers advertise the Multiple Labels Capability
(code 8, [RFC 8277](https://datatracker.ietf.org/doc/html/rfc8277)), captured
in a lab. Each pcap is one complete TCP session, from SYN to FIN.

| Pcap | Capability | Labels per route |
|---|---|---|
| `exabgp-to-frr.pcap` | ExaBGP advertises it, FRR does not: not negotiated | 1 |
| `exabgp-to-freertr.pcap` | ExaBGP advertises a count of 3, freeRtr 16: negotiated | 1 to 3 |
| `freertr-to-exabgp.pcap` | freeRtr advertises a count of 16, ExaBGP 3: negotiated | 1 to 3 |

Files are named `<client>-to-<server>`, after the side that opens the TCP
connection. `<name>-bgp.json` is the expected output for both directions, in the
order of the capture.

## `exabgp-to-frr.pcap`

- **OPEN:** the capability has four entries, IPv4 and IPv6 with SAFI 4 (labeled
  unicast) and SAFI 128 (VPN), each with a count of 3. ExaBGP puts all of its
  capabilities in one parameter, so Route Refresh, Enhanced Route Refresh, and
  Extended Message follow it. Without honoring its length octet, they are lost
  ([RFC 5492](https://datatracker.ietf.org/doc/html/rfc5492)).
- **UPDATEs:** an End-of-RIB for each address family, then the routes below are
  announced and withdrawn. As the capability is not negotiated, each has exactly
  one label (RFC 8277 section 2.2).
- **Withdrawals:** the label field is the compatibility value `0x800000`.
- **FRR's UPDATEs:** FRR announces the routes back with itself as the next hop.
  Both speakers are on the same subnet, so the IPv6 next hops have a link-local
  address after the global one, with a length of 32, or 48 for VPN routes.
- **NOTIFICATION:** Cease, administrative shutdown.

| Route | Route distinguisher | Labels |
|---|---|---|
| `10.1.0.1/32` | | 100 |
| `2001:db8:1::1/128` | | 100 |
| `10.3.1.0/24` | `65001:1` | 100 |
| `2001:db8:3::/64` | `65001:1` | 100 |

## `exabgp-to-freertr.pcap`

The OPEN and the closing NOTIFICATION are as above, but the capability is
negotiated, so a label stack ends at the label with the S bit set (RFC 8277
section 2.3).

| Route | Route distinguisher | Labels |
|---|---|---|
| `10.1.0.1/32` | | 100 |
| `10.0.0.0/8` | | 100, 200 |
| `10.1.3.0/24` | | 100, 200, 300 |
| `2001:db8:1::1/128` | | 100, 200 |
| `10.3.1.0/24` | `65001:1` | 100, 200 |
| `2001:db8:3::1000/116` | `65001:1` | 100, 200, 300 |

- `10.0.0.0/8` is the interesting one: a decoder that ignores the capability
  reads one label, and then the valid but wrong prefix `0.12.129.10/32`.
- `2001:db8:3::1000/116` has an NLRI length of 252 bits, close to the maximum
  of 255.

## `freertr-to-exabgp.pcap`

freeRtr is a route reflector and passes the routes above on to a second ExaBGP,
so the same label stacks are written by another implementation. Differences:

- Every capability is in its own parameter, and the count is 16.
- Withdrawals carry the first label with the S bit set (`0x000641`) instead of
  `0x800000`. A receiver must ignore the value (RFC 8277 section 2.4).
- The second ExaBGP closes the session, so the NOTIFICATION comes from the server.

## Lab

```
exabgp1 (10.10.10.10, AS 65001) --> frr1     (10.10.10.11, AS 65002)
                                --> freertr1 (10.10.10.13, AS 65001) --> exabgp2 (10.10.10.12, AS 65001)
```

Arrows point from the side that opens the TCP connection. All containers are on
one bridge with `10.10.10.0/24` and `fd00:10:10:10::/64`.

| Software | Version | Multiple Labels Capability |
|---|---|---|
| ExaBGP | commit `0c8883e` of `main` | yes, `multiple-labels <count>` |
| FRR | 10.7.0 | no |
| freeRtr | `ghcr.io/rare-freertr/freertr-containerlab`, image from 2023-10-12 | yes, `multiple-labels <families>` |

`exabgp1` (the neighbor `10.10.10.13` is the same with `peer-as 65001`):

```
neighbor 10.10.10.11 {
    router-id 10.0.0.1;
    local-address 10.10.10.10;
    local-as 65001;
    peer-as 65002;
    hold-time 180;
    capability {
        route-refresh;
        multiple-labels 3;
    }
    family {
        ipv4 nlri-mpls;
        ipv6 nlri-mpls;
        ipv4 mpls-vpn;
        ipv6 mpls-vpn;
    }
    api {
        processes [ routes ];
    }
}
```

The `routes` process writes commands such as these to ExaBGP, each followed later
by the same one with `withdraw`, and finally `shutdown`:

```
neighbor 10.10.10.11 announce route 10.1.0.1/32 next-hop 10.10.10.10 label [ 100 ]
neighbor 10.10.10.13 announce route 10.0.0.0/8 next-hop 10.10.10.10 label [ 100 200 ]
neighbor 10.10.10.11 announce route 10.3.1.0/24 rd 65001:1 next-hop 10.10.10.10 label [ 100 ] extended-community [ target:65001:1 ]
```

`frr1`:

```
router bgp 65002
 bgp router-id 10.0.0.11
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 neighbor 10.10.10.10 remote-as 65001
 neighbor 10.10.10.10 passive
 address-family ipv4 labeled-unicast
  neighbor 10.10.10.10 activate
 address-family ipv6 labeled-unicast
  neighbor 10.10.10.10 activate
 address-family ipv4 vpn
  neighbor 10.10.10.10 activate
 address-family ipv6 vpn
  neighbor 10.10.10.10 activate
```

`freertr1`, with `10.10.10.13` on an interface in VRF `v1`:

```
router bgp4 1
 vrf v1
 no safe-ebgp
 address-family labeled olab vpnuni ovpnuni
 local-as 65001
 router-id 10.0.0.13
 neighbor 10.10.10.10 remote-as 65001
 neighbor 10.10.10.10 connection-mode passive
 neighbor 10.10.10.10 multiple-labels labeled olab vpnuni ovpnuni
 neighbor 10.10.10.10 route-reflector-client
 neighbor 10.10.10.10 next-hop-unchanged
 neighbor 10.10.10.12 remote-as 65001
 neighbor 10.10.10.12 connection-mode active
 neighbor 10.10.10.12 multiple-labels labeled olab vpnuni ovpnuni
 neighbor 10.10.10.12 route-reflector-client
 neighbor 10.10.10.12 next-hop-unchanged
```

`exabgp2` is configured like `exabgp1`, with `passive true`, `listen 179`, and no
routes of its own.

freeRtr has its own TCP stack, which drops the segments whose checksum was left
to be offloaded. Turn that off in every other container's network namespace with
`ethtool -K eth0 tx off`.

The same FRR exports this session over BMP in
[`bmp/multiple-labels`](../../bmp/multiple-labels/README.md).
