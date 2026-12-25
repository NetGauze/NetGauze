# BGP Multiple Labels Capability

BGP sessions where one or both peers advertise the Multiple Labels Capability
(code 8, [RFC 8277](https://datatracker.ietf.org/doc/html/rfc8277)), captured
in a lab. Each pcap is one complete TCP session, from SYN to FIN.

| Pcap | Capability | Labels per route |
|---|---|---|
| `exabgp-to-frr.pcap` | ExaBGP advertises it, FRR does not: not negotiated | 1 |

The pcaps have both directions, but the tests decode only the one towards port
179. Files are named `<decoded speaker>-to-<peer>`, and `<name>-bgp.json` is the
expected output for that direction.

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
- **NOTIFICATION:** Cease, administrative shutdown.

| Route | Route distinguisher | Labels |
|---|---|---|
| `10.1.0.1/32` | | 100 |
| `2001:db8:1::1/128` | | 100 |
| `10.3.1.0/24` | `65001:1` | 100 |
| `2001:db8:3::/64` | `65001:1` | 100 |

## Lab

```
exabgp1 (10.10.10.10, AS 65001) --> frr1 (10.10.10.11, AS 65002)
```

Arrows point from the side that opens the TCP connection. All containers are on
one bridge with `10.10.10.0/24` and `fd00:10:10:10::/64`.

| Software | Version | Multiple Labels Capability |
|---|---|---|
| ExaBGP | commit `0c8883e` of `main` | yes, `multiple-labels <count>` |
| FRR | 10.7.0 | no |

`exabgp1`:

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

The same FRR exports this session over BMP in
[`bmp/multiple-labels`](../../bmp/multiple-labels/README.md).
