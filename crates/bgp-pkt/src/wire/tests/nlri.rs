// Copyright (C) 2022-present The NetGauze Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::nlri::*;
use crate::wire::deserializer::nlri::*;
use crate::wire::serializer::nlri::*;
use ipnet::{Ipv4Net, Ipv6Net};
use netgauze_parse_utils::test_helpers::{
    test_parse_error_bytes_reader, test_parsed_completely_bytes_reader,
    test_parsed_completely_with_one_input_bytes_reader,
    test_parsed_completely_with_three_inputs_bytes_reader, test_write,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[test]
fn test_ipv6_unicast() -> Result<(), Ipv6UnicastWritingError> {
    let good_wire = [0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00];
    let bad_multicast_wire = [0x40, 0xff, 0x00, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00];

    let unicast_net = Ipv6Net::from_str("2001:db8:2::/64").unwrap();
    let multicast_net = Ipv6Net::from_str("ff00:db8:2::/64").unwrap();
    let good = Ipv6Unicast::from_net(unicast_net).unwrap();
    let bad_multicast = Ipv6UnicastParsingError::InvalidUnicastNetwork {
        offset: 0,
        network: multicast_net,
    };

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<Ipv6Unicast, Ipv6UnicastParsingError>(
        &bad_multicast_wire,
        &bad_multicast,
    );
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ipv6_multicast() -> Result<(), Ipv6MulticastWritingError> {
    let good_wire = [0x40, 0xff, 0x00, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00];
    let bad_unicast_wire = [0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00];

    let unicast_net = Ipv6Net::from_str("2001:db8:2::/64").unwrap();
    let multicast_net = Ipv6Net::from_str("ff00:db8:2::/64").unwrap();
    let good = Ipv6Multicast::from_net(multicast_net).unwrap();
    let bad_unicast = Ipv6MulticastParsingError::InvalidMulticastNetwork {
        offset: 0,
        network: unicast_net,
    };

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<Ipv6Multicast, Ipv6MulticastParsingError>(
        &bad_unicast_wire,
        &bad_unicast,
    );
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ipv4_unicast() -> Result<(), Ipv4UnicastWritingError> {
    let good_wire = [24, 192, 168, 56];
    let bad_multicast_wire = [24, 224, 0, 0];

    let unicast_net = Ipv4Net::from_str("192.168.56.0/24").unwrap();
    let multi_net = Ipv4Net::from_str("224.0.0.0/24").unwrap();
    let good = Ipv4Unicast::from_net(unicast_net).unwrap();
    let bad_multicast = Ipv4UnicastParsingError::InvalidUnicastNetwork {
        offset: 0,
        network: multi_net,
    };

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<Ipv4Unicast, Ipv4UnicastParsingError>(
        &bad_multicast_wire,
        &bad_multicast,
    );
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ipv4_multicast() -> Result<(), Ipv4MulticastWritingError> {
    let good_wire = [24, 224, 0, 0];
    let bad_unicast_wire = [24, 192, 168, 56];

    let unicast_net = Ipv4Net::from_str("192.168.56.0/24").unwrap();
    let multicast_net = Ipv4Net::from_str("224.0.0.0/24").unwrap();
    let good = Ipv4Multicast::from_net(multicast_net).unwrap();
    let bad_unicast = Ipv4MulticastParsingError::InvalidMulticastNetwork {
        offset: 0,
        network: unicast_net,
    };

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<Ipv4Multicast, Ipv4MulticastParsingError>(
        &bad_unicast_wire,
        &bad_unicast,
    );
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_route_distinguisher() -> Result<(), RouteDistinguisherWritingError> {
    let good_asn2_wire = [0x00, 0x00, 0xee, 0xee, 0xff, 0xff, 0xff, 0xff];
    let good_ipv4_wire = [0x00, 0x01, 0xee, 0xee, 0xee, 0xee, 0xff, 0xff];
    let good_asn4_wire = [0x00, 0x02, 0xee, 0xee, 0xee, 0xee, 0xff, 0xff];
    let good_leaf_wire = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let good_asn2 = RouteDistinguisher::As2Administrator {
        asn2: 0xeeee,
        number: 0xffffffff,
    };
    let good_ipv4 = RouteDistinguisher::Ipv4Administrator {
        ip: Ipv4Addr::from(0xeeeeeeee),
        number: 0xffff,
    };
    let good_asn4 = RouteDistinguisher::As4Administrator {
        asn4: 0xeeeeeeee,
        number: 0xffff,
    };
    let good_leaf = RouteDistinguisher::LeafAdRoutes;
    test_parsed_completely_bytes_reader(&good_asn2_wire, &good_asn2);
    test_parsed_completely_bytes_reader(&good_ipv4_wire, &good_ipv4);
    test_parsed_completely_bytes_reader(&good_asn4_wire, &good_asn4);
    test_parsed_completely_bytes_reader(&good_leaf_wire, &good_leaf);

    test_write(&good_leaf, &good_leaf_wire)?;

    test_write(&good_asn2, &good_asn2_wire)?;
    test_write(&good_asn4, &good_asn4_wire)?;
    test_write(&good_ipv4, &good_ipv4_wire)?;
    test_write(&good_leaf, &good_leaf_wire)?;
    Ok(())
}

#[test]
fn test_labeled_ipv6_next_hop() -> Result<(), LabeledNextHopWritingError> {
    let good_wire = [
        0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];

    let good = LabeledNextHop::Ipv6(LabeledIpv6NextHop::new(
        RouteDistinguisher::As2Administrator { asn2: 0, number: 0 },
        Ipv6Addr::from_str("fc00::1").unwrap(),
        None,
    ));
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_labeled_ipv6_next_hop_link_local() -> Result<(), LabeledNextHopWritingError> {
    let good_wire = [
        0x30, // length
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // RD
        0xfc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // global
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, //
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // RD
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // link-local
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, //
    ];
    // the link-local address without its RD
    let mut bad_wire = [0x00; 41];
    bad_wire[0] = 40;

    let good = LabeledNextHop::Ipv6(LabeledIpv6NextHop::new(
        RouteDistinguisher::As2Administrator { asn2: 0, number: 0 },
        Ipv6Addr::from_str("fc00::1").unwrap(),
        Some(Ipv6Addr::from_str("fe80::2").unwrap()),
    ));
    let bad = LabeledNextHopParsingError::InvalidLength { offset: 0, len: 40 };
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<LabeledNextHop, LabeledNextHopParsingError>(&bad_wire, &bad);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ipv4_mpls_vpn_unicast() -> Result<(), Ipv4MplsVpnUnicastAddressWritingError> {
    let good_wire = [
        0x70, 0x00, 0x41, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0xc0, 0xa8, 0x01,
    ];

    let good = Ipv4MplsVpnUnicastAddress::new_no_path_id(
        RouteDistinguisher::As2Administrator { asn2: 1, number: 1 },
        vec![MplsLabel::new([0x00, 0x41, 0x01])],
        Ipv4Unicast::from_net(Ipv4Net::from_str("192.168.1.0/24").unwrap()).unwrap(),
    );
    test_parsed_completely_with_three_inputs_bytes_reader(&good_wire, false, false, 1, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ipv4_mpls_vpn_unicast_add_path() -> Result<(), Ipv4MplsVpnUnicastAddressWritingError> {
    let good_wire = [
        0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x41, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x01, 0xc0, 0xa8, 0x01,
    ];

    let good = Ipv4MplsVpnUnicastAddress::new(
        Some(0),
        RouteDistinguisher::As2Administrator { asn2: 1, number: 1 },
        vec![MplsLabel::new([0x00, 0x41, 0x01])],
        Ipv4Unicast::from_net(Ipv4Net::from_str("192.168.1.0/24").unwrap()).unwrap(),
    );
    test_parsed_completely_with_three_inputs_bytes_reader(&good_wire, true, false, 1, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ipv6_mpls_vpn_unicast() -> Result<(), Ipv6MplsVpnUnicastAddressWritingError> {
    let good_wire = [
        0xd6, 0xe0, 0x08, 0x01, 0x00, 0x01, 0x0a, 0xd0, 0xb6, 0x30, 0x00, 0x03, 0xfd, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
    ];

    let good = Ipv6MplsVpnUnicastAddress::new_no_path_id(
        RouteDistinguisher::Ipv4Administrator {
            ip: Ipv4Addr::new(10, 208, 182, 48),
            number: 3,
        },
        vec![MplsLabel::new([0xe0, 0x08, 0x01])],
        Ipv6Unicast::from_net(Ipv6Net::from_str("fd00:2::4/126").unwrap()).unwrap(),
    );
    test_parsed_completely_with_three_inputs_bytes_reader(&good_wire, false, false, 1, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ipv6_mpls_vpn_unicast_add_path() -> Result<(), Ipv6MplsVpnUnicastAddressWritingError> {
    let good_wire = [
        0x00, 0x00, 0x00, 0x00, 0xd8, 0x00, 0x00, 0x31, 0x00, 0x00, 0xfb, 0xf0, 0x00, 0x00, 0x00,
        0x12, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x28,
    ];

    let good = Ipv6MplsVpnUnicastAddress::new(
        Some(0),
        RouteDistinguisher::As2Administrator {
            asn2: 64496,
            number: 18,
        },
        vec![MplsLabel::new([0x00, 0x00, 0x31])],
        Ipv6Unicast::from_net(Ipv6Net::from_str("2001:db8::28/128").unwrap()).unwrap(),
    );
    test_parsed_completely_with_three_inputs_bytes_reader(&good_wire, true, false, 1, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_mac_address() -> Result<(), MacAddressWritingError> {
    let good_wire = [0x00, 0x0c, 0x29, 0xde, 0xe3, 0x64];

    let good = MacAddress::new([0x00, 0x0c, 0x29, 0xde, 0xe3, 0x64]);
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ethernet_tag() -> Result<(), EthernetTagWritingError> {
    let good_wire = [0x01, 0x02, 0x03, 0x04];

    let good = EthernetTag::new(16909060);
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ethernet_segment_id() -> Result<(), EthernetSegmentIdentifierWritingError> {
    let good_wire = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a];

    let good = EthernetSegmentIdentifier::new([
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    ]);
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ethernet_auto_discovery() -> Result<(), EthernetAutoDiscoveryWritingError> {
    let good_wire = [
        0x00, 0x01, 0x78, 0x00, 0x02, 0x05, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x49, 0x35, 0x01,
    ];

    let good = EthernetAutoDiscovery::new(
        RouteDistinguisher::Ipv4Administrator {
            ip: Ipv4Addr::new(120, 0, 2, 5),
            number: 100,
        },
        EthernetSegmentIdentifier::new([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x05,
        ]),
        EthernetTag::new(0),
        MplsLabel::new([0x49, 0x35, 0x01]),
    );
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_mac_ip_advertisement() -> Result<(), MacIpAdvertisementWritingError> {
    let good_wire = [
        0x00, 0x01, 0x78, 0x00, 0x02, 0x05, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x30, 0x00, 0x0c, 0x29, 0x82, 0xc2, 0xa9, 0x00,
        0x49, 0x30, 0x01,
    ];

    let good = MacIpAdvertisement::new(
        RouteDistinguisher::Ipv4Administrator {
            ip: Ipv4Addr::new(120, 0, 2, 5),
            number: 100,
        },
        EthernetSegmentIdentifier::new([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]),
        EthernetTag::new(100),
        MacAddress::new([0x00, 0x0c, 0x29, 0x82, 0xc2, 0xa9]),
        None,
        MplsLabel::new([0x49, 0x30, 0x01]),
        None,
    );
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_inclusive_multicast_ethernet_tag_route()
-> Result<(), InclusiveMulticastEthernetTagRouteWritingError> {
    let good_wire = [
        0x00, 0x01, 0xac, 0x10, 0x00, 0xc8, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x20, 0xac, 0x10,
        0x00, 0xc8,
    ];

    let good = InclusiveMulticastEthernetTagRoute::new(
        RouteDistinguisher::Ipv4Administrator {
            ip: Ipv4Addr::new(172, 16, 0, 200),
            number: 4,
        },
        EthernetTag::new(0),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 200)),
    );
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ethernet_segment_route() -> Result<(), EthernetSegmentRouteWritingError> {
    let good_wire = [
        0x00, 0x01, 0x78, 0x00, 0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        0x00, 0x00, 0x05, 0x20, 0x78, 0x00, 0x02, 0x05,
    ];

    let good = EthernetSegmentRoute::new(
        RouteDistinguisher::Ipv4Administrator {
            ip: Ipv4Addr::new(120, 0, 2, 5),
            number: 0,
        },
        EthernetSegmentIdentifier::new([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x05,
        ]),
        IpAddr::V4(Ipv4Addr::new(120, 0, 2, 5)),
    );
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_l2_evpn_route() -> Result<(), L2EvpnRouteWritingError> {
    let good_ad_wire = [
        0x01, 0x19, 0x00, 0x01, 0x78, 0x00, 0x02, 0x01, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x49, 0x35, 0x01,
    ];

    let good_ip_prefix_wire = [
        0x05, 0x22, 0x00, 0x01, 0x0a, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x0a, 0x00, 0x0a, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x64,
    ];

    let good_unknown_wire = [0xfe, 0x03, 0xaa, 0xbb, 0xcc];

    let good_ad = L2EvpnRoute::EthernetAutoDiscovery(EthernetAutoDiscovery::new(
        RouteDistinguisher::Ipv4Administrator {
            ip: Ipv4Addr::new(120, 0, 2, 1),
            number: 100,
        },
        EthernetSegmentIdentifier::new([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x05,
        ]),
        EthernetTag::new(0),
        MplsLabel::new([0x49, 0x35, 0x01]),
    ));

    let good_ip_prefix =
        L2EvpnRoute::IpPrefixRoute(L2EvpnIpPrefixRoute::V4(L2EvpnIpv4PrefixRoute::new(
            RouteDistinguisher::Ipv4Administrator {
                ip: Ipv4Addr::new(10, 0, 10, 1),
                number: 2,
            },
            EthernetSegmentIdentifier::new([
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]),
            EthernetTag::new(0),
            Ipv4Net::from_str("10.0.10.0/24").unwrap(),
            Ipv4Addr::from(0),
            MplsLabel::new([0, 0, 100]),
        )));

    let good_unknown = L2EvpnRoute::Unknown {
        code: 0xfe,
        value: Box::new([0xaa, 0xbb, 0xcc]),
    };

    test_parsed_completely_bytes_reader(&good_ad_wire, &good_ad);
    test_parsed_completely_bytes_reader(&good_ip_prefix_wire, &good_ip_prefix);
    test_parsed_completely_bytes_reader(&good_unknown_wire, &good_unknown);
    test_write(&good_ad, &good_ad_wire)?;
    test_write(&good_ip_prefix, &good_ip_prefix_wire)?;
    test_write(&good_unknown, &good_unknown_wire)?;
    Ok(())
}

#[test]
fn test_route_target_membership() -> Result<(), RouteTargetMembershipWritingError> {
    let good_wire = [
        0x00, 0x00, 0xfd, 0xc9, 0x00, 0x02, 0xfd, 0xc9, 0x00, 0x00, 0x0f, 0xb2,
    ];
    let good =
        RouteTargetMembership::new(64969, vec![0x00, 0x02, 0xfd, 0xc9, 0x00, 0x00, 0x0f, 0xb2]);
    test_parsed_completely_with_one_input_bytes_reader(&good_wire, 96, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_route_target_membership_address() -> Result<(), RouteTargetMembershipAddressWritingError> {
    let good_wire = [
        0x60, 0x00, 0x00, 0xfd, 0xc9, 0x00, 0x02, 0xfd, 0xc9, 0x00, 0x00, 0x0f, 0xb2,
    ];

    let good_short_wire = [
        0x58, 0x00, 0x00, 0xfd, 0xc9, 0x00, 0x02, 0xfd, 0xc9, 0x00, 0x00, 0x0f,
    ];
    let good = RouteTargetMembershipAddress::new(
        None,
        Some(RouteTargetMembership::new(
            64969,
            vec![0x00, 0x02, 0xfd, 0xc9, 0x00, 0x00, 0x0f, 0xb2],
        )),
    );
    let good_short = RouteTargetMembershipAddress::new(
        None,
        Some(RouteTargetMembership::new(
            64969,
            vec![0x00, 0x02, 0xfd, 0xc9, 0x00, 0x00, 0x0f],
        )),
    );
    test_parsed_completely_with_one_input_bytes_reader(&good_wire, false, &good);
    test_parsed_completely_with_one_input_bytes_reader(&good_short_wire, false, &good_short);
    test_write(&good, &good_wire)?;
    test_write(&good_short, &good_short_wire)?;
    Ok(())
}

#[test]
fn test_ipv4_nlri_mpls_labels_address() -> Result<(), Ipv4NlriMplsLabelsAddressWritingError> {
    let good_wire = [0x37, 0x10, 0x03, 0x31, 0xcb, 0x00, 0x71, 0xfe];
    let good = Ipv4NlriMplsLabelsAddress::from(
        None,
        vec![MplsLabel::new([16, 3, 49])],
        Ipv4Net::from_str("203.0.113.254/31").unwrap(),
    )
    .unwrap();
    test_parsed_completely_with_three_inputs_bytes_reader(&good_wire, false, false, 1, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}
