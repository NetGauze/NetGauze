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

use crate::v4::*;
use crate::wire::deserializer::v4::*;
use crate::wire::deserializer::{BmpMessageParsingError, BmpParsingContext, BmpPeerParsingContext};
use crate::wire::serializer::BmpMessageWritingError;
use crate::wire::serializer::v4::BmpMessageValueWritingError;
use crate::*;
#[cfg(not(feature = "fuzz"))]
use chrono::TimeZone;
use ipnet::Ipv4Net;
use netgauze_bgp_pkt::BgpMessage;
use netgauze_bgp_pkt::capabilities::{AddPathAddressFamily, AddPathCapability, BgpCapability};
use netgauze_bgp_pkt::iana::PathAttributeType;
use netgauze_bgp_pkt::nlri::{Ipv4Unicast, Ipv4UnicastAddress};
use netgauze_bgp_pkt::path_attribute::{
    As4PathSegment, AsPath, AsPathSegmentType, MultiExitDiscriminator, NextHop, Origin,
    PathAttribute, PathAttributeValue,
};
use netgauze_bgp_pkt::update::BgpUpdateMessage;
use netgauze_bgp_pkt::wire::deserializer::update::BgpUpdateMessageParsingError;
use netgauze_bgp_pkt::wire::deserializer::{BgpMessageParsingError, BgpParsingContext};
use netgauze_iana::address_family::AddressType;
use netgauze_parse_utils::common::Ipv4PrefixParsingError;
use netgauze_parse_utils::error::ParseError;
use netgauze_parse_utils::test_helpers::{
    test_parse_error_with_one_input_bytes_reader,
    test_parsed_completely_with_one_input_bytes_reader, test_write,
};
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::str::FromStr;

#[test]
fn test_bmp_v4_route_monitoring() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
        0x02, 0x34, 0x00, 0x01, 0x00, 0x00, 0xc0, 0x00, 0x02, 0x34, 0x64, 0x91, 0xa6, 0xa2, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x03, 0x00, 0x06, 0x00, 0x00, 0x67, 0x6c, 0x6f, 0x62, 0x61, 0x6c,
        0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x32, 0x00,
        0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x00, 0x32, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02,
        0x00, 0x0e, 0x02, 0x03, 0x00, 0x01, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x13, 0x20, 0xc6, 0x33, 0x64, 0x13,
    ];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: true,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
                65536,
                Ipv4Addr::new(192, 0, 2, 52),
                Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::as4_path_segments([
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                vec![65592, 65536, 65555],
                            ),
                        ])),
                    )
                    .unwrap(),
                ],
                vec![Ipv4UnicastAddress::new_no_path_id(
                    Ipv4Unicast::from_net(
                        Ipv4Net::new(Ipv4Addr::from_str("198.51.100.19").unwrap(), 32).unwrap(),
                    )
                    .unwrap(),
                )],
            )),
            vec![
                RouteMonitoringTlv::build(
                    0,
                    RouteMonitoringTlvValue::VrfTableName("global".into()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    0,
                    RouteMonitoringTlvValue::Unknown {
                        code: 9,
                        value: vec![0x00, 0x00, 0x00, 0x0a].into(),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_v4_route_monitoring_with_groups() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x8c, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
        0x02, 0x34, 0x00, 0x01, 0x00, 0x00, 0xc0, 0x00, 0x02, 0x34, 0x64, 0x91, 0xa6, 0xa2, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x02, 0x00, 0x08, 0x84, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03,
        0x00, 0x04, 0x00, 0x03, 0x00, 0x06, 0x00, 0x00, 0x67, 0x6c, 0x6f, 0x62, 0x61, 0x6c, 0x00,
        0x09, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x32, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x32, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00,
        0x0e, 0x02, 0x03, 0x00, 0x01, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x13,
        0x20, 0xc6, 0x33, 0x64, 0x13,
    ];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: true,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
                65536,
                Ipv4Addr::new(192, 0, 2, 52),
                Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::as4_path_segments([
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                vec![65592, 65536, 65555],
                            ),
                        ])),
                    )
                    .unwrap(),
                ],
                vec![Ipv4UnicastAddress::new_no_path_id(
                    Ipv4Unicast::from_net(
                        Ipv4Net::new(Ipv4Addr::from_str("198.51.100.19").unwrap(), 32).unwrap(),
                    )
                    .unwrap(),
                )],
            )),
            vec![
                RouteMonitoringTlv::build(
                    BMPV4_TLV_GROUP_GBIT + 1024,
                    RouteMonitoringTlvValue::GroupTlv(vec![1, 2, 3, 4].into()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    0,
                    RouteMonitoringTlvValue::VrfTableName("global".into()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    0,
                    RouteMonitoringTlvValue::Unknown {
                        code: 9,
                        value: vec![0x00, 0x00, 0x00, 0x0a].into(),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_v4_route_monitoring_with_stateless_parsing() -> Result<(), BmpMessageWritingError> {
    let good_wire: [u8; 120] = [
        4, 0, 0, 0, 120, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192,
        0, 2, 52, 0, 1, 0, 0, 192, 0, 2, 52, 100, 145, 166, 162, 0, 13, 81, 82, 0, 1, 0, 6, 0, 0,
        69, 4, 0, 1, 1, 3, 0, 4, 0, 54, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 0, 54, 2, 0, 0, 0, 22, 64, 1, 1, 0, 80, 2, 0, 14, 2, 3, 0, 1,
        0, 56, 0, 1, 0, 0, 0, 1, 0, 19, 0, 0, 0, 69, 32, 198, 51, 100, 19,
    ];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: true,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
                65536,
                Ipv4Addr::new(192, 0, 2, 52),
                Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::as4_path_segments([
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                vec![65592, 65536, 65555],
                            ),
                        ])),
                    )
                    .unwrap(),
                ],
                vec![Ipv4UnicastAddress::new(
                    Some(69),
                    Ipv4Unicast::from_net(
                        Ipv4Net::new(Ipv4Addr::from_str("198.51.100.19").unwrap(), 32).unwrap(),
                    )
                    .unwrap(),
                )],
            )),
            vec![
                RouteMonitoringTlv::build(
                    0,
                    RouteMonitoringTlvValue::StatelessParsing(BgpCapability::AddPath(
                        AddPathCapability::new(vec![AddPathAddressFamily::new(
                            AddressType::Ipv4Unicast,
                            true,
                            true,
                        )]),
                    )),
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_v4_route_monitoring_without_stateless_parsing() -> Result<(), BmpMessageWritingError> {
    let good_wire: [u8; 108] = [
        4, 0, 0, 0, 108, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192,
        0, 2, 52, 0, 1, 0, 0, 192, 0, 2, 52, 100, 145, 166, 162, 0, 13, 81, 82, 0, 4, 0, 54, 0, 0,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 54, 2,
        0, 0, 0, 22, 64, 1, 1, 0, 80, 2, 0, 14, 2, 3, 0, 1, 0, 56, 0, 1, 0, 0, 0, 1, 0, 19, 0, 0,
        0, 69, 32, 198, 51, 100, 19,
    ];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: true,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
                65536,
                Ipv4Addr::new(192, 0, 2, 52),
                Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::as4_path_segments([
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                [65592, 65536, 65555],
                            ),
                        ])),
                    )
                    .unwrap(),
                ],
                vec![Ipv4UnicastAddress::new(
                    Some(69),
                    Ipv4Unicast::from_net(
                        Ipv4Net::new(Ipv4Addr::from_str("198.51.100.19").unwrap(), 32).unwrap(),
                    )
                    .unwrap(),
                )],
            )),
            vec![],
        )
        .unwrap(),
    ));

    let error = BmpMessageParsingError::BmpV4MessageValueError(
        BmpMessageValueParsingError::RouteMonitoringMessageError(
            RouteMonitoringMessageParsingError::BgpMessage(
                BgpMessageParsingError::BgpUpdateMessageParsingError(
                    BgpUpdateMessageParsingError::Ipv4PrefixError(
                        Ipv4PrefixParsingError::InvalidIpv4PrefixLen {
                            offset: 102,
                            prefix_len: 69,
                        },
                    ),
                ),
            ),
        ),
    );

    let mut no_context = Default::default();
    test_parse_error_with_one_input_bytes_reader::<
        BmpMessage,
        &mut BmpParsingContext,
        BmpMessageParsingError,
    >(&good_wire, &mut no_context, &error);

    let mut good_context = BmpParsingContext::default();
    let per_peer_header = match &good {
        BmpMessage::V4(BmpMessageValue::RouteMonitoring(rm)) => rm.peer_header(),
        _ => unreachable!(),
    };

    good_context.add_peer(
        PeerKey::from_peer_header(per_peer_header),
        BmpPeerParsingContext::new(
            BgpParsingContext::new(
                true,
                Default::default(),
                HashMap::from([(AddressType::Ipv4Unicast, true)]),
                true,
                true,
                true,
                true,
            ),
            BgpParsingContext::default(),
        ),
    );

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut good_context, &good);
    Ok(())
}

#[test]
fn test_bmp_v4_peer_down_notification() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x3f, 0x02, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0xfc, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x63, 0x3b, 0x2a, 0x53, 0x00,
        0x07, 0x71, 0xe3, 0x02, 0x00, 0x02, 0x00, 0x10, 0x00, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07,
    ];
    let bad_eof_wire = [];

    let good = BmpMessage::V4(BmpMessageValue::PeerDownNotification(
        PeerDownNotificationMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: true,
                    post_policy: false,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V6(Ipv6Addr::from_str("fc00::1").unwrap())),
                64512,
                Ipv4Addr::new(10, 0, 0, 1),
                Some(Utc.timestamp_opt(1664821843, 487907000).unwrap()),
            ),
            v3::PeerDownNotificationReason::LocalSystemClosedFsmEventFollows(2),
            vec![PeerDownTlv::Unknown {
                code: 16,
                value: vec![0, 1, 2, 3, 4, 5, 6, 7].into(),
            }],
        )
        .unwrap(),
    ));

    let bad_eof = BmpMessageValueParsingError::Parse(ParseError::UnexpectedEof {
        offset: 0,
        needed: 1,
        available: 0,
    });

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);

    test_parse_error_with_one_input_bytes_reader::<
        BmpMessageValue,
        &mut BmpParsingContext,
        BmpMessageValueParsingError,
    >(&bad_eof_wire, &mut Default::default(), &bad_eof);

    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_bmp_v4_path_marking() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x7e, 0x00, 0x03, 0x00, 0x00, 0x00, 0xfb, 0xf3, 0x00, 0x00, 0x00,
        0x4a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x38, 0xc0, 0x00, 0x1f, 0x9c, 0x64, 0x91, 0xa6, 0xda, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x43, 0x31, 0x30, 0x00, 0x05, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x35, 0x00, 0x00, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        0x35, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00, 0x00, 0x40,
        0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x18, 0x01, 0x01, 0x01,
    ];

    let bad_eof_wire = [];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::LocRibInstancePeer { filtered: false },
                Some(RouteDistinguisher::As2Administrator {
                    asn2: 64499,
                    number: 74,
                }),
                None,
                65592,
                Ipv4Addr::new(192, 0, 31, 156),
                Some(Utc.timestamp_opt(1687267034, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::as4_path_segments([])),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::NextHop(NextHop::new(
                            Ipv4Addr::from_str("0.0.0.0").unwrap(),
                        )),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        false,
                        false,
                        false,
                        PathAttributeValue::MultiExitDiscriminator(MultiExitDiscriminator::new(0)),
                    )
                    .unwrap(),
                ],
                vec![
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("1.1.1.0/24").unwrap()).unwrap(),
                    ),
                ],
            )),
            vec![
                RouteMonitoringTlv::build(0, RouteMonitoringTlvValue::VrfTableName("C10".into()))
                    .unwrap(),
                RouteMonitoringTlv::build(
                    0,
                    RouteMonitoringTlvValue::PathMarking(PathMarking::new(
                        PathStatus::BEST | PathStatus::PRIMARY,
                        None,
                    )),
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    let bad_eof = BmpMessageValueParsingError::Parse(ParseError::UnexpectedEof {
        offset: 0,
        needed: 1,
        available: 0,
    });

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);

    test_parse_error_with_one_input_bytes_reader::<
        BmpMessageValue,
        &mut BmpParsingContext,
        BmpMessageValueParsingError,
    >(&bad_eof_wire, &mut Default::default(), &bad_eof);

    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_bmp_v4_path_marking_invalid_with_reason() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x80, 0x00, 0x03, 0x00, 0x00, 0x00, 0xfb, 0xf3, 0x00, 0x00, 0x00,
        0x4a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x38, 0xc0, 0x00, 0x1f, 0x9c, 0x64, 0x91, 0xa6, 0xda, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x43, 0x31, 0x30, 0x00, 0x05, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x04, 0x00, 0x35, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x35, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00,
        0x00, 0x40, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x18, 0x01, 0x01, 0x01,
    ];

    let bad_eof_wire = [];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::LocRibInstancePeer { filtered: false },
                Some(RouteDistinguisher::As2Administrator {
                    asn2: 64499,
                    number: 74,
                }),
                None,
                65592,
                Ipv4Addr::new(192, 0, 31, 156),
                Some(Utc.timestamp_opt(1687267034, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::as4_path_segments([])),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::NextHop(NextHop::new(
                            Ipv4Addr::from_str("0.0.0.0").unwrap(),
                        )),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        false,
                        false,
                        false,
                        PathAttributeValue::MultiExitDiscriminator(MultiExitDiscriminator::new(0)),
                    )
                    .unwrap(),
                ],
                vec![
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("1.1.1.0/24").unwrap()).unwrap(),
                    ),
                ],
            )),
            vec![
                RouteMonitoringTlv::build(0, RouteMonitoringTlvValue::VrfTableName("C10".into()))
                    .unwrap(),
                RouteMonitoringTlv::build(
                    0,
                    RouteMonitoringTlvValue::PathMarking(PathMarking::new(
                        PathStatus::INVALID,
                        Some(WellKnownPathMarkingReasonCode::InvalidAsLoop.into()),
                    )),
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    let bad_eof = BmpMessageValueParsingError::Parse(ParseError::UnexpectedEof {
        offset: 0,
        needed: 1,
        available: 0,
    });

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);

    test_parse_error_with_one_input_bytes_reader::<
        BmpMessageValue,
        &mut BmpParsingContext,
        BmpMessageValueParsingError,
    >(&bad_eof_wire, &mut Default::default(), &bad_eof);

    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_path_status_bitor() {
    let status1 = PathStatus::INVALID | PathStatus::BEST;
    let mut status2 = PathStatus::PRIMARY | PathStatus::BACKUP;

    let combined = status1 | status2;
    let expected =
        PathStatus::INVALID | PathStatus::BEST | PathStatus::PRIMARY | PathStatus::BACKUP;

    assert_eq!(combined, expected);

    // Test BitOrAssign as well
    status2 |= status1;
    assert_eq!(status2, expected);
}

#[test]
fn test_path_status_json_serialization() {
    let status =
        PathStatus::INVALID | PathStatus::BEST | PathStatus::ADD_PATH | PathStatus::PRIMARY;

    // Serialize to JSON and check
    let json = serde_json::to_string(&status).unwrap();
    assert_eq!(json, r#""INVALID | BEST | PRIMARY | ADD_PATH""#);

    // Deserialize back and check
    let deserialized: PathStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(status, deserialized);
}

#[test]
fn test_path_status_contains() {
    let status = PathStatus::INVALID | PathStatus::BEST | PathStatus::PRIMARY;

    assert!(status.contains(PathStatus::INVALID));
    assert!(status.contains(PathStatus::BEST));
    assert!(status.contains(PathStatus::PRIMARY));
    assert!(!status.contains(PathStatus::BACKUP));

    // Can also check multiple flags at once
    assert!(status.contains(PathStatus::INVALID | PathStatus::BEST));
}

#[test]
fn test_path_status_flags_to_vec() {
    let status = PathStatus::INVALID
        | PathStatus::BEST
        | PathStatus::PRIMARY
        | PathStatus::NON_INSTALLED
        | PathStatus::ADD_PATH
        | PathStatus::FILTERED_IN_OUTBOUND_POLICY
        | PathStatus::SUPPRESSED;

    let flags = status.to_vec();
    let expected = vec![
        "Invalid",
        "Best",
        "Primary",
        "Non-installed",
        "Add-Path",
        "Filtered in outbound policy",
        "Suppressed",
    ];

    assert_eq!(flags, expected);
}

#[test]
fn test_path_status_with_unknown_bits() {
    // Set mixed bits (known and unknown)
    let mixed_bits = 0b1111000000001011;
    let status = PathStatus::from_bits_truncate(mixed_bits);

    // Check that known flags are preserved
    assert!(status.contains(PathStatus::INVALID));
    assert!(status.contains(PathStatus::BEST));
    assert!(status.contains(PathStatus::PRIMARY));

    // to_vec() should only show known flags
    let flags = status.to_vec();
    assert_eq!(flags, vec!["Invalid", "Best", "Primary"]);

    // JSON serialization should show all bits (known + unknown)
    let json = serde_json::to_string(&status).unwrap();
    assert_eq!(json, r#""INVALID | BEST | PRIMARY | 0xf000""#);

    // Deserialize back - unknown bits should be preserved
    let deserialized: PathStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(status, deserialized);
}

#[test]
fn test_bmp_value_experimental_messages() -> Result<(), BmpMessageValueWritingError> {
    let good_251_wire = [
        0xfb, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];
    let good_252_wire = [
        0xfc, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];
    let good_253_wire = [
        0xfd, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];
    let good_254_wire = [
        0xfe, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];

    let good_251 = BmpMessageValue::Experimental251(good_251_wire[1..].into());
    let good_252 = BmpMessageValue::Experimental252(good_252_wire[1..].into());
    let good_253 = BmpMessageValue::Experimental253(good_253_wire[1..].into());
    let good_254 = BmpMessageValue::Experimental254(good_254_wire[1..].into());

    test_parsed_completely_with_one_input_bytes_reader(
        &good_251_wire,
        &mut Default::default(),
        &good_251,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_252_wire,
        &mut Default::default(),
        &good_252,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_253_wire,
        &mut Default::default(),
        &good_253,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_254_wire,
        &mut Default::default(),
        &good_254,
    );

    test_write(&good_251, &good_251_wire)?;
    test_write(&good_252, &good_252_wire)?;
    test_write(&good_253, &good_253_wire)?;
    test_write(&good_254, &good_254_wire)?;
    Ok(())
}

#[test]
fn test_bmp_experimental() -> Result<(), BmpMessageWritingError> {
    let good_251_wire = [
        0x04, 0x00, 0x00, 0x00, 0x0c, 0xfb, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    ];
    let good_252_wire = [
        0x04, 0x00, 0x00, 0x00, 0x0b, 0xfc, 0x06, 0x07, 0x08, 0x09, 0x0a,
    ];
    let good_253_wire = [
        0x04, 0x00, 0x00, 0x00, 0x0d, 0xfd, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let good_254_wire = [0x04, 0x00, 0x00, 0x00, 0x06, 0xfe];

    let good_251 = BmpMessage::V4(BmpMessageValue::Experimental251(good_251_wire[6..].into()));
    let good_252 = BmpMessage::V4(BmpMessageValue::Experimental252(good_252_wire[6..].into()));
    let good_253 = BmpMessage::V4(BmpMessageValue::Experimental253(good_253_wire[6..].into()));
    let good_254 = BmpMessage::V4(BmpMessageValue::Experimental254(good_254_wire[6..].into()));

    test_parsed_completely_with_one_input_bytes_reader(
        &good_251_wire,
        &mut Default::default(),
        &good_251,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_252_wire,
        &mut Default::default(),
        &good_252,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_253_wire,
        &mut Default::default(),
        &good_253,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_254_wire,
        &mut Default::default(),
        &good_254,
    );

    test_write(&good_251, &good_251_wire)?;
    test_write(&good_252, &good_252_wire)?;
    test_write(&good_253, &good_253_wire)?;
    test_write(&good_254, &good_254_wire)?;

    Ok(())
}

/// Build a BMP v4 Route Monitoring message carrying a single BGP UPDATE PDU
/// TLV built from the given withdrawn, path attribute, and NLRI bytes.
fn build_bmp_v4_route_monitoring_wire(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let bgp_len = 19 + 2 + withdrawn.len() + 2 + attrs.len() + nlri.len();
    // 5-byte BMP header + 1-byte type + 42-byte peer header + 6-byte TLV
    // header + BGP PDU
    let bmp_len = 5 + 1 + 42 + 6 + bgp_len;
    let mut wire = Vec::with_capacity(bmp_len);
    // BMP v4 common header: version=4, length, type=0 (Route Monitoring)
    wire.push(0x04);
    wire.extend_from_slice(&(bmp_len as u32).to_be_bytes());
    wire.push(0x00);
    // Per-peer header (42 bytes): GlobalInstancePeer, post-policy, 192.0.2.52,
    // AS 65536
    wire.extend_from_slice(&[
        0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x02, 0x34, 0x00, 0x01, 0x00, 0x00,
        0xc0, 0x00, 0x02, 0x34, 0x64, 0x91, 0xa6, 0xa2, 0x00, 0x0d, 0x51, 0x52,
    ]);
    // BMP v4 Route Monitoring TLV header: type=4 (BgpUpdatePdu),
    // length=bgp_len, index=0
    wire.extend_from_slice(&4u16.to_be_bytes());
    wire.extend_from_slice(&(bgp_len as u16).to_be_bytes());
    wire.extend_from_slice(&0u16.to_be_bytes());
    // BGP UPDATE header + body
    wire.extend_from_slice(&[0xff; 16]);
    wire.extend_from_slice(&(bgp_len as u16).to_be_bytes());
    wire.push(0x02);
    wire.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    wire.extend_from_slice(withdrawn);
    wire.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    wire.extend_from_slice(attrs);
    wire.extend_from_slice(nlri);
    wire
}

/// Regression test for https://github.com/NetGauze/NetGauze/issues/465:
/// BMP v4 Route Monitoring rejects BGP UPDATEs announcing routes without
/// AS_PATH while allowing End-of-RIB and withdrawal-only UPDATEs.
#[test]
fn test_bmp_v4_route_monitoring_mandatory_as_path() {
    const ORIGIN: &[u8] = &[0x40, 0x01, 0x01, 0x00];
    const NEXT_HOP: &[u8] = &[0x40, 0x03, 0x04, 0xc0, 0x00, 0x02, 0x34];
    const IPV4_PREFIX: &[u8] = &[0x20, 0xc6, 0x33, 0x64, 0x13]; // 198.51.100.19/32
    const MP_REACH_V6: &[u8] = &[
        0x80, 0x0e, 0x1a, 0x00, 0x02, 0x01, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x20, 0x01, 0x0d, 0xb8,
    ];

    // 6-byte BMP header + 42-byte peer header + 6-byte TLV header + 19-byte
    // BGP header + 4-byte withdrawn and attribute length fields
    const PATH_ATTRS_OFFSET: usize = 6 + 42 + 6 + 19 + 2 + 2;
    let missing_as_path_err = BmpMessageParsingError::BmpV4MessageValueError(
        BmpMessageValueParsingError::RouteMonitoringMessageError(
            RouteMonitoringMessageParsingError::BgpMessage(
                BgpMessageParsingError::BgpUpdateMessageParsingError(
                    BgpUpdateMessageParsingError::MissingWellKnownAttribute {
                        offset: PATH_ATTRS_OFFSET,
                        attribute: PathAttributeType::AsPath,
                    },
                ),
            ),
        ),
    );

    let ipv4_missing_wire =
        build_bmp_v4_route_monitoring_wire(&[], &[ORIGIN, NEXT_HOP].concat(), IPV4_PREFIX);
    test_parse_error_with_one_input_bytes_reader::<
        BmpMessage,
        &mut BmpParsingContext,
        BmpMessageParsingError,
    >(
        &ipv4_missing_wire,
        &mut Default::default(),
        &missing_as_path_err,
    );

    let mp_reach_missing_wire =
        build_bmp_v4_route_monitoring_wire(&[], &[ORIGIN, MP_REACH_V6].concat(), &[]);
    test_parse_error_with_one_input_bytes_reader::<
        BmpMessage,
        &mut BmpParsingContext,
        BmpMessageParsingError,
    >(
        &mp_reach_missing_wire,
        &mut Default::default(),
        &missing_as_path_err,
    );

    // Withdrawal-only UPDATE without AS_PATH succeeds
    let peer_header = PeerHeader::new(
        BmpPeerType::GlobalInstancePeer {
            ipv6: false,
            post_policy: true,
            asn2: false,
            adj_rib_out: false,
        },
        None,
        Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
        65536,
        Ipv4Addr::new(192, 0, 2, 52),
        Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
    );
    let withdrawn_prefix = Ipv4UnicastAddress::new_no_path_id(
        Ipv4Unicast::from_net(Ipv4Net::from_str("198.51.100.19/32").unwrap()).unwrap(),
    );
    let withdraw_wire = build_bmp_v4_route_monitoring_wire(IPV4_PREFIX, &[], &[]);
    let expected_withdraw = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            peer_header,
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![withdrawn_prefix],
                vec![],
                vec![],
            )),
            vec![],
        )
        .unwrap(),
    ));
    test_parsed_completely_with_one_input_bytes_reader(
        &withdraw_wire,
        &mut Default::default(),
        &expected_withdraw,
    );
}
