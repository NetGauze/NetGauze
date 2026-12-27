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

use crate::iana::{BgpLsProtocolId, PathAttributeType};
use crate::nlri::{
    BgpLsLocalNodeDescriptors, BgpLsNlri, BgpLsNlriNode, BgpLsNlriValue, BgpLsNodeDescriptorSubTlv,
    BgpLsNodeDescriptors, Ipv4Unicast, Ipv4UnicastAddress, Ipv6Unicast, Ipv6UnicastAddress,
};
use crate::notification::UpdateMessageError;
use crate::path_attribute::{
    As4PathSegment, AsPath, AsPathSegmentType, BgpLsAttribute, BgpLsAttributeValue,
    LocalPreference, MpReach, MpUnreach, NextHop, Origin, PathAttribute, PathAttributeValue,
};
use crate::wire::deserializer::nlri::{Ipv4UnicastAddressParsingError, Ipv4UnicastParsingError};
use crate::wire::deserializer::path_attribute::PathAttributeParsingError;
use crate::wire::deserializer::update::BgpUpdateMessageParsingError;
use crate::wire::deserializer::{BgpMessageParsingError, BgpParsingContext};
use crate::wire::serializer::BgpMessageWritingError;
use crate::wire::serializer::nlri::Ipv4UnicastAddressWritingError;
use crate::{BgpMessage, BgpUpdateMessage};
use ipnet::{Ipv4Net, Ipv6Net};
use netgauze_parse_utils::common::Ipv4PrefixParsingError;
use netgauze_parse_utils::error::ParseError;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::test_helpers::{
    test_parse_error_with_one_input_bytes_reader, test_parsed_completely_bytes_reader,
    test_parsed_completely_with_one_input_bytes_reader, test_write,
};
use netgauze_parse_utils::traits::ParseFromWithOneInput;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[test]
fn test_withdraw_route() -> Result<(), Ipv4UnicastAddressWritingError> {
    let good_wire = [0x18, 0xac, 0x10, 0x01];
    let bad_overflow_wire = [0xff, 0xac, 0x10, 0x01];
    let bad_prefix_wire = [0x21, 0xac, 0x10, 0xff, 0xff, 0xff];

    let good = Ipv4UnicastAddress::new_no_path_id(
        Ipv4Unicast::from_net(Ipv4Net::from_str("172.16.1.0/24").unwrap()).unwrap(),
    );
    let bad_overflow =
        Ipv4UnicastAddressParsingError::Ipv4UnicastError(Ipv4UnicastParsingError::Ipv4PrefixError(
            Ipv4PrefixParsingError::Parse(ParseError::UnexpectedEof {
                offset: 1,
                needed: 4,
                available: 3,
            }),
        ));
    let bad_prefix = Ipv4UnicastAddressParsingError::Ipv4UnicastError(
        Ipv4UnicastParsingError::Ipv4PrefixError(Ipv4PrefixParsingError::InvalidIpv4PrefixLen {
            offset: 0,
            prefix_len: 33,
        }),
    );

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, false, &good);
    test_parse_error_with_one_input_bytes_reader::<
        Ipv4UnicastAddress,
        bool,
        Ipv4UnicastAddressParsingError,
    >(&bad_overflow_wire, false, &bad_overflow);
    test_parse_error_with_one_input_bytes_reader::<
        Ipv4UnicastAddress,
        bool,
        Ipv4UnicastAddressParsingError,
    >(&bad_prefix_wire, false, &bad_prefix);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_ipv4_nlri() -> Result<(), Ipv4UnicastAddressWritingError> {
    let octet_boundary_wire = [0x18, 0xac, 0x10, 0x0b];
    let not_octet_boundary_wire = [0x13, 0xac, 0x10, 0x00];
    let not_octet_boundary2_wire = [23, 192, 168, 128];

    let octet_boundary =
        Ipv4Unicast::from_net(Ipv4Net::from_str("172.16.11.0/24").unwrap()).unwrap();
    let not_octet_boundary =
        Ipv4Unicast::from_net(Ipv4Net::from_str("172.16.0.0/19").unwrap()).unwrap();
    let not_octet_boundary2 =
        Ipv4Unicast::from_net(Ipv4Net::from_str("192.168.128.0/23").unwrap()).unwrap();

    test_parsed_completely_bytes_reader(&octet_boundary_wire, &octet_boundary);
    test_parsed_completely_bytes_reader(&not_octet_boundary_wire, &not_octet_boundary);
    test_parsed_completely_bytes_reader(&not_octet_boundary2_wire, &not_octet_boundary2);

    test_write(&octet_boundary, &octet_boundary_wire)?;
    test_write(&not_octet_boundary, &not_octet_boundary_wire)?;
    test_write(&not_octet_boundary2, &not_octet_boundary2_wire)?;
    Ok(())
}

#[test]
fn test_empty_update() -> Result<(), BgpMessageWritingError> {
    let good_wire = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x17, 0x02, 0x00, 0x00, 0x00, 0x00,
    ];
    let good = BgpMessage::Update(BgpUpdateMessage::new(vec![], vec![], vec![]));
    test_parsed_completely_with_one_input_bytes_reader(
        &good_wire,
        &mut BgpParsingContext::asn2_default(),
        &good,
    );
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_withdraw_update() -> Result<(), BgpMessageWritingError> {
    let good_withdraw_wire = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x1b, 0x02, 0x00, 0x04, 0x18, 0xac, 0x10, 0x01, 0x00, 0x00,
    ];
    let good_withdraw = BgpMessage::Update(BgpUpdateMessage::new(
        vec![Ipv4UnicastAddress::new_no_path_id(
            Ipv4Unicast::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 1, 0), 24).unwrap()).unwrap(),
        )],
        vec![],
        vec![],
    ));

    test_parsed_completely_with_one_input_bytes_reader(
        &good_withdraw_wire,
        &mut BgpParsingContext::asn2_default(),
        &good_withdraw,
    );
    test_write(&good_withdraw, &good_withdraw_wire)?;
    Ok(())
}

#[test]
fn test_update_non_unicast_nlri() -> Result<(), BgpMessageWritingError> {
    let good_update_wire = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x40, 0x02, 0x00, 0x08, 0x18, 0xac, 0x10, 0x03, 0x18, 0xac, 0x10, 0x04, 0x00,
        0x19, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00, 0x0a, 0x02, 0x02, 0x00, 0x00, 0x00, 0xc8,
        0x00, 0x00, 0x00, 0x64, 0x40, 0x03, 0x04, 0xac, 0x10, 0x00, 0x14, 0x18, 0xac, 0x10, 0x01,
        0x18, 0xac, 0x10, 0x02,
    ];

    let bad_multicast_nlri_wire = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x40, 0x02, 0x00, 0x08, 0x18, 0xe0, 0x01, 0x01, 0x18, 0xac, 0x10, 0x04, 0x00,
        0x19, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00, 0x0a, 0x02, 0x02, 0x00, 0x00, 0x00, 0xc8,
        0x00, 0x00, 0x00, 0x64, 0x40, 0x03, 0x04, 0xac, 0x10, 0x00, 0x14, 0x18, 0xe0, 0x10, 0x01,
        0x18, 0xac, 0x10, 0x02,
    ];
    let good_update = BgpMessage::Update(BgpUpdateMessage::new(
        vec![
            Ipv4UnicastAddress::new_no_path_id(
                Ipv4Unicast::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 3, 0), 24).unwrap())
                    .unwrap(),
            ),
            Ipv4UnicastAddress::new_no_path_id(
                Ipv4Unicast::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 4, 0), 24).unwrap())
                    .unwrap(),
            ),
        ],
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
                PathAttributeValue::AsPath(AsPath::as4_path_segments([As4PathSegment::new(
                    AsPathSegmentType::AsSequence,
                    [200, 100],
                )])),
            )
            .unwrap(),
            PathAttribute::from(
                false,
                true,
                false,
                false,
                PathAttributeValue::NextHop(NextHop::new(Ipv4Addr::new(172, 16, 0, 20))),
            )
            .unwrap(),
        ],
        vec![
            Ipv4UnicastAddress::new_no_path_id(
                Ipv4Unicast::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 1, 0), 24).unwrap())
                    .unwrap(),
            ),
            Ipv4UnicastAddress::new_no_path_id(
                Ipv4Unicast::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 2, 0), 24).unwrap())
                    .unwrap(),
            ),
        ],
    ));

    let good_update_without_multicast = BgpMessage::Update(BgpUpdateMessage::new(
        vec![Ipv4UnicastAddress::new_no_path_id(
            Ipv4Unicast::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 4, 0), 24).unwrap()).unwrap(),
        )],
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
                PathAttributeValue::AsPath(AsPath::as4_path_segments([As4PathSegment::new(
                    AsPathSegmentType::AsSequence,
                    [200, 100],
                )])),
            )
            .unwrap(),
            PathAttribute::from(
                false,
                true,
                false,
                false,
                PathAttributeValue::NextHop(NextHop::new(Ipv4Addr::new(172, 16, 0, 20))),
            )
            .unwrap(),
        ],
        vec![Ipv4UnicastAddress::new_no_path_id(
            Ipv4Unicast::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 2, 0), 24).unwrap()).unwrap(),
        )],
    ));
    let invalid_nlri_address = BgpMessageParsingError::BgpUpdateMessageParsingError(
        BgpUpdateMessageParsingError::InvalidIpv4UnicastNetwork {
            offset: 21,
            network: Ipv4Net::from_str("224.1.1.0/24").unwrap(),
        },
    );

    test_parsed_completely_with_one_input_bytes_reader(
        &good_update_wire,
        &mut BgpParsingContext::default(),
        &good_update,
    );

    test_write(&good_update, &good_update_wire)?;

    test_parse_error_with_one_input_bytes_reader::<
        BgpMessage,
        &mut BgpParsingContext,
        BgpMessageParsingError,
    >(
        &bad_multicast_nlri_wire,
        &mut BgpParsingContext::new(
            true,
            HashMap::new(),
            HashMap::new(),
            true,
            false,
            false,
            false,
        ),
        &invalid_nlri_address,
    );

    test_parsed_completely_with_one_input_bytes_reader(
        &bad_multicast_nlri_wire,
        &mut BgpParsingContext::new(
            true,
            HashMap::new(),
            HashMap::new(),
            false,
            false,
            false,
            false,
        ),
        &good_update_without_multicast,
    );
    Ok(())
}

#[test]
fn test_update_bad_length() -> Result<(), BgpMessageWritingError> {
    let bad_withdraw_length_short_wire = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x40, 0x02, 0x00, 0x07, 0x18, 0xac, 0x10, 0x03, 0x18, 0xac, 0x10, 0x04, 0x00,
        0x19, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00, 0x0a, 0x02, 0x02, 0x00, 0x00, 0x00, 0xc8,
        0x00, 0x00, 0x00, 0x64, 0x40, 0x03, 0x04, 0xac, 0x10, 0x00, 0x14, 0x18, 0xac, 0x10, 0x01,
        0x18, 0xac, 0x10, 0x02,
    ];

    let bad_withdraw_length_short = BgpMessageParsingError::BgpUpdateMessageParsingError(
        BgpUpdateMessageParsingError::Ipv4PrefixError(Ipv4PrefixParsingError::Parse(
            ParseError::UnexpectedEof {
                offset: 26,
                needed: 3,
                available: 2,
            },
        )),
    );

    test_parse_error_with_one_input_bytes_reader::<
        BgpMessage,
        &mut BgpParsingContext,
        BgpMessageParsingError,
    >(
        &bad_withdraw_length_short_wire,
        &mut BgpParsingContext::default(),
        &bad_withdraw_length_short,
    );
    Ok(())
}

/// MP_REACH(BgpLs) was silently dropped after BGP_LS_ATTRIBUTE
/// See https://github.com/NetGauze/NetGauze/pull/518
#[test]
fn test_bgp_ls_attribute_does_not_swallow_subsequent_attributes()
-> Result<(), BgpMessageWritingError> {
    let junos_bgp_ls_update: &[u8] = &[
        // BGP header
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, //
        0x00, 0xdf, // length = 223
        0x02, // type = UPDATE
        // Withdrawn routes length
        0x00, 0x00, //
        // Total path attribute length = 200
        0x00, 0xc8, //
        // PA: Origin (IGP)
        0x40, 0x01, 0x01, 0x00, //
        // PA: AS_PATH (empty as4)
        0x40, 0x02, 0x00, //
        // PA: LOCAL_PREF = 100
        0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, //
        // PA: BGP_LS_ATTRIBUTE (TLV 29), extended-length=5,
        //NodeFlagBits TLV 1024
        0x90, 0x1d, 0x00, 0x05, 0x04, 0x00, 0x00, 0x01, 0x00, //
        // PA: MP_REACH_NLRI (TLV 14), extended-length, length 173
        0x90, 0x0e, 0x00, 0xad, //
        // AFI=16388 (BGP-LS), SAFI=71, NextHopLen=4, NextHop=100.100.100.1,
        // Reserved
        0x40, 0x04, 0x47, 0x04, 0x64, 0x64, 0x64, 0x01, 0x00, //
        //   NLRI #1: Node NLRI for 100.100.100.1
        0x00, 0x01, 0x00, 0x25, //
        0x03, // ProtocolID OSPFv2
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Identifier
        0x01, 0x00, 0x00, 0x18, // Local Node Descriptors TLV
        0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8, // AS = 65000
        0x02, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // Area = 0
        0x02, 0x03, 0x00, 0x04, 0x64, 0x64, 0x64, 0x01, // IGP Router-ID = 100.100.100.1
        //   NLRIs #2-#4: same shape with router-ids 100.100.100.2/3/255
        0x00, 0x01, 0x00, 0x25, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x18, 0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8, 0x02, 0x02, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x03, 0x00, 0x04, 0x64, 0x64, 0x64, 0x02, //
        0x00, 0x01, 0x00, 0x25, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x18, 0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8, 0x02, 0x02, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x03, 0x00, 0x04, 0x64, 0x64, 0x64, 0x03, //
        0x00, 0x01, 0x00, 0x25, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x18, 0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8, 0x02, 0x02, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x03, 0x00, 0x04, 0x64, 0x64, 0x64, 0xff, //
    ];

    let expected_update = BgpMessage::Update(BgpUpdateMessage::new(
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
                false,
                PathAttributeValue::AsPath(AsPath::as4_path_segments([])),
            )
            .unwrap(),
            PathAttribute::from(
                false,
                true,
                false,
                false,
                PathAttributeValue::LocalPreference(LocalPreference::new(100)),
            )
            .unwrap(),
            PathAttribute::from(
                true,
                false,
                false,
                true,
                PathAttributeValue::BgpLs(BgpLsAttribute::new(vec![
                    BgpLsAttributeValue::NodeFlagBits {
                        overload: false,
                        attached: false,
                        external: false,
                        abr: false,
                        router: false,
                        v6: false,
                    },
                ])),
            )
            .unwrap(),
            PathAttribute::from(
                true,
                false,
                false,
                true,
                PathAttributeValue::MpReach(MpReach::BgpLs {
                    next_hop: IpAddr::from_str("100.100.100.1").unwrap(),
                    next_hop_local: None,
                    nlri: Box::new([
                        BgpLsNlri::new(
                            None,
                            BgpLsNlriValue::Node(BgpLsNlriNode::new(
                                BgpLsProtocolId::OspfV2,
                                0,
                                BgpLsLocalNodeDescriptors::new(BgpLsNodeDescriptors::new(vec![
                                    BgpLsNodeDescriptorSubTlv::AutonomousSystem(65000),
                                    BgpLsNodeDescriptorSubTlv::OspfAreaId(0),
                                    BgpLsNodeDescriptorSubTlv::IgpRouterId(Box::new([
                                        100, 100, 100, 1,
                                    ])),
                                ])),
                            )),
                        ),
                        BgpLsNlri::new(
                            None,
                            BgpLsNlriValue::Node(BgpLsNlriNode::new(
                                BgpLsProtocolId::OspfV2,
                                0,
                                BgpLsLocalNodeDescriptors::new(BgpLsNodeDescriptors::new(vec![
                                    BgpLsNodeDescriptorSubTlv::AutonomousSystem(65000),
                                    BgpLsNodeDescriptorSubTlv::OspfAreaId(0),
                                    BgpLsNodeDescriptorSubTlv::IgpRouterId(Box::new([
                                        100, 100, 100, 2,
                                    ])),
                                ])),
                            )),
                        ),
                        BgpLsNlri::new(
                            None,
                            BgpLsNlriValue::Node(BgpLsNlriNode::new(
                                BgpLsProtocolId::OspfV2,
                                0,
                                BgpLsLocalNodeDescriptors::new(BgpLsNodeDescriptors::new(vec![
                                    BgpLsNodeDescriptorSubTlv::AutonomousSystem(65000),
                                    BgpLsNodeDescriptorSubTlv::OspfAreaId(0),
                                    BgpLsNodeDescriptorSubTlv::IgpRouterId(Box::new([
                                        100, 100, 100, 3,
                                    ])),
                                ])),
                            )),
                        ),
                        BgpLsNlri::new(
                            None,
                            BgpLsNlriValue::Node(BgpLsNlriNode::new(
                                BgpLsProtocolId::OspfV2,
                                0,
                                BgpLsLocalNodeDescriptors::new(BgpLsNodeDescriptors::new(vec![
                                    BgpLsNodeDescriptorSubTlv::AutonomousSystem(65000),
                                    BgpLsNodeDescriptorSubTlv::OspfAreaId(0),
                                    BgpLsNodeDescriptorSubTlv::IgpRouterId(Box::new([
                                        100, 100, 100, 255,
                                    ])),
                                ])),
                            )),
                        ),
                    ]),
                }),
            )
            .unwrap(),
        ],
        vec![],
    ));

    let mut ctx = BgpParsingContext::default();

    test_parsed_completely_with_one_input_bytes_reader(
        junos_bgp_ls_update,
        &mut ctx,
        &expected_update,
    );
    test_write(&expected_update, junos_bgp_ls_update)?;
    Ok(())
}

/// A malformed attribute must not affect the ones around it, wherever in the
/// attribute the error is and whatever its position in the update is.
#[test]
fn test_malformed_path_attributes_are_skipped() {
    const ORIGIN: [u8; 4] = [0x40, 0x01, 0x01, 0x00];
    const LOCAL_PREF: [u8; 7] = [0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64];
    let malformed: [(&str, &[u8]); 12] = [
        ("origin with undefined value", &[0x40, 1, 1, 9]),
        ("origin with bad length", &[0x40, 1, 2, 0, 0]),
        ("next hop too short", &[0x40, 3, 3, 10, 0, 0]),
        ("med too long", &[0x80, 4, 5, 0, 0, 0, 0, 1]),
        ("med with bad flags", &[0x40, 4, 4, 0, 0, 0, 1]),
        ("atomic aggregate with a value", &[0x40, 6, 2, 0, 0]),
        ("truncated community", &[0xc0, 8, 3, 0, 1, 0]),
        ("truncated originator", &[0x80, 9, 3, 10, 0, 0]),
        ("truncated extended community", &[0xc0, 16, 3, 0, 2, 0]),
        (
            "undefined AFI in MP_REACH",
            &[0x80, 14, 4, 0xff, 0xf0, 1, 0],
        ),
        (
            "undefined AFI in MP_UNREACH, extended length",
            &[0x90, 15, 0, 3, 0xff, 0xf0, 1],
        ),
        (
            "bad length of the next hop in MP_REACH",
            &[0x80, 14, 7, 0, 1, 128, 1, 9, 0, 0],
        ),
    ];
    let expected = [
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
            false,
            PathAttributeValue::LocalPreference(LocalPreference::new(100)),
        )
        .unwrap(),
    ];
    for (name, attribute) in malformed {
        for attributes in [
            [attribute, &ORIGIN, &LOCAL_PREF].concat(),
            [&ORIGIN, attribute, &LOCAL_PREF].concat(),
            [&ORIGIN, &LOCAL_PREF[..], attribute].concat(),
        ] {
            let mut wire = vec![0x00, 0x00, 0x00, attributes.len() as u8];
            wire.extend(attributes);
            let mut ctx = BgpParsingContext::new(
                true,
                HashMap::new(),
                HashMap::new(),
                true,
                true,
                true,
                false,
            );
            let update = BgpUpdateMessage::parse(&mut SliceReader::new(&wire), &mut ctx);
            assert_eq!(
                update.as_ref().map(|update| update.path_attributes()),
                Ok(&expected[..]),
                "{name}: {wire:02x?}"
            );
            assert_eq!(ctx.parsing_errors().path_attr_errors().len(), 1, "{name}");
        }
    }
}

/// RFC 7606 Section 4: the NLRI must be found even if the attributes preceding
/// it exceed the Total Attribute Length.
#[test]
fn test_path_attribute_longer_than_update() {
    let malformed: [(&str, &[u8]); 5] = [
        ("communities", &[0xc0, 8, 0xff, 0, 1, 0, 1]),
        ("aggregator", &[0xc0, 7, 0xff, 0, 0, 0, 1, 10, 0, 0, 1]),
        ("atomic aggregate", &[0x40, 6, 1]),
        ("missing length", &[0x40, 6]),
        ("missing type", &[0x40]),
    ];
    for (name, attribute) in malformed {
        let attributes = [&[0x40, 0x01, 0x01, 0x00], attribute].concat();
        let mut wire = vec![0x00, 0x00, 0x00, attributes.len() as u8];
        wire.extend(attributes);
        wire.extend([0x18, 0x0a, 0x00, 0x01]);
        let mut ctx = BgpParsingContext::new(
            true,
            HashMap::new(),
            HashMap::new(),
            true,
            true,
            true,
            false,
        );
        let update = BgpUpdateMessage::parse(&mut SliceReader::new(&wire), &mut ctx);
        let expected = BgpUpdateMessage::new(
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
            ],
            vec![Ipv4UnicastAddress::new_no_path_id(
                Ipv4Unicast::from_net(Ipv4Net::from_str("10.0.1.0/24").unwrap()).unwrap(),
            )],
        );
        assert_eq!(update.as_ref(), Ok(&expected), "{name}");
        // The error that is always handled as "treat-as-withdraw"
        assert!(
            matches!(
                ctx.parsing_errors().path_attr_errors().last(),
                Some(PathAttributeParsingError::Parse(
                    ParseError::UnexpectedEof { .. }
                ))
            ),
            "{name}"
        );
    }
}

/// Helper to build a BGP UPDATE wire message from withdrawn, path attribute,
/// and NLRI bytes.
fn build_bgp_update_wire(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let total_len = 19 + 2 + withdrawn.len() + 2 + attrs.len() + nlri.len();
    let mut wire = Vec::with_capacity(total_len);
    wire.extend_from_slice(&[0xff; 16]);
    wire.extend_from_slice(&(total_len as u16).to_be_bytes());
    wire.push(0x02); // UPDATE
    wire.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    wire.extend_from_slice(withdrawn);
    wire.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    wire.extend_from_slice(attrs);
    wire.extend_from_slice(nlri);
    wire
}

/// RFC 4271 Section 4.3 & Section 5.1.2, RFC 4760 Section 3:
/// AS_PATH is mandatory whenever an UPDATE advertises reachable routes
/// (either via the IPv4 NLRI field or via MP_REACH_NLRI).
#[test]
fn test_update_missing_as_path_rejected_in_strict_mode() {
    const ORIGIN: &[u8] = &[0x40, 0x01, 0x01, 0x00];
    const NEXT_HOP: &[u8] = &[0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x01];
    // Optional transitive AS4_PATH (type 17) is not a substitute for AS_PATH
    const AS4_PATH: &[u8] = &[0xc0, 0x11, 0x06, 0x02, 0x01, 0x00, 0x01, 0x00, 0x00];
    // MP_REACH_NLRI for IPv6 unicast 2001:db8::/32
    const MP_REACH_V6: &[u8] = &[
        0x80, 0x0e, 0x1a, 0x00, 0x02, 0x01, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x20, 0x01, 0x0d, 0xb8,
    ];
    const IPV4_PREFIX: &[u8] = &[0x18, 0x0a, 0x00, 0x01]; // 10.0.1.0/24

    let cases: [(&str, Vec<u8>, usize); 5] = [
        (
            "IPv4 NLRI with ORIGIN and NEXT_HOP, no AS_PATH",
            build_bgp_update_wire(&[], &[ORIGIN, NEXT_HOP].concat(), IPV4_PREFIX),
            23,
        ),
        (
            "IPv4 NLRI with empty path attributes",
            build_bgp_update_wire(&[], &[], IPV4_PREFIX),
            23,
        ),
        (
            "withdrawn routes and IPv4 NLRI, no AS_PATH",
            build_bgp_update_wire(IPV4_PREFIX, &[ORIGIN, NEXT_HOP].concat(), IPV4_PREFIX),
            27,
        ),
        (
            "IPv4 NLRI with AS4_PATH only, no AS_PATH",
            build_bgp_update_wire(&[], &[ORIGIN, NEXT_HOP, AS4_PATH].concat(), IPV4_PREFIX),
            23,
        ),
        (
            "MP_REACH_NLRI with ORIGIN, no AS_PATH",
            build_bgp_update_wire(&[], &[ORIGIN, MP_REACH_V6].concat(), &[]),
            23,
        ),
    ];

    for (name, wire, expected_offset) in cases {
        let expected_err = BgpMessageParsingError::BgpUpdateMessageParsingError(
            BgpUpdateMessageParsingError::MissingWellKnownAttribute {
                offset: expected_offset,
                attribute: PathAttributeType::AsPath,
            },
        );
        test_parse_error_with_one_input_bytes_reader::<
            BgpMessage,
            &mut BgpParsingContext,
            BgpMessageParsingError,
        >(&wire, &mut BgpParsingContext::default(), &expected_err);

        // In tolerant mode (used by bgp-speaker for RFC 7606), parsing still
        // succeeds so the caller can apply treat-as-withdraw.
        let mut tolerant_ctx = BgpParsingContext::new(
            true,
            HashMap::new(),
            HashMap::new(),
            false,
            false,
            false,
            false,
        );
        let parsed = BgpMessage::parse(&mut SliceReader::new(&wire), &mut tolerant_ctx);
        assert!(parsed.is_ok(), "{name} should decode in tolerant mode");
    }

    // RFC 4271 Section 6.3: Notification Data carries the missing attribute
    // type code.
    let notif: UpdateMessageError = BgpUpdateMessageParsingError::MissingWellKnownAttribute {
        offset: 23,
        attribute: PathAttributeType::AsPath,
    }
    .into();
    assert_eq!(
        notif,
        UpdateMessageError::MissingWellKnownAttribute {
            value: Box::new([PathAttributeType::AsPath as u8]),
        }
    );
}

/// Empty UPDATEs (End-of-RIB), withdrawal-only UPDATEs (IPv4 or MP_UNREACH),
/// and valid UPDATEs carrying AS_PATH (including empty iBGP AS_PATH) must
/// succeed in strict mode.
#[test]
fn test_update_as_path_exempt_and_valid_cases() {
    const ORIGIN: &[u8] = &[0x40, 0x01, 0x01, 0x00];
    const EMPTY_AS_PATH: &[u8] = &[0x40, 0x02, 0x00];
    const AS_PATH: &[u8] = &[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8];
    const NEXT_HOP: &[u8] = &[0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x01];
    const IPV4_PREFIX: &[u8] = &[0x18, 0x0a, 0x00, 0x01];
    // MP_UNREACH_NLRI withdrawing IPv6 unicast 2001:db8::/32
    const MP_UNREACH_WITHDRAW: &[u8] = &[
        0x80, 0x0f, 0x08, 0x00, 0x02, 0x01, 0x20, 0x20, 0x01, 0x0d, 0xb8,
    ];
    // MP_UNREACH_NLRI End-of-RIB for IPv6 unicast (empty withdrawn routes)
    const MP_UNREACH_EOR: &[u8] = &[0x80, 0x0f, 0x03, 0x00, 0x02, 0x01];
    // MP_REACH_NLRI advertising IPv6 unicast 2001:db8::/32
    const MP_REACH_V6: &[u8] = &[
        0x80, 0x0e, 0x1a, 0x00, 0x02, 0x01, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x20, 0x01, 0x0d, 0xb8,
    ];

    let ipv4_prefix = Ipv4UnicastAddress::new_no_path_id(
        Ipv4Unicast::from_net(Ipv4Net::from_str("10.0.1.0/24").unwrap()).unwrap(),
    );
    let ipv6_prefix = Ipv6UnicastAddress::new(
        None,
        Ipv6Unicast::from_net(Ipv6Net::from_str("2001:db8::/32").unwrap()).unwrap(),
    );

    // 1. Empty UPDATE (IPv4 End-of-RIB) without AS_PATH
    let empty_wire = build_bgp_update_wire(&[], &[], &[]);
    let empty_expected = BgpMessage::Update(BgpUpdateMessage::new(vec![], vec![], vec![]));
    test_parsed_completely_with_one_input_bytes_reader(
        &empty_wire,
        &mut BgpParsingContext::default(),
        &empty_expected,
    );

    // 2. IPv4 withdrawal-only UPDATE without AS_PATH
    let withdraw_wire = build_bgp_update_wire(IPV4_PREFIX, &[], &[]);
    let withdraw_expected =
        BgpMessage::Update(BgpUpdateMessage::new(vec![ipv4_prefix], vec![], vec![]));
    test_parsed_completely_with_one_input_bytes_reader(
        &withdraw_wire,
        &mut BgpParsingContext::default(),
        &withdraw_expected,
    );

    // 3. MP_UNREACH_NLRI withdrawal-only UPDATE without AS_PATH
    let mp_unreach_wire = build_bgp_update_wire(&[], MP_UNREACH_WITHDRAW, &[]);
    let mp_unreach_expected = BgpMessage::Update(BgpUpdateMessage::new(
        vec![],
        vec![
            PathAttribute::from(
                true,
                false,
                false,
                false,
                PathAttributeValue::MpUnreach(MpUnreach::Ipv6Unicast {
                    nlri: Box::new([ipv6_prefix]),
                }),
            )
            .unwrap(),
        ],
        vec![],
    ));
    test_parsed_completely_with_one_input_bytes_reader(
        &mp_unreach_wire,
        &mut BgpParsingContext::default(),
        &mp_unreach_expected,
    );

    // 4. MP_UNREACH_NLRI End-of-RIB without AS_PATH
    let mp_eor_wire = build_bgp_update_wire(&[], MP_UNREACH_EOR, &[]);
    let mp_eor_expected = BgpMessage::Update(BgpUpdateMessage::new(
        vec![],
        vec![
            PathAttribute::from(
                true,
                false,
                false,
                false,
                PathAttributeValue::MpUnreach(MpUnreach::Ipv6Unicast { nlri: Box::new([]) }),
            )
            .unwrap(),
        ],
        vec![],
    ));
    test_parsed_completely_with_one_input_bytes_reader(
        &mp_eor_wire,
        &mut BgpParsingContext::default(),
        &mp_eor_expected,
    );

    // 5. IPv4 UPDATE with empty AS_PATH (iBGP)
    let ibgp_wire = build_bgp_update_wire(
        &[],
        &[ORIGIN, EMPTY_AS_PATH, NEXT_HOP].concat(),
        IPV4_PREFIX,
    );
    let ibgp_expected = BgpMessage::Update(BgpUpdateMessage::new(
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
                false,
                PathAttributeValue::AsPath(AsPath::as4_path_segments([])),
            )
            .unwrap(),
            PathAttribute::from(
                false,
                true,
                false,
                false,
                PathAttributeValue::NextHop(NextHop::new(Ipv4Addr::new(10, 0, 0, 1))),
            )
            .unwrap(),
        ],
        vec![ipv4_prefix],
    ));
    test_parsed_completely_with_one_input_bytes_reader(
        &ibgp_wire,
        &mut BgpParsingContext::default(),
        &ibgp_expected,
    );

    // 6. IPv4 UPDATE with non-empty AS_PATH
    let ebgp_wire = build_bgp_update_wire(&[], &[ORIGIN, AS_PATH, NEXT_HOP].concat(), IPV4_PREFIX);
    let ebgp_expected = BgpMessage::Update(BgpUpdateMessage::new(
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
                false,
                PathAttributeValue::AsPath(AsPath::as4_path_segments([As4PathSegment::new(
                    AsPathSegmentType::AsSequence,
                    [65000],
                )])),
            )
            .unwrap(),
            PathAttribute::from(
                false,
                true,
                false,
                false,
                PathAttributeValue::NextHop(NextHop::new(Ipv4Addr::new(10, 0, 0, 1))),
            )
            .unwrap(),
        ],
        vec![ipv4_prefix],
    ));
    test_parsed_completely_with_one_input_bytes_reader(
        &ebgp_wire,
        &mut BgpParsingContext::default(),
        &ebgp_expected,
    );

    // 7. MP_REACH_NLRI UPDATE with AS_PATH
    let mp_reach_wire = build_bgp_update_wire(&[], &[ORIGIN, AS_PATH, MP_REACH_V6].concat(), &[]);
    let mp_reach_expected = BgpMessage::Update(BgpUpdateMessage::new(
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
                false,
                PathAttributeValue::AsPath(AsPath::as4_path_segments([As4PathSegment::new(
                    AsPathSegmentType::AsSequence,
                    [65000],
                )])),
            )
            .unwrap(),
            PathAttribute::from(
                true,
                false,
                false,
                false,
                PathAttributeValue::MpReach(MpReach::Ipv6Unicast {
                    next_hop_global: Ipv6Addr::from_str("2001:db8::1").unwrap(),
                    next_hop_local: None,
                    nlri: Box::new([ipv6_prefix]),
                }),
            )
            .unwrap(),
        ],
        vec![],
    ));
    test_parsed_completely_with_one_input_bytes_reader(
        &mp_reach_wire,
        &mut BgpParsingContext::default(),
        &mp_reach_expected,
    );
}
