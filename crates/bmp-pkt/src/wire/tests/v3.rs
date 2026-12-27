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

use crate::iana::*;
use crate::v3::*;
use crate::wire::deserializer::v3::*;
use crate::wire::deserializer::{BmpMessageParsingError, BmpParsingContext};
use crate::wire::serializer::BmpMessageWritingError;
use crate::wire::serializer::v3::*;
use crate::{BmpMessage, BmpPeerType, CounterU32, GaugeU64, PeerHeader};
use chrono::{TimeZone, Utc};
use ipnet::{Ipv4Net, Ipv6Net};
use netgauze_bgp_pkt::BgpMessage;
use netgauze_bgp_pkt::capabilities::{
    BgpCapability, ExtendedNextHopEncoding, ExtendedNextHopEncodingCapability,
    FourOctetAsCapability, MultiProtocolExtensionsCapability,
};
use netgauze_bgp_pkt::community::{
    Community, ExtendedCommunity, TransitiveTwoOctetExtendedCommunity,
};
use netgauze_bgp_pkt::iana::{BgpMessageType, PathAttributeType};
use netgauze_bgp_pkt::nlri::{
    Ipv4NlriMplsLabelsAddress, Ipv4Unicast, Ipv4UnicastAddress, Ipv6Unicast, Ipv6UnicastAddress,
    MplsLabel, RouteDistinguisher,
};
use netgauze_bgp_pkt::notification::{BgpNotificationMessage, CeaseError};
use netgauze_bgp_pkt::open::{BgpOpenMessage, BgpOpenMessageParameter};
use netgauze_bgp_pkt::path_attribute::{
    As4PathSegment, AsPath, AsPathSegmentType, Communities, ExtendedCommunities, LocalPreference,
    MpReach, MpUnreach, MultiExitDiscriminator, NextHop, Origin, PathAttribute, PathAttributeValue,
};
use netgauze_bgp_pkt::update::BgpUpdateMessage;
use netgauze_bgp_pkt::wire::deserializer::nlri::RouteDistinguisherParsingError;
use netgauze_bgp_pkt::wire::deserializer::update::BgpUpdateMessageParsingError;
use netgauze_bgp_pkt::wire::deserializer::{BgpMessageParsingError, BgpParsingContext};
use netgauze_iana::address_family::{AddressFamily, AddressType};
use netgauze_parse_utils::error::ParseError;
use netgauze_parse_utils::test_helpers::{
    test_parse_error_bytes_reader, test_parse_error_with_one_input_bytes_reader,
    test_parsed_completely_bytes_reader, test_parsed_completely_with_one_input_bytes_reader,
    test_write,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[test]
fn test_peer_type() -> Result<(), PeerHeaderWritingError> {
    let good_global_instance_ipv4_wire = [0x00, 0x00];
    let good_global_instance_ipv6_wire = [0x00, 0x80];
    let good_global_instance_post_wire = [0x00, 0x40];
    let good_global_asn2_wire = [0x00, 0x20];
    let good_global_adj_out_wire = [0x00, 0x10];
    let good_rd_instance_all_wire = [0x01, 0xf0];
    let good_local_instance_all_wire = [0x02, 0xf0];
    let good_loc_rib_instance_wire = [0x03, 0x00];
    let good_loc_rib_instance_filtered_wire = [0x03, 0x80];
    let good_experimental_251_wire = [0xfb, 0xff];
    let good_experimental_252_wire = [0xfc, 0xff];
    let good_experimental_253_wire = [0xfd, 0xff];
    let good_experimental_254_wire = [0xfe, 0xff];
    let bad_eof_wire = [0x00];
    let bad_reserved_wire = [0xff, 0xff];

    let good_global_instance_ipv4 = BmpPeerType::GlobalInstancePeer {
        ipv6: false,
        post_policy: false,
        asn2: false,
        adj_rib_out: false,
    };
    let good_global_instance_ipv6 = BmpPeerType::GlobalInstancePeer {
        ipv6: true,
        post_policy: false,
        asn2: false,
        adj_rib_out: false,
    };

    let good_global_instance_post = BmpPeerType::GlobalInstancePeer {
        ipv6: false,
        post_policy: true,
        asn2: false,
        adj_rib_out: false,
    };

    let good_global_asn2 = BmpPeerType::GlobalInstancePeer {
        ipv6: false,
        post_policy: false,
        asn2: true,
        adj_rib_out: false,
    };

    let good_global_adj_out = BmpPeerType::GlobalInstancePeer {
        ipv6: false,
        post_policy: false,
        asn2: false,
        adj_rib_out: true,
    };

    let good_rd_instance_all = BmpPeerType::RdInstancePeer {
        ipv6: true,
        post_policy: true,
        asn2: true,
        adj_rib_out: true,
    };

    let good_local_instance_all = BmpPeerType::LocalInstancePeer {
        ipv6: true,
        post_policy: true,
        asn2: true,
        adj_rib_out: true,
    };

    let good_loc_rib_instance = BmpPeerType::LocRibInstancePeer { filtered: false };
    let good_loc_rib_instance_filtered = BmpPeerType::LocRibInstancePeer { filtered: true };

    let good_experimental_251 = BmpPeerType::Experimental251 { flags: 0xff };
    let good_experimental_252 = BmpPeerType::Experimental252 { flags: 0xff };
    let good_experimental_253 = BmpPeerType::Experimental253 { flags: 0xff };
    let good_experimental_254 = BmpPeerType::Experimental254 { flags: 0xff };

    let bad_eof = BmpPeerTypeParsingError::Parse(ParseError::UnexpectedEof {
        offset: 1,
        needed: 1,
        available: 0,
    });
    let bad_reserved = BmpPeerTypeParsingError::UndefinedBmpPeerTypeCode {
        offset: 0,
        code: 0xff,
    };

    test_parsed_completely_bytes_reader(
        &good_global_instance_ipv4_wire,
        &good_global_instance_ipv4,
    );
    test_parsed_completely_bytes_reader(
        &good_global_instance_ipv6_wire,
        &good_global_instance_ipv6,
    );
    test_parsed_completely_bytes_reader(
        &good_global_instance_post_wire,
        &good_global_instance_post,
    );
    test_parsed_completely_bytes_reader(&good_global_asn2_wire, &good_global_asn2);
    test_parsed_completely_bytes_reader(&good_global_adj_out_wire, &good_global_adj_out);
    test_parsed_completely_bytes_reader(&good_rd_instance_all_wire, &good_rd_instance_all);
    test_parsed_completely_bytes_reader(&good_loc_rib_instance_wire, &good_loc_rib_instance);
    test_parsed_completely_bytes_reader(&good_local_instance_all_wire, &good_local_instance_all);
    test_parsed_completely_bytes_reader(
        &good_loc_rib_instance_filtered_wire,
        &good_loc_rib_instance_filtered,
    );
    test_parsed_completely_bytes_reader(&good_experimental_251_wire, &good_experimental_251);
    test_parsed_completely_bytes_reader(&good_experimental_252_wire, &good_experimental_252);
    test_parsed_completely_bytes_reader(&good_experimental_253_wire, &good_experimental_253);
    test_parsed_completely_bytes_reader(&good_experimental_254_wire, &good_experimental_254);
    test_parse_error_bytes_reader::<BmpPeerType, BmpPeerTypeParsingError>(&bad_eof_wire, &bad_eof);
    test_parse_error_bytes_reader::<BmpPeerType, BmpPeerTypeParsingError>(
        &bad_reserved_wire,
        &bad_reserved,
    );

    test_write(&good_global_instance_ipv4, &good_global_instance_ipv4_wire)?;
    test_write(&good_global_instance_ipv6, &good_global_instance_ipv6_wire)?;
    test_write(&good_global_instance_post, &good_global_instance_post_wire)?;
    test_write(&good_global_asn2, &good_global_asn2_wire)?;
    test_write(&good_global_adj_out, &good_global_adj_out_wire)?;
    test_write(&good_rd_instance_all, &good_rd_instance_all_wire)?;
    test_write(&good_local_instance_all, &good_local_instance_all_wire)?;
    test_write(&good_loc_rib_instance, &good_loc_rib_instance_wire)?;
    test_write(
        &good_loc_rib_instance_filtered,
        &good_loc_rib_instance_filtered_wire,
    )?;
    test_write(&good_experimental_251, &good_experimental_251_wire)?;
    test_write(&good_experimental_252, &good_experimental_252_wire)?;
    test_write(&good_experimental_253, &good_experimental_253_wire)?;
    test_write(&good_experimental_254, &good_experimental_254_wire)?;
    Ok(())
}

#[test]
fn test_peer_header() -> Result<(), PeerHeaderWritingError> {
    let good_ipv4_wire = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0xb0, 0xdb, 0x10, 0x00, 0x00, 0x00, 0x00,
    ];
    let good_ipv6_wire = [
        0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c,
    ];
    let good_post_policy_wire = [
        0x02, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c,
    ];
    let good_adj_rip_out_wire = [
        0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c,
    ];
    let good_asn2_wire = [
        0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c,
    ];
    let good_filtered_wire = [
        0x03, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let bad_eof_wire = [0x03, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    let good_ipv4 = PeerHeader::new(
        BmpPeerType::GlobalInstancePeer {
            ipv6: false,
            post_policy: false,
            asn2: false,
            adj_rib_out: false,
        },
        None,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 20))),
        200,
        Ipv4Addr::new(172, 16, 0, 20),
        Some(Utc.with_ymd_and_hms(2023, 1, 1, 1, 0, 0).unwrap()),
    );

    let good_ipv6 = PeerHeader::new(
        BmpPeerType::RdInstancePeer {
            ipv6: true,
            post_policy: false,
            asn2: false,
            adj_rib_out: false,
        },
        Some(RouteDistinguisher::As2Administrator { asn2: 0, number: 1 }),
        Some(IpAddr::V6(Ipv6Addr::from_str("2001:db8::ac10:14").unwrap())),
        200,
        Ipv4Addr::new(172, 16, 0, 20),
        Some(Utc.timestamp_opt(1664656357, 746092000).unwrap()),
    );

    let good_post_policy = PeerHeader::new(
        BmpPeerType::LocalInstancePeer {
            ipv6: true,
            post_policy: true,
            asn2: false,
            adj_rib_out: false,
        },
        None,
        Some(IpAddr::V6(Ipv6Addr::from_str("2001:db8::ac10:14").unwrap())),
        200,
        Ipv4Addr::new(172, 16, 0, 20),
        Some(Utc.timestamp_opt(1664656357, 746092000).unwrap()),
    );

    let good_adj_rip_out = PeerHeader::new(
        BmpPeerType::GlobalInstancePeer {
            ipv6: false,
            post_policy: false,
            asn2: false,
            adj_rib_out: true,
        },
        None,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 20))),
        200,
        Ipv4Addr::new(172, 16, 0, 20),
        Some(Utc.timestamp_opt(1664656357, 746092000).unwrap()),
    );

    let good_asn2 = PeerHeader::new(
        BmpPeerType::GlobalInstancePeer {
            ipv6: false,
            post_policy: false,
            asn2: true,
            adj_rib_out: false,
        },
        None,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 20))),
        200,
        Ipv4Addr::new(172, 16, 0, 20),
        Some(Utc.timestamp_opt(1664656357, 746092000).unwrap()),
    );

    let good_filtered = PeerHeader::new(
        BmpPeerType::LocRibInstancePeer { filtered: true },
        None,
        None,
        200,
        Ipv4Addr::new(172, 16, 0, 20),
        None,
    );
    let bad_eof = PeerHeaderParsingError::Parse(ParseError::UnexpectedEof {
        offset: 10,
        needed: 16,
        available: 0,
    });

    test_parsed_completely_bytes_reader(&good_ipv4_wire, &good_ipv4);
    test_parsed_completely_bytes_reader(&good_ipv6_wire, &good_ipv6);
    test_parsed_completely_bytes_reader(&good_post_policy_wire, &good_post_policy);
    test_parsed_completely_bytes_reader(&good_adj_rip_out_wire, &good_adj_rip_out);
    test_parsed_completely_bytes_reader(&good_asn2_wire, &good_asn2);
    test_parsed_completely_bytes_reader(&good_filtered_wire, &good_filtered);
    test_parse_error_bytes_reader::<PeerHeader, PeerHeaderParsingError>(&bad_eof_wire, &bad_eof);

    test_write(&good_ipv4, &good_ipv4_wire)?;
    test_write(&good_ipv6, &good_ipv6_wire)?;
    test_write(&good_post_policy, &good_post_policy_wire)?;
    test_write(&good_adj_rip_out, &good_adj_rip_out_wire)?;
    test_write(&good_asn2, &good_asn2_wire)?;
    test_write(&good_filtered, &good_filtered_wire)?;
    Ok(())
}

#[test]
fn test_initiation_information() -> Result<(), InitiationInformationWritingError> {
    let good_string_wire = [0x00, 0x00, 0x00, 0x02, 0x41, 0x42];
    let good_sys_descr_wire = [0x00, 0x01, 0x00, 0x02, 0x41, 0x42];
    let good_sys_name_wire = [0x00, 0x02, 0x00, 0x02, 0x41, 0x42];
    let good_vrf_table_wire = [0x00, 0x03, 0x00, 0x02, 0x41, 0x42];
    let good_admin_label_wire = [0x00, 0x04, 0x00, 0x02, 0x41, 0x42];
    let good_experimental_65531_wire = [0xff, 0xfb, 0x00, 0x02, 0x01, 0x02];
    let good_experimental_65532_wire = [0xff, 0xfc, 0x00, 0x02, 0x01, 0x02];
    let good_experimental_65533_wire = [0xff, 0xfd, 0x00, 0x02, 0x01, 0x02];
    let good_experimental_65534_wire = [0xff, 0xfe, 0x00, 0x02, 0x01, 0x02];
    let bad_eof_wire = [];
    let bad_undefined_type_wire = [0xff, 0xff];

    let good_string = InitiationInformation::String("AB".into());
    let good_sys_descr = InitiationInformation::SystemDescription("AB".into());
    let good_sys_name = InitiationInformation::SystemName("AB".into());
    let good_vrf_table = InitiationInformation::VrfTableName("AB".into());
    let good_admin_label = InitiationInformation::AdminLabel("AB".into());
    let good_experimental_65531 = InitiationInformation::Experimental65531(vec![0x01, 0x02].into());
    let good_experimental_65532 = InitiationInformation::Experimental65532(vec![0x01, 0x02].into());
    let good_experimental_65533 = InitiationInformation::Experimental65533(vec![0x01, 0x02].into());
    let good_experimental_65534 = InitiationInformation::Experimental65534(vec![0x01, 0x02].into());

    let bad_eof = InitiationInformationParsingError::Parse(ParseError::UnexpectedEof {
        offset: 0,
        needed: 2,
        available: 0,
    });

    let bad_undefined_type = InitiationInformationParsingError::UndefinedType {
        offset: 0,
        code: 0xffff,
    };

    test_parsed_completely_bytes_reader(&good_string_wire, &good_string);
    test_parsed_completely_bytes_reader(&good_sys_descr_wire, &good_sys_descr);
    test_parsed_completely_bytes_reader(&good_sys_name_wire, &good_sys_name);
    test_parsed_completely_bytes_reader(&good_vrf_table_wire, &good_vrf_table);
    test_parsed_completely_bytes_reader(&good_admin_label_wire, &good_admin_label);
    test_parsed_completely_bytes_reader(&good_experimental_65531_wire, &good_experimental_65531);
    test_parsed_completely_bytes_reader(&good_experimental_65532_wire, &good_experimental_65532);
    test_parsed_completely_bytes_reader(&good_experimental_65533_wire, &good_experimental_65533);
    test_parsed_completely_bytes_reader(&good_experimental_65534_wire, &good_experimental_65534);

    test_parse_error_bytes_reader::<InitiationInformation, InitiationInformationParsingError>(
        &bad_eof_wire,
        &bad_eof,
    );
    test_parse_error_bytes_reader::<InitiationInformation, InitiationInformationParsingError>(
        &bad_undefined_type_wire,
        &bad_undefined_type,
    );

    test_write(&good_string, &good_string_wire)?;
    test_write(&good_sys_descr, &good_sys_descr_wire)?;
    test_write(&good_sys_name, &good_sys_name_wire)?;
    test_write(&good_vrf_table, &good_vrf_table_wire)?;
    test_write(&good_admin_label, &good_admin_label_wire)?;
    test_write(&good_experimental_65531, &good_experimental_65531_wire)?;
    test_write(&good_experimental_65532, &good_experimental_65532_wire)?;
    test_write(&good_experimental_65533, &good_experimental_65533_wire)?;
    test_write(&good_experimental_65534, &good_experimental_65534_wire)?;
    Ok(())
}

#[test]
fn test_initiation_message() -> Result<(), InitiationMessageWritingError> {
    let good_wire = [
        0x00, 0x01, 0x00, 0x02, 0x41, 0x42, 0x00, 0x02, 0x00, 0x02, 0x43, 0x44,
    ];
    let bad_info_wire = [0xff, 0xff];

    let good = InitiationMessage::new(vec![
        InitiationInformation::SystemDescription("AB".into()),
        InitiationInformation::SystemName("CD".into()),
    ]);

    let bad_info = InitiationMessageParsingError::InitiationInformationError(
        InitiationInformationParsingError::UndefinedType {
            offset: 0,
            code: 0xffff,
        },
    );

    test_parsed_completely_bytes_reader(&good_wire, &good);

    test_parse_error_bytes_reader::<InitiationMessage, InitiationMessageParsingError>(
        &bad_info_wire,
        &bad_info,
    );

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_value_initiation_message() -> Result<(), BmpMessageValueWritingError> {
    let good_wire = [
        0x04, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];
    let bad_information_wire = [
        0x04, 0xff, 0xff, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];

    let good = BmpMessageValue::Initiation(InitiationMessage::new(vec![
        InitiationInformation::SystemDescription("test11".into()),
        InitiationInformation::SystemName("PE2".into()),
    ]));
    let bad_information = BmpMessageValueParsingError::InitiationMessageError(
        InitiationMessageParsingError::InitiationInformationError(
            InitiationInformationParsingError::UndefinedType {
                offset: 1,
                code: 0xffff,
            },
        ),
    );
    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_parse_error_with_one_input_bytes_reader::<
        BmpMessageValue,
        &mut BmpParsingContext,
        BmpMessageValueParsingError,
    >(
        &bad_information_wire,
        &mut Default::default(),
        &bad_information,
    );
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_route_monitoring_message() -> Result<(), RouteMonitoringMessageWritingError> {
    let good_wire = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x38,
        0x02, 0x00, 0x00, 0x00, 0x1d, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00, 0x0e, 0x02, 0x03,
        0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x00, 0x00, 0x64, 0x40, 0x03, 0x04,
        0xac, 0x10, 0x00, 0x14, 0x18, 0xac, 0x10, 0x01,
    ];
    let bad_peer_header_wire = [];
    let bad_bgp_wire = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xee, 0xee,
    ];
    let bad_bgp_type_wire = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x15,
        0x03, 0x06, 0x03,
    ];

    let good = RouteMonitoringMessage::build(
        PeerHeader::new(
            BmpPeerType::GlobalInstancePeer {
                ipv6: false,
                post_policy: false,
                asn2: false,
                adj_rib_out: false,
            },
            None,
            Some(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 20))),
            200,
            Ipv4Addr::new(172, 16, 0, 20),
            Some(Utc.timestamp_opt(1664656357, 746092000).unwrap()),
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
                    PathAttributeValue::AsPath(AsPath::as4_path_segments([As4PathSegment::new(
                        AsPathSegmentType::AsSequence,
                        [100, 200, 100],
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
                Ipv4Unicast::from_net(Ipv4Net::from_str("172.16.1.0/24").unwrap()).unwrap(),
            )],
        )),
    )
    .unwrap();
    let bad_peer_header = RouteMonitoringMessageParsingError::PeerHeaderError(
        PeerHeaderParsingError::BmpPeerTypeError(BmpPeerTypeParsingError::Parse(
            ParseError::UnexpectedEof {
                offset: 0,
                needed: 1,
                available: 0,
            },
        )),
    );
    let bad_bgp = RouteMonitoringMessageParsingError::BgpMessageError(
        BgpMessageParsingError::BadMessageLength {
            offset: 58,
            length: 61166,
        },
    );
    let bad_bgp_type = RouteMonitoringMessageParsingError::RouteMonitoringMessageError {
        offset: 42,
        error: RouteMonitoringMessageError::UnexpectedMessageType(BgpMessageType::Notification),
    };

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_parse_error_with_one_input_bytes_reader::<
        RouteMonitoringMessage,
        &mut BmpParsingContext,
        RouteMonitoringMessageParsingError,
    >(
        &bad_peer_header_wire,
        &mut Default::default(),
        &bad_peer_header,
    );
    test_parse_error_with_one_input_bytes_reader::<
        RouteMonitoringMessage,
        &mut BmpParsingContext,
        RouteMonitoringMessageParsingError,
    >(&bad_bgp_wire, &mut Default::default(), &bad_bgp);
    test_parse_error_with_one_input_bytes_reader::<
        RouteMonitoringMessage,
        &mut BmpParsingContext,
        RouteMonitoringMessageParsingError,
    >(&bad_bgp_type_wire, &mut Default::default(), &bad_bgp_type);

    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_bmp_value_route_monitoring() -> Result<(), BmpMessageValueWritingError> {
    let good_wire = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00,
        0xc8, 0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        0x38, 0x02, 0x00, 0x00, 0x00, 0x1d, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00, 0x0e, 0x02,
        0x03, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x00, 0x00, 0x64, 0x40, 0x03,
        0x04, 0xac, 0x10, 0x00, 0x14, 0x18, 0xac, 0x10, 0x01,
    ];

    let bad_wire = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00,
        0xc8, 0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c, 0xff,
    ];

    let good = BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: false,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 20))),
                200,
                Ipv4Addr::new(172, 16, 0, 20),
                Some(Utc.timestamp_opt(1664656357, 746092000).unwrap()),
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
                            As4PathSegment::new(AsPathSegmentType::AsSequence, [100, 200, 100]),
                        ])),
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
                    Ipv4Unicast::from_net(Ipv4Net::from_str("172.16.1.0/24").unwrap()).unwrap(),
                )],
            )),
        )
        .unwrap(),
    );

    let bad = BmpMessageValueParsingError::RouteMonitoringMessageError(
        RouteMonitoringMessageParsingError::BgpMessageError(BgpMessageParsingError::Parse(
            ParseError::UnexpectedEof {
                offset: 43,
                needed: 16,
                available: 1,
            },
        )),
    );
    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_parse_error_with_one_input_bytes_reader::<
        BmpMessageValue,
        &mut BmpParsingContext,
        BmpMessageValueParsingError,
    >(&bad_wire, &mut Default::default(), &bad);
    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_bmp_value_peer_up_notification() -> Result<(), BmpMessageValueWritingError> {
    let good_wire = [
        0x03, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xfc,
        0x00, 0x0a, 0x00, 0x00, 0x01, 0x63, 0x3b, 0x2a, 0x42, 0x00, 0x09, 0xd9, 0xd9, 0xfc, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00,
        0xb3, 0x74, 0x8a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x00, 0x4b, 0x01, 0x04, 0xfc, 0x00, 0x00, 0xb4, 0x0a, 0x00, 0x00,
        0x03, 0x2e, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x80, 0x02, 0x02, 0x80, 0x00, 0x02,
        0x02, 0x02, 0x00, 0x02, 0x06, 0x41, 0x04, 0x00, 0x00, 0xfc, 0x00, 0x02, 0x14, 0x05, 0x12,
        0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x01, 0x00,
        0x80, 0x00, 0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x00, 0x4b, 0x01, 0x04, 0xfc, 0x00, 0x00, 0xb4, 0x0a, 0x00, 0x00,
        0x01, 0x2e, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x80, 0x02, 0x02, 0x80, 0x00, 0x02,
        0x02, 0x02, 0x00, 0x02, 0x06, 0x41, 0x04, 0x00, 0x00, 0xfc, 0x00, 0x02, 0x14, 0x05, 0x12,
        0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x01, 0x00,
        0x80, 0x00, 0x02,
    ];

    let bad_wire = [0x03, 0x00, 0x80];

    let good = BmpMessageValue::PeerUpNotification(
        PeerUpNotificationMessage::build(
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
                Some(Utc.timestamp_opt(1664821826, 645593000).unwrap()),
            ),
            Some(IpAddr::V6(Ipv6Addr::from_str("fc00::3").unwrap())),
            Some(179),
            Some(29834),
            BgpMessage::Open(BgpOpenMessage::new(
                64512,
                180,
                Ipv4Addr::new(10, 0, 0, 3),
                vec![
                    BgpOpenMessageParameter::Capabilities(Box::new([
                        BgpCapability::MultiProtocolExtensions(
                            MultiProtocolExtensionsCapability::new(AddressType::Ipv4MplsLabeledVpn),
                        ),
                    ])),
                    BgpOpenMessageParameter::Capabilities(Box::new([
                        BgpCapability::CiscoRouteRefresh,
                    ])),
                    BgpOpenMessageParameter::Capabilities(Box::new([BgpCapability::RouteRefresh])),
                    BgpOpenMessageParameter::Capabilities(Box::new([BgpCapability::FourOctetAs(
                        FourOctetAsCapability::new(64512),
                    )])),
                    BgpOpenMessageParameter::Capabilities(Box::new([
                        BgpCapability::ExtendedNextHopEncoding(
                            ExtendedNextHopEncodingCapability::new(vec![
                                ExtendedNextHopEncoding::new(
                                    AddressType::Ipv4Unicast,
                                    AddressFamily::IPv6,
                                ),
                                ExtendedNextHopEncoding::new(
                                    AddressType::Ipv4Multicast,
                                    AddressFamily::IPv6,
                                ),
                                ExtendedNextHopEncoding::new(
                                    AddressType::Ipv4MplsLabeledVpn,
                                    AddressFamily::IPv6,
                                ),
                            ]),
                        ),
                    ])),
                ],
            )),
            BgpMessage::Open(BgpOpenMessage::new(
                64512,
                180,
                Ipv4Addr::new(10, 0, 0, 1),
                vec![
                    BgpOpenMessageParameter::Capabilities(Box::new([
                        BgpCapability::MultiProtocolExtensions(
                            MultiProtocolExtensionsCapability::new(AddressType::Ipv4MplsLabeledVpn),
                        ),
                    ])),
                    BgpOpenMessageParameter::Capabilities(Box::new([
                        BgpCapability::CiscoRouteRefresh,
                    ])),
                    BgpOpenMessageParameter::Capabilities(Box::new([BgpCapability::RouteRefresh])),
                    BgpOpenMessageParameter::Capabilities(Box::new([BgpCapability::FourOctetAs(
                        FourOctetAsCapability::new(64512),
                    )])),
                    BgpOpenMessageParameter::Capabilities(Box::new([
                        BgpCapability::ExtendedNextHopEncoding(
                            ExtendedNextHopEncodingCapability::new(vec![
                                ExtendedNextHopEncoding::new(
                                    AddressType::Ipv4Unicast,
                                    AddressFamily::IPv6,
                                ),
                                ExtendedNextHopEncoding::new(
                                    AddressType::Ipv4Multicast,
                                    AddressFamily::IPv6,
                                ),
                                ExtendedNextHopEncoding::new(
                                    AddressType::Ipv4MplsLabeledVpn,
                                    AddressFamily::IPv6,
                                ),
                            ]),
                        ),
                    ])),
                ],
            )),
            vec![],
        )
        .unwrap(),
    );

    let bad = BmpMessageValueParsingError::PeerUpNotificationMessageError(
        PeerUpNotificationMessageParsingError::PeerHeaderError(
            PeerHeaderParsingError::RouteDistinguisherError(RouteDistinguisherParsingError::Parse(
                ParseError::UnexpectedEof {
                    offset: 3,
                    needed: 2,
                    available: 0,
                },
            )),
        ),
    );
    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_parse_error_with_one_input_bytes_reader::<
        BmpMessageValue,
        &mut BmpParsingContext,
        BmpMessageValueParsingError,
    >(&bad_wire, &mut Default::default(), &bad);

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_peer_up_loc_rib_notification() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x03, 0x00, 0x00, 0x00, 0x9a, 0x03, 0x03, 0x80, 0x00, 0x00, 0xfb, 0xf3, 0x00, 0x00, 0x00,
        0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x00, 0x02, 0x3d, 0x64, 0x5a, 0x2d, 0x87, 0x00,
        0x00, 0x94, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x2b, 0x01, 0x04, 0x5b, 0xa0,
        0x00, 0xb4, 0xc0, 0x00, 0x02, 0x3d, 0x0e, 0x02, 0x0c, 0x41, 0x04, 0x00, 0x01, 0x00, 0x01,
        0x01, 0x04, 0x00, 0x02, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x2b, 0x01, 0x04, 0x5b, 0xa0, 0x00, 0xb4,
        0xc0, 0x00, 0x02, 0x3d, 0x0e, 0x02, 0x0c, 0x41, 0x04, 0x00, 0x01, 0x00, 0x01, 0x01, 0x04,
        0x00, 0x02, 0x00, 0x01,
    ];

    let good = BmpMessage::V3(BmpMessageValue::PeerUpNotification(
        PeerUpNotificationMessage::build(
            PeerHeader::new(
                BmpPeerType::LocRibInstancePeer { filtered: true },
                Some(RouteDistinguisher::As2Administrator {
                    asn2: 64499,
                    number: 71,
                }),
                None,
                65537,
                Ipv4Addr::new(192, 0, 2, 61),
                Some(Utc.timestamp_opt(1683631495, 38000000).unwrap()),
            ),
            None,
            None,
            None,
            BgpMessage::Open(BgpOpenMessage::new(
                23456,
                180,
                Ipv4Addr::new(192, 0, 2, 61),
                vec![BgpOpenMessageParameter::Capabilities(Box::new([
                    BgpCapability::FourOctetAs(FourOctetAsCapability::new(65537)),
                    BgpCapability::MultiProtocolExtensions(MultiProtocolExtensionsCapability::new(
                        AddressType::Ipv6Unicast,
                    )),
                ]))],
            )),
            BgpMessage::Open(BgpOpenMessage::new(
                23456,
                180,
                Ipv4Addr::new(192, 0, 2, 61),
                vec![BgpOpenMessageParameter::Capabilities(Box::new([
                    BgpCapability::FourOctetAs(FourOctetAsCapability::new(65537)),
                    BgpCapability::MultiProtocolExtensions(MultiProtocolExtensionsCapability::new(
                        AddressType::Ipv6Unicast,
                    )),
                ]))],
            )),
            vec![],
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_peer_down_reason() -> Result<(), PeerDownNotificationReasonWritingError> {
    let notif = BgpMessage::Notification(BgpNotificationMessage::CeaseError(
        CeaseError::PeerDeConfigured {
            value: Box::new([]),
        },
    ));
    let good_local_pdu_wire = [
        0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x00, 0x15, 0x03, 0x06, 0x03,
    ];
    let bad_local_pdu_bgp_wire = [
        0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x00, 0x15, 0xff, 0x06, 0x03,
    ];
    let good_local_fsm_wire = [0x02, 0x00, 0x02];
    let bad_remote_pdu_bgp_wire = [
        0x03, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x00, 0x15, 0x03, 0x06, 0x03,
    ];
    let good_remote_no_data_wire = [0x04];
    let good_peer_de_configured_wire = [0x05];
    let good_local_system_closed_wire = [0x06, 0x00, 0x03, 0x00, 0x04, 0x76, 0x72, 0x66, 0x31];
    let bad_local_system_closed_wire = [0x06, 0x00, 0xff, 0x00, 0x04, 0x76, 0x72, 0x66, 0x31];
    let good_experimental_251_wire = [0xfb, 0x01, 0x03];
    let good_experimental_252_wire = [0xfc, 0x01, 0x03];
    let good_experimental_253_wire = [0xfd, 0x01, 0x03];
    let good_experimental_254_wire = [0xfe, 0x01, 0x03];
    let bad_eof_wire = [];
    let bad_undefined_reason_code_wire = [0xff];

    let good_local_fsm = PeerDownNotificationReason::LocalSystemClosedFsmEventFollows(2);
    let good_local_pdu =
        PeerDownNotificationReason::LocalSystemClosedNotificationPduFollows(notif.clone());
    let good_remote_pdu =
        PeerDownNotificationReason::RemoteSystemClosedNotificationPduFollows(notif);
    let good_remote_no_data = PeerDownNotificationReason::RemoteSystemClosedNoData;
    let good_peer_de_configured = PeerDownNotificationReason::PeerDeConfigured;
    let good_local_system_closed = PeerDownNotificationReason::LocalSystemClosedTlvDataFollows(
        InitiationInformation::VrfTableName("vrf1".into()),
    );
    let good_experimental_251 = PeerDownNotificationReason::Experimental251(vec![1, 3].into());
    let good_experimental_252 = PeerDownNotificationReason::Experimental252(vec![1, 3].into());
    let good_experimental_253 = PeerDownNotificationReason::Experimental253(vec![1, 3].into());
    let good_experimental_254 = PeerDownNotificationReason::Experimental254(vec![1, 3].into());

    let bad_local_pdu_bgp = PeerDownNotificationReasonParsingError::BgpMessageError(
        BgpMessageParsingError::UndefinedBgpMessageType {
            offset: 19,
            code: 0xff,
        },
    );
    let bad_local_system_closed =
        PeerDownNotificationReasonParsingError::InitiationInformationError(
            InitiationInformationParsingError::UndefinedType {
                offset: 1,
                code: 0xff,
            },
        );
    let bad_eof = PeerDownNotificationReasonParsingError::Parse(ParseError::UnexpectedEof {
        offset: 0,
        needed: 1,
        available: 0,
    });
    let bad_undefined_reason_code =
        PeerDownNotificationReasonParsingError::UndefinedPeerDownReasonCode {
            offset: 0,
            code: 0xff,
        };

    test_parsed_completely_with_one_input_bytes_reader(
        &good_local_fsm_wire,
        &mut BgpParsingContext::default(),
        &good_local_fsm,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_local_pdu_wire,
        &mut BgpParsingContext::default(),
        &good_local_pdu,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &bad_remote_pdu_bgp_wire,
        &mut BgpParsingContext::default(),
        &good_remote_pdu,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_remote_no_data_wire,
        &mut BgpParsingContext::default(),
        &good_remote_no_data,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_peer_de_configured_wire,
        &mut BgpParsingContext::default(),
        &good_peer_de_configured,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_local_system_closed_wire,
        &mut BgpParsingContext::default(),
        &good_local_system_closed,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_experimental_251_wire,
        &mut BgpParsingContext::default(),
        &good_experimental_251,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_experimental_252_wire,
        &mut BgpParsingContext::default(),
        &good_experimental_252,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_experimental_253_wire,
        &mut BgpParsingContext::default(),
        &good_experimental_253,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_experimental_254_wire,
        &mut BgpParsingContext::default(),
        &good_experimental_254,
    );

    test_parse_error_with_one_input_bytes_reader::<
        PeerDownNotificationReason,
        &mut BgpParsingContext,
        PeerDownNotificationReasonParsingError,
    >(
        &bad_local_pdu_bgp_wire,
        &mut BgpParsingContext::default(),
        &bad_local_pdu_bgp,
    );
    test_parse_error_with_one_input_bytes_reader::<
        PeerDownNotificationReason,
        &mut BgpParsingContext,
        PeerDownNotificationReasonParsingError,
    >(
        &bad_local_system_closed_wire,
        &mut BgpParsingContext::default(),
        &bad_local_system_closed,
    );
    test_parse_error_with_one_input_bytes_reader::<
        PeerDownNotificationReason,
        &mut BgpParsingContext,
        PeerDownNotificationReasonParsingError,
    >(&bad_eof_wire, &mut BgpParsingContext::default(), &bad_eof);
    test_parse_error_with_one_input_bytes_reader::<
        PeerDownNotificationReason,
        &mut BgpParsingContext,
        PeerDownNotificationReasonParsingError,
    >(
        &bad_undefined_reason_code_wire,
        &mut BgpParsingContext::default(),
        &bad_undefined_reason_code,
    );

    test_write(&good_local_fsm, &good_local_fsm_wire)?;
    test_write(&good_local_pdu, &good_local_pdu_wire)?;
    test_write(&good_remote_pdu, &bad_remote_pdu_bgp_wire)?;
    test_write(&good_remote_no_data, &good_remote_no_data_wire)?;
    test_write(&good_peer_de_configured, &good_peer_de_configured_wire)?;
    test_write(&good_local_system_closed, &good_local_system_closed_wire)?;
    test_write(&good_experimental_251, &good_experimental_251_wire)?;
    test_write(&good_experimental_252, &good_experimental_252_wire)?;
    test_write(&good_experimental_253, &good_experimental_253_wire)?;
    test_write(&good_experimental_254, &good_experimental_254_wire)?;
    Ok(())
}

#[test]
fn test_peer_down_notification() -> Result<(), PeerDownNotificationMessageWritingError> {
    let good_wire = [
        0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xfc, 0x00,
        0x0a, 0x00, 0x00, 0x01, 0x63, 0x3b, 0x2a, 0x53, 0x00, 0x07, 0x71, 0xe3, 0x02, 0x00, 0x02,
    ];
    let bad_information_wire = [
        0, 128, 0, 0, 0, 0, 0, 0, 0, 0, 252, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
        252, 0, 10, 0, 0, 1, 99, 59, 42, 83, 0, 7, 113, 227, 6, 0, 0, 0, 1, 101,
    ];
    let bad_peer_header_wire = [];
    let bad_peer_reason_wire = [
        0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xfc, 0x00,
        0x0a, 0x00, 0x00, 0x01, 0x63, 0x3b, 0x2a, 0x53, 0x00, 0x07, 0x71, 0xe3, 0xff, 0x00, 0x02,
    ];

    let good = PeerDownNotificationMessage::build(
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
        PeerDownNotificationReason::LocalSystemClosedFsmEventFollows(2),
    )
    .unwrap();

    let bad_information = PeerDownNotificationMessageParsingError::PeerDownMessageError {
        offset: 0,
        error: PeerDownNotificationMessageError::UnexpectedInitiationInformationTlvType(
            InitiationInformationTlvType::String,
        ),
    };
    let bad_peer_header = PeerDownNotificationMessageParsingError::PeerHeaderError(
        PeerHeaderParsingError::BmpPeerTypeError(BmpPeerTypeParsingError::Parse(
            ParseError::UnexpectedEof {
                offset: 0,
                needed: 1,
                available: 0,
            },
        )),
    );
    let bad_peer_reason = PeerDownNotificationMessageParsingError::PeerDownNotificationReasonError(
        PeerDownNotificationReasonParsingError::UndefinedPeerDownReasonCode {
            offset: 42,
            code: 0xff,
        },
    );
    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);

    test_parse_error_with_one_input_bytes_reader::<
        PeerDownNotificationMessage,
        &mut BmpParsingContext,
        PeerDownNotificationMessageParsingError,
    >(
        &bad_information_wire,
        &mut Default::default(),
        &bad_information,
    );
    test_parse_error_with_one_input_bytes_reader::<
        PeerDownNotificationMessage,
        &mut BmpParsingContext,
        PeerDownNotificationMessageParsingError,
    >(
        &bad_peer_header_wire,
        &mut Default::default(),
        &bad_peer_header,
    );
    test_parse_error_with_one_input_bytes_reader::<
        PeerDownNotificationMessage,
        &mut BmpParsingContext,
        PeerDownNotificationMessageParsingError,
    >(
        &bad_peer_reason_wire,
        &mut Default::default(),
        &bad_peer_reason,
    );

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_peer_down_notification() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x03, 0x00, 0x00, 0x00, 0x33, 0x02, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0xfc, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x63, 0x3b, 0x2a, 0x53, 0x00,
        0x07, 0x71, 0xe3, 0x02, 0x00, 0x02,
    ];
    let bad_eof_wire = [];

    let good = BmpMessage::V3(BmpMessageValue::PeerDownNotification(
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
            PeerDownNotificationReason::LocalSystemClosedFsmEventFollows(2),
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
fn test_router_mirroring_value() -> Result<(), RouteMirroringValueWritingError> {
    let good_bgp_wire = [
        0x00, 0x00, 0x00, 0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x13, 0x04,
    ];
    let good_information_wire = [0, 1, 0, 2, 0, 0];
    let good_experimental_65531_wire = [0xff, 0xfb, 0, 2, 1, 2];
    let good_experimental_65532_wire = [0xff, 0xfc, 0, 2, 1, 2];
    let good_experimental_65533_wire = [0xff, 0xfd, 0, 2, 1, 2];
    let good_experimental_65534_wire = [0xff, 0xfe, 0, 2, 1, 2];

    let good_bgp =
        RouteMirroringValue::BgpMessage(MirroredBgpMessage::Parsed(BgpMessage::KeepAlive));
    let good_information = RouteMirroringValue::Information(RouteMirroringInformation::ErroredPdu);
    let good_experimental_65531 = RouteMirroringValue::Experimental65531(vec![1, 2].into());
    let good_experimental_65532 = RouteMirroringValue::Experimental65532(vec![1, 2].into());
    let good_experimental_65533 = RouteMirroringValue::Experimental65533(vec![1, 2].into());
    let good_experimental_65534 = RouteMirroringValue::Experimental65534(vec![1, 2].into());

    test_parsed_completely_with_one_input_bytes_reader(
        &good_bgp_wire,
        &mut BgpParsingContext::default(),
        &good_bgp,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_information_wire,
        &mut BgpParsingContext::default(),
        &good_information,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_experimental_65531_wire,
        &mut BgpParsingContext::default(),
        &good_experimental_65531,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_experimental_65532_wire,
        &mut BgpParsingContext::default(),
        &good_experimental_65532,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_experimental_65533_wire,
        &mut BgpParsingContext::default(),
        &good_experimental_65533,
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_experimental_65534_wire,
        &mut BgpParsingContext::default(),
        &good_experimental_65534,
    );

    test_write(&good_bgp, &good_bgp_wire)?;
    test_write(&good_information, &good_information_wire)?;
    test_write(&good_experimental_65531, &good_experimental_65531_wire)?;
    test_write(&good_experimental_65532, &good_experimental_65532_wire)?;
    test_write(&good_experimental_65533, &good_experimental_65533_wire)?;
    test_write(&good_experimental_65534, &good_experimental_65534_wire)?;
    Ok(())
}

#[test]
fn test_bmp_router_mirroring() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x03, 0x00, 0x00, 0x00, 0x47, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10,
        0x00, 0x14, 0x00, 0x00, 0x00, 0xc8, 0xac, 0x10, 0x00, 0x14, 0x63, 0x3c, 0x98, 0x8b, 0x00,
        0x04, 0x5a, 0xae, 0x00, 0x00, 0x00, 0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x13, 0x04,
    ];

    let good = BmpMessage::V3(BmpMessageValue::RouteMirroring(RouteMirroringMessage::new(
        PeerHeader::new(
            BmpPeerType::GlobalInstancePeer {
                ipv6: false,
                post_policy: false,
                asn2: false,
                adj_rib_out: false,
            },
            None,
            Some(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 20))),
            200,
            Ipv4Addr::new(172, 16, 0, 20),
            Some(Utc.timestamp_opt(1664915595, 285358000).unwrap()),
        ),
        vec![RouteMirroringValue::BgpMessage(MirroredBgpMessage::Parsed(
            BgpMessage::KeepAlive,
        ))],
    )));
    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_termination_information() -> Result<(), TerminationInformationWritingError> {
    let good_string_wire = [0, 0, 0, 4, 116, 101, 115, 116];
    let good_reason_wire = [0, 1, 0, 2, 0, 0];
    let good_experimental_65531_wire = [0xff, 0xfb, 0, 4, 116, 101, 115, 116];
    let good_experimental_65532_wire = [0xff, 0xfc, 0, 4, 116, 101, 115, 116];
    let good_experimental_65533_wire = [0xff, 0xfd, 0, 4, 116, 101, 115, 116];
    let good_experimental_65534_wire = [0xff, 0xfe, 0, 4, 116, 101, 115, 116];

    let good_string = TerminationInformation::String("test".into());
    let good_reason = TerminationInformation::Reason(PeerTerminationCode::AdministrativelyClosed);
    let good_experimental_65531 =
        TerminationInformation::Experimental65531(vec![116, 101, 115, 116].into());
    let good_experimental_65532 =
        TerminationInformation::Experimental65532(vec![116, 101, 115, 116].into());
    let good_experimental_65533 =
        TerminationInformation::Experimental65533(vec![116, 101, 115, 116].into());
    let good_experimental_65534 =
        TerminationInformation::Experimental65534(vec![116, 101, 115, 116].into());

    test_parsed_completely_bytes_reader(&good_string_wire, &good_string);
    test_parsed_completely_bytes_reader(&good_reason_wire, &good_reason);
    test_parsed_completely_bytes_reader(&good_experimental_65531_wire, &good_experimental_65531);
    test_parsed_completely_bytes_reader(&good_experimental_65532_wire, &good_experimental_65532);
    test_parsed_completely_bytes_reader(&good_experimental_65533_wire, &good_experimental_65533);
    test_parsed_completely_bytes_reader(&good_experimental_65534_wire, &good_experimental_65534);

    test_write(&good_string, &good_string_wire)?;
    test_write(&good_reason, &good_reason_wire)?;
    test_write(&good_experimental_65531, &good_experimental_65531_wire)?;
    test_write(&good_experimental_65532, &good_experimental_65532_wire)?;
    test_write(&good_experimental_65533, &good_experimental_65533_wire)?;
    test_write(&good_experimental_65534, &good_experimental_65534_wire)?;
    Ok(())
}

#[test]
fn test_termination_message() -> Result<(), TerminationMessageWritingError> {
    let good_wire = [0, 0, 0, 4, 116, 101, 115, 116];
    let good = TerminationMessage::new(vec![TerminationInformation::String("test".into())]);

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_termination() -> Result<(), BmpMessageWritingError> {
    let good_wire = [3, 0, 0, 0, 14, 5, 0, 0, 0, 4, 116, 101, 115, 116];

    let good = BmpMessage::V3(BmpMessageValue::Termination(TerminationMessage::new(vec![
        TerminationInformation::String("test".into()),
    ])));

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_termination_with_reason() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x03, 0x00, 0x00, 0x00, 0x1e, 0x05, 0x00, 0x00, 0x00, 0x0e, 0x63, 0x6f, 0x6e, 0x66, 0x69,
        0x67, 0x20, 0x72, 0x65, 0x6d, 0x6f, 0x76, 0x65, 0x64, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00,
    ];

    let good = BmpMessage::V3(BmpMessageValue::Termination(TerminationMessage::new(vec![
        TerminationInformation::String("config removed".into()),
        TerminationInformation::Reason(PeerTerminationCode::AdministrativelyClosed),
    ])));

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_statistics_report() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x03, 0x00, 0x00, 0x00, 0x6c, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfd, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x8b, 0xea, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x02, 0x00, 0x00, 0x00, 0xc8, 0xac, 0x10, 0x00, 0x14, 0x63, 0x3c, 0x99, 0x78, 0x00,
        0x04, 0x73, 0x3f, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0b, 0x00, 0x04, 0x00, 0x00, 0x00, 0x06, 0xff, 0xfb, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00,
    ];
    let good = BmpMessage::V3(BmpMessageValue::StatisticsReport(
        StatisticsReportMessage::new(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: true,
                    post_policy: false,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V6(Ipv6Addr::from_str("fdfd:0:0:8bea::2").unwrap())),
                200,
                Ipv4Addr::new(172, 16, 0, 20),
                Some(Utc.timestamp_opt(1664915832, 291647000).unwrap()),
            ),
            vec![
                StatisticsCounter::NumberOfPrefixesRejectedByInboundPolicy(CounterU32::new(0)),
                StatisticsCounter::NumberOfUpdatesInvalidatedDueToAsPathLoop(CounterU32::new(2)),
                StatisticsCounter::NumberOfUpdatesInvalidatedDueToOriginatorId(CounterU32::new(0)),
                StatisticsCounter::NumberOfUpdatesInvalidatedDueToClusterListLoop(CounterU32::new(
                    0,
                )),
                StatisticsCounter::NumberOfDuplicateWithdraws(CounterU32::new(0)),
                StatisticsCounter::NumberOfUpdatesSubjectedToTreatAsWithdraw(CounterU32::new(6)),
                StatisticsCounter::Experimental65531(vec![0, 0, 0, 0].into()),
            ],
        ),
    ));
    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_statistics_counter() -> Result<(), StatisticsCounterMessageWritingError> {
    let good_wire = [0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    let good = StatisticsCounter::NumberOfDuplicatePrefixAdvertisements(CounterU32::new(0));
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_stats() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x03, 0x00, 0x00, 0x01, 0x79, 0x01, 0x01, 0x80, 0x00, 0x00, 0xff, 0xdb, 0x00, 0x00, 0x00,
        0x21, 0x20, 0x01, 0x01, 0x23, 0x00, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x19, 0x00, 0x01, 0x00, 0x13, 0xc0, 0x38, 0x01, 0xd2, 0x64, 0x01, 0xfc, 0x76, 0x00,
        0x0a, 0x41, 0xf9, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x09, 0x00, 0x0b, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x09, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x09, 0x00, 0x0b, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x09, 0x00, 0x0b, 0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x09, 0x00, 0x0b, 0x00, 0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x11, 0x00, 0x0b, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x11, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x11, 0x00, 0x0b, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x11, 0x00, 0x0b, 0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x11, 0x00, 0x0b, 0x00, 0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];

    let good = BmpMessage::V3(BmpMessageValue::StatisticsReport(
        StatisticsReportMessage::new(
            PeerHeader::new(
                BmpPeerType::RdInstancePeer {
                    ipv6: true,
                    post_policy: false,
                    asn2: false,
                    adj_rib_out: false,
                },
                Some(RouteDistinguisher::As2Administrator {
                    asn2: 65499,
                    number: 33,
                }),
                Some(IpAddr::V6(Ipv6Addr::from_str("2001:123:45::219").unwrap())),
                65555,
                Ipv4Addr::new(192, 56, 1, 210),
                Some(Utc.timestamp_opt(1677851766, 672249000).unwrap()),
            ),
            vec![
                StatisticsCounter::NumberOfPrefixesRejectedByInboundPolicy(CounterU32(0)),
                StatisticsCounter::NumberOfDuplicatePrefixAdvertisements(CounterU32(0)),
                StatisticsCounter::NumberOfDuplicateWithdraws(CounterU32(0)),
                StatisticsCounter::NumberOfUpdatesInvalidatedDueToClusterListLoop(CounterU32(0)),
                StatisticsCounter::NumberOfUpdatesInvalidatedDueToAsPathLoop(CounterU32(0)),
                StatisticsCounter::NumberOfUpdatesInvalidatedDueToOriginatorId(CounterU32(0)),
                StatisticsCounter::NumberOfUpdatesInvalidatedDueToAsConfederationLoop(CounterU32(
                    0,
                )),
                StatisticsCounter::NumberOfRoutesInAdjRibIn(GaugeU64(1)),
                StatisticsCounter::NumberOfRoutesInLocRib(GaugeU64(0)),
                StatisticsCounter::NumberOfUpdatesSubjectedToTreatAsWithdraw(CounterU32(0)),
                StatisticsCounter::NumberOfRoutesInPostPolicyAdjRibOut(GaugeU64(1)),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiAdjRibIn(
                    AddressType::Ipv4Unicast,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiAdjRibIn(
                    AddressType::Ipv6Unicast,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiAdjRibIn(
                    AddressType::Ipv4NlriMplsLabels,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiAdjRibIn(
                    AddressType::Ipv4MplsLabeledVpn,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiAdjRibIn(
                    AddressType::Ipv6MplsLabeledVpn,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiLocRib(
                    AddressType::Ipv4Unicast,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiLocRib(
                    AddressType::Ipv6Unicast,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiLocRib(
                    AddressType::Ipv4NlriMplsLabels,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiLocRib(
                    AddressType::Ipv4MplsLabeledVpn,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiLocRib(
                    AddressType::Ipv6MplsLabeledVpn,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiPostPolicyAdjRibOut(
                    AddressType::Ipv4Unicast,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiPostPolicyAdjRibOut(
                    AddressType::Ipv6Unicast,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiPostPolicyAdjRibOut(
                    AddressType::Ipv4NlriMplsLabels,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiPostPolicyAdjRibOut(
                    AddressType::Ipv4MplsLabeledVpn,
                    GaugeU64(0),
                ),
                StatisticsCounter::NumberOfRoutesInPerAfiSafiPostPolicyAdjRibOut(
                    AddressType::Ipv6MplsLabeledVpn,
                    GaugeU64(0),
                ),
            ],
        ),
    ));

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_route_monitoring_unaligned_prefix() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x03, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x03, 0x80, 0x00, 0x00, 0xfb, 0xf3, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x00, 0x02, 0x3d, 0x64, 0x28, 0xc4, 0x47, 0x00,
        0x03, 0x8a, 0xe5, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x00, 0x79, 0x02, 0x00, 0x00, 0x00, 0x62, 0x40, 0x01, 0x01, 0x00,
        0x40, 0x02, 0x0e, 0x02, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00,
        0xfd, 0xe8, 0x80, 0x04, 0x04, 0x00, 0x00, 0x3b, 0x60, 0x40, 0x05, 0x04, 0x00, 0x00, 0x3f,
        0x48, 0xc0, 0x08, 0x14, 0xfb, 0xf0, 0x01, 0x2b, 0xfb, 0xf0, 0x03, 0xe9, 0xfb, 0xf0, 0x04,
        0x09, 0xfb, 0xf1, 0x00, 0x01, 0xfb, 0xf3, 0x00, 0x14, 0xc0, 0x10, 0x10, 0x00, 0x02, 0xfb,
        0xf1, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x03, 0xfb, 0xf1, 0x00, 0x00, 0x00, 0x2a, 0x90, 0x0e,
        0x00, 0x11, 0x00, 0x01, 0x04, 0x04, 0xc6, 0x33, 0x64, 0x47, 0x00, 0x37, 0x10, 0x03, 0x31,
        0xcb, 0x00, 0x71, 0xfe,
    ];

    let good = BmpMessage::V3(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::LocRibInstancePeer { filtered: true },
                Some(RouteDistinguisher::As2Administrator {
                    asn2: 64499,
                    number: 11,
                }),
                None,
                65537,
                Ipv4Addr::new(192, 0, 2, 61),
                Some(Utc.timestamp_opt(1680393287, 232165000).unwrap()),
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
                        false,
                        PathAttributeValue::AsPath(AsPath::as4_path_segments([
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                [65536, 65539, 65000],
                            ),
                        ])),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        false,
                        false,
                        false,
                        PathAttributeValue::MultiExitDiscriminator(MultiExitDiscriminator::new(
                            15200,
                        )),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::LocalPreference(LocalPreference::new(16200)),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        true,
                        false,
                        false,
                        PathAttributeValue::Communities(Communities::new(vec![
                            Community::new(4226810155),
                            Community::new(4226810857),
                            Community::new(4226810889),
                            Community::new(4226875393),
                            Community::new(4227006484),
                        ])),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        true,
                        false,
                        false,
                        PathAttributeValue::ExtendedCommunities(ExtendedCommunities::new(vec![
                            ExtendedCommunity::TransitiveTwoOctet(
                                TransitiveTwoOctetExtendedCommunity::RouteTarget {
                                    global_admin: 64497,
                                    local_admin: 11,
                                },
                            ),
                            ExtendedCommunity::TransitiveTwoOctet(
                                TransitiveTwoOctetExtendedCommunity::RouteOrigin {
                                    global_admin: 64497,
                                    local_admin: 42,
                                },
                            ),
                        ])),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        false,
                        false,
                        true,
                        PathAttributeValue::MpReach(MpReach::Ipv4NlriMplsLabels {
                            next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 71)),
                            next_hop_local: None,
                            nlri: vec![
                                Ipv4NlriMplsLabelsAddress::from(
                                    None,
                                    vec![MplsLabel::new([16, 3, 49])],
                                    Ipv4Net::from_str("203.0.113.254/31").unwrap(),
                                )
                                .unwrap(),
                            ]
                            .into_boxed_slice(),
                        }),
                    )
                    .unwrap(),
                ],
                vec![],
            )),
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input_bytes_reader(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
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
        0x03, 0x00, 0x00, 0x00, 0x0c, 0xfb, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    ];
    let good_252_wire = [
        0x03, 0x00, 0x00, 0x00, 0x0b, 0xfc, 0x06, 0x07, 0x08, 0x09, 0x0a,
    ];
    let good_253_wire = [
        0x03, 0x00, 0x00, 0x00, 0x0d, 0xfd, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let good_254_wire = [0x03, 0x00, 0x00, 0x00, 0x06, 0xfe];

    let good_251 = BmpMessage::V3(BmpMessageValue::Experimental251(good_251_wire[6..].into()));
    let good_252 = BmpMessage::V3(BmpMessageValue::Experimental252(good_252_wire[6..].into()));
    let good_253 = BmpMessage::V3(BmpMessageValue::Experimental253(good_253_wire[6..].into()));
    let good_254 = BmpMessage::V3(BmpMessageValue::Experimental254(good_254_wire[6..].into()));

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

/// Build a BMP v3 Route Monitoring message wrapping a BGP UPDATE constructed
/// from the given withdrawn, path attribute, and NLRI bytes.
fn build_bmp_v3_route_monitoring_wire(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let bgp_len = 19 + 2 + withdrawn.len() + 2 + attrs.len() + nlri.len();
    // 5-byte BMP header + 1-byte type + 42-byte per-peer header + BGP PDU
    let bmp_len = 5 + 1 + 42 + bgp_len;
    let mut wire = Vec::with_capacity(bmp_len);
    // BMP v3 common header: version=3, length, type=0 (Route Monitoring)
    wire.push(0x03);
    wire.extend_from_slice(&(bmp_len as u32).to_be_bytes());
    wire.push(0x00);
    // Per-peer header (42 bytes): GlobalInstancePeer, IPv4, 172.16.0.20, AS 200
    wire.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x10, 0x00, 0x14, 0x00, 0x00, 0x00, 0xc8,
        0xac, 0x10, 0x00, 0x14, 0x63, 0x38, 0xa3, 0xe5, 0x00, 0x0b, 0x62, 0x6c,
    ]);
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
/// BMP v3 Route Monitoring messages carrying BGP UPDATEs with announced routes
/// (IPv4 NLRI or MP_REACH_NLRI) must fail if the mandatory AS_PATH attribute
/// is missing, while End-of-RIB, withdrawal-only, and valid UPDATEs succeed.
#[test]
fn test_bmp_v3_route_monitoring_mandatory_as_path() {
    const ORIGIN: &[u8] = &[0x40, 0x01, 0x01, 0x00];
    const AS_PATH: &[u8] = &[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0x00, 0xc8];
    const NEXT_HOP: &[u8] = &[0x40, 0x03, 0x04, 0xac, 0x10, 0x00, 0x14];
    const IPV4_PREFIX: &[u8] = &[0x18, 0xac, 0x10, 0x01]; // 172.16.1.0/24
    const MP_REACH_V6: &[u8] = &[
        0x80, 0x0e, 0x1a, 0x00, 0x02, 0x01, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x20, 0x01, 0x0d, 0xb8,
    ];
    const MP_UNREACH_WITHDRAW: &[u8] = &[
        0x80, 0x0f, 0x08, 0x00, 0x02, 0x01, 0x20, 0x20, 0x01, 0x0d, 0xb8,
    ];
    const MP_UNREACH_EOR: &[u8] = &[0x80, 0x0f, 0x03, 0x00, 0x02, 0x01];

    // 6-byte BMP header + 42-byte peer header + 19-byte BGP header + 4-byte
    // withdrawn and attribute length fields
    const PATH_ATTRS_OFFSET: usize = 6 + 42 + 19 + 2 + 2;
    let missing_as_path_err = BmpMessageParsingError::BmpV3MessageValueError(
        BmpMessageValueParsingError::RouteMonitoringMessageError(
            RouteMonitoringMessageParsingError::BgpMessageError(
                BgpMessageParsingError::BgpUpdateMessageParsingError(
                    BgpUpdateMessageParsingError::MissingWellKnownAttribute {
                        offset: PATH_ATTRS_OFFSET,
                        attribute: PathAttributeType::AsPath,
                    },
                ),
            ),
        ),
    );

    // IPv4 NLRI missing AS_PATH -> error
    let ipv4_missing_wire =
        build_bmp_v3_route_monitoring_wire(&[], &[ORIGIN, NEXT_HOP].concat(), IPV4_PREFIX);
    test_parse_error_with_one_input_bytes_reader::<
        BmpMessage,
        &mut BmpParsingContext,
        BmpMessageParsingError,
    >(
        &ipv4_missing_wire,
        &mut Default::default(),
        &missing_as_path_err,
    );

    // MP_REACH_NLRI missing AS_PATH -> error
    let mp_reach_missing_wire =
        build_bmp_v3_route_monitoring_wire(&[], &[ORIGIN, MP_REACH_V6].concat(), &[]);
    test_parse_error_with_one_input_bytes_reader::<
        BmpMessage,
        &mut BmpParsingContext,
        BmpMessageParsingError,
    >(
        &mp_reach_missing_wire,
        &mut Default::default(),
        &missing_as_path_err,
    );

    let peer_header = PeerHeader::new(
        BmpPeerType::GlobalInstancePeer {
            ipv6: false,
            post_policy: false,
            asn2: false,
            adj_rib_out: false,
        },
        None,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 20))),
        200,
        Ipv4Addr::new(172, 16, 0, 20),
        Some(Utc.timestamp_opt(1664656357, 746092000).unwrap()),
    );
    let wrap = |update| {
        BmpMessage::V3(BmpMessageValue::RouteMonitoring(
            RouteMonitoringMessage::build(peer_header.clone(), BgpMessage::Update(update)).unwrap(),
        ))
    };

    // Empty UPDATE (End-of-RIB) without AS_PATH -> succeeds
    let eor_wire = build_bmp_v3_route_monitoring_wire(&[], &[], &[]);
    test_parsed_completely_with_one_input_bytes_reader(
        &eor_wire,
        &mut Default::default(),
        &wrap(BgpUpdateMessage::new(vec![], vec![], vec![])),
    );

    // IPv4 withdrawal-only UPDATE without AS_PATH -> succeeds
    let ipv4_prefix = Ipv4UnicastAddress::new_no_path_id(
        Ipv4Unicast::from_net(Ipv4Net::from_str("172.16.1.0/24").unwrap()).unwrap(),
    );
    let withdraw_wire = build_bmp_v3_route_monitoring_wire(IPV4_PREFIX, &[], &[]);
    test_parsed_completely_with_one_input_bytes_reader(
        &withdraw_wire,
        &mut Default::default(),
        &wrap(BgpUpdateMessage::new(vec![ipv4_prefix], vec![], vec![])),
    );

    // MP_UNREACH_NLRI withdrawal-only UPDATE without AS_PATH -> succeeds
    let ipv6_prefix = Ipv6UnicastAddress::new(
        None,
        Ipv6Unicast::from_net(Ipv6Net::from_str("2001:db8::/32").unwrap()).unwrap(),
    );
    let mp_unreach_wire = build_bmp_v3_route_monitoring_wire(&[], MP_UNREACH_WITHDRAW, &[]);
    test_parsed_completely_with_one_input_bytes_reader(
        &mp_unreach_wire,
        &mut Default::default(),
        &wrap(BgpUpdateMessage::new(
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
        )),
    );

    // MP_UNREACH_NLRI End-of-RIB without AS_PATH -> succeeds
    let mp_eor_wire = build_bmp_v3_route_monitoring_wire(&[], MP_UNREACH_EOR, &[]);
    test_parsed_completely_with_one_input_bytes_reader(
        &mp_eor_wire,
        &mut Default::default(),
        &wrap(BgpUpdateMessage::new(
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
        )),
    );

    // Valid UPDATE with AS_PATH -> succeeds
    let valid_wire =
        build_bmp_v3_route_monitoring_wire(&[], &[ORIGIN, AS_PATH, NEXT_HOP].concat(), IPV4_PREFIX);
    test_parsed_completely_with_one_input_bytes_reader(
        &valid_wire,
        &mut Default::default(),
        &wrap(BgpUpdateMessage::new(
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
                        [200],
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
            vec![ipv4_prefix],
        )),
    );
}
