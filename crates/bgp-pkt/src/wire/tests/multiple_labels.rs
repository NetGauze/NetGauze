// Copyright (C) 2026-present The NetGauze Authors.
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

//! Multiple Labels Capability and label stacks ([RFC8277](https://datatracker.ietf.org/doc/html/rfc8277)),
//! and capabilities framing ([RFC5492](https://datatracker.ietf.org/doc/html/rfc5492)).
//! See also the captured sessions in `assets/pcaps/bgp/multiple-labels`.

use crate::capabilities::*;
use crate::nlri::*;
use crate::open::BgpOpenMessageParameter;
use crate::path_attribute::{AsPath, MpReach, MpUnreach, PathAttribute, PathAttributeValue};
use crate::wire::deserializer::BgpParsingContext;
use crate::wire::deserializer::capabilities::*;
use crate::wire::deserializer::nlri::*;
use crate::wire::deserializer::path_attribute::{MpReachParsingError, PathAttributeParsingError};
use crate::wire::deserializer::update::BgpUpdateMessageParsingError;
use crate::wire::serializer::capabilities::BGPCapabilityWritingError;
use crate::wire::serializer::nlri::*;
use crate::wire::serializer::open::BgpOpenMessageWritingError;
use crate::{BgpOpenMessage, BgpUpdateMessage};
use ipnet::{Ipv4Net, Ipv6Net};
use netgauze_iana::address_family::AddressType;
use netgauze_parse_utils::WritablePdu;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::test_helpers::*;
use netgauze_parse_utils::traits::{ParseFromWithOneInput, ParseFromWithThreeInputs};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::str::FromStr;

const LABEL_100: [u8; 3] = [0x00, 0x06, 0x40];
const LABEL_200_BOTTOM: [u8; 3] = [0x00, 0x0c, 0x81];

fn rd() -> RouteDistinguisher {
    RouteDistinguisher::As2Administrator {
        asn2: 65001,
        number: 1,
    }
}

#[test]
fn test_capability() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x08, 0x08, 0, 1, 4, 3, 0, 2, 128, 255];
    let good = BgpCapability::MultipleLabels(Box::new([
        MultipleLabel::new(AddressType::Ipv4NlriMplsLabels, 3),
        MultipleLabel::new(AddressType::Ipv6MplsLabeledVpn, 255),
    ]));
    let bad_length_wire = [0x08, 0x05, 0, 1, 4, 3, 0];
    let bad_length =
        BgpCapabilityParsingError::MultipleLabelError(MultipleLabelParsingError::InvalidLength {
            offset: 1,
            length: 5,
        });
    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &bad_length_wire,
        &bad_length,
    );
    test_write(&good, &good_wire)?;
    Ok(())
}

/// Only the tuples with an unknown address family are ignored
#[test]
fn test_capability_unknown_address_family() {
    let wire = [
        0x08, 0x14, // multiple labels
        0xff, 0xf0, 4, 2, // undefined AFI
        0, 1, 4, 3, // IPv4 labeled unicast
        0, 1, 200, 2, // undefined SAFI
        0, 1, 70, 2, // IPv4 EVPN, not a valid pair
        0, 2, 128, 4, // IPv6 VPN
    ];
    let expected = BgpCapability::MultipleLabels(Box::new([
        MultipleLabel::new(AddressType::Ipv4NlriMplsLabels, 3),
        MultipleLabel::new(AddressType::Ipv6MplsLabeledVpn, 4),
    ]));
    test_parsed_completely_bytes_reader(&wire, &expected);
    test_parsed_completely_bytes_reader(
        &[0x08, 0x04, 0, 1, 200, 2],
        &BgpCapability::MultipleLabels(Box::new([])),
    );
}

/// The capability must not consume the one following it, and the lengths in the
/// open message must match what is written.
#[test]
fn test_capability_followed_by_another() -> Result<(), BgpOpenMessageWritingError> {
    let good_wire = [
        0x04, 0xfd, 0xe9, 0x00, 0xb4, 0x0a, 0x00, 0x00, 0x01, 0x0a, // open header
        0x02, 0x08, // capabilities parameter
        0x08, 0x04, 0x00, 0x01, 0x04, 0x03, // multiple labels
        0x02, 0x00, // route refresh
    ];
    let good = BgpOpenMessage::new(
        65001,
        180,
        Ipv4Addr::new(10, 0, 0, 1),
        vec![BgpOpenMessageParameter::Capabilities(Box::new([
            BgpCapability::MultipleLabels(Box::new([MultipleLabel::new(
                AddressType::Ipv4NlriMplsLabels,
                3,
            )])),
            BgpCapability::RouteRefresh,
        ]))],
    );
    test_parsed_completely_with_one_input_bytes_reader(
        &good_wire,
        &mut BgpParsingContext::default(),
        &good,
    );
    test_write(&good, &good_wire)?;
    Ok(())
}

/// An error in one capability must not affect the ones following it
#[test]
fn test_malformed_capabilities_are_skipped() {
    let wire = [
        0x04, 0xfd, 0xe9, 0x00, 0xb4, 0x0a, 0x00, 0x00, 0x01, 0x1c, // open header
        0x02, 0x1a, // capabilities parameter
        0x01, 0x04, 0xff, 0xf0, 0x00, 0x01, // multi-protocol, undefined AFI
        0x08, 0x05, 0x00, 0x01, 0x04, 0x03, 0x02, // multiple labels, bad length
        0x46, 0x01, 0x02, // enhanced route refresh, bad length
        0x41, 0x04, 0x00, 0x00, 0xfd, 0xe9, // four octets ASN
        0x02, 0x00, // route refresh
        0x08, 0x04, // truncated
    ];
    let mut ctx = BgpParsingContext::new(
        true,
        HashMap::new(),
        HashMap::new(),
        false,
        false,
        false,
        false,
    );
    let open = BgpOpenMessage::parse(&mut SliceReader::new(&wire), &mut ctx).unwrap();
    assert_eq!(
        open.capabilities(),
        vec![
            &BgpCapability::FourOctetAs(FourOctetAsCapability::new(65001)),
            &BgpCapability::RouteRefresh,
        ]
    );
    assert_eq!(ctx.parsing_errors().capability_errors().len(), 4);
}

/// NLRI lengths close to the 255 bits maximum
#[test]
fn test_long_nlri() -> Result<(), Ipv6MplsVpnUnicastAddressWritingError> {
    let good_wire = [
        0xfc, 0x00, 0x06, 0x40, 0x00, 0x0c, 0x80, 0x00, 0x12, 0xc1, 0x00, 0x00, 0xfd, 0xe9, 0x00,
        0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x10,
    ];
    let good = Ipv6MplsVpnUnicastAddress::new_no_path_id(
        rd(),
        vec![
            MplsLabel::new(LABEL_100),
            MplsLabel::new([0x00, 0x0c, 0x80]),
            MplsLabel::new([0x00, 0x12, 0xc1]),
        ],
        Ipv6Unicast::from_net(Ipv6Net::from_str("2001:db8:3::1000/116").unwrap()).unwrap(),
    );
    test_parsed_completely_with_three_inputs_bytes_reader(&good_wire, false, false, 3, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

/// Label stacks filling the whole NLRI must return an error, not overflow
#[test]
fn test_label_stack_without_prefix() {
    let mut wire = vec![0xff];
    wire.extend([0x00; 21]);
    wire.extend(LABEL_200_BOTTOM);
    wire.extend([0x00; 8]);
    // other NLRIs following in the same attribute
    wire.resize(300, 0x00);
    let vpn = Ipv4MplsVpnUnicastAddress::parse(&mut SliceReader::new(&wire), false, false, u8::MAX);
    assert_eq!(
        vpn,
        Err(Ipv4MplsVpnUnicastAddressParsingError::InvalidLength {
            offset: 0,
            len: 255
        })
    );
}

/// A withdrawal has one compatibility field, whatever its value and whether the
/// capability is negotiated or not.
#[test]
fn test_withdraw_compatibility_field() {
    const RD: [u8; 8] = [0x00, 0x00, 0xfd, 0xe9, 0x00, 0x00, 0x00, 0x01];
    let v4 = Ipv4Net::from_str("10.3.1.0/24").unwrap();
    let v6 = Ipv6Net::from_str("2001:db8::/32").unwrap();
    // Two withdrawals, reading more than one label corrupts the second as well
    let attribute = |afi: u8, safi: u8, len: u8, field: [u8; 3], rest: &[u8]| {
        let nlri = [&[len][..], &field, rest].concat();
        let value = [&[0x00, afi, safi][..], &nlri, &nlri].concat();
        [&[value.len() as u8][..], &value].concat()
    };
    for field in [[0x80, 0x00, 0x00], [0x00, 0x00, 0x00], LABEL_100] {
        let labels = vec![MplsLabel::new(field)];
        let labeled_v4 = Ipv4NlriMplsLabelsAddress::from(None, labels.clone(), v4).unwrap();
        let labeled_v6 = Ipv6NlriMplsLabelsAddress::from(None, labels.clone(), v6).unwrap();
        let vpn_v4 = Ipv4MplsVpnUnicastAddress::new_no_path_id(
            rd(),
            labels.clone(),
            Ipv4Unicast::from_net(v4).unwrap(),
        );
        let vpn_v6 = Ipv6MplsVpnUnicastAddress::new_no_path_id(
            rd(),
            labels,
            Ipv6Unicast::from_net(v6).unwrap(),
        );
        let v4_prefix = [0x0a, 0x03, 0x01];
        let v6_prefix = [0x20, 0x01, 0x0d, 0xb8];
        let cases = [
            (
                AddressType::Ipv4NlriMplsLabels,
                attribute(1, 4, 24 + 24, field, &v4_prefix),
                MpUnreach::Ipv4NlriMplsLabels {
                    nlri: Box::new([labeled_v4.clone(), labeled_v4]),
                },
            ),
            (
                AddressType::Ipv6NlriMplsLabels,
                attribute(2, 4, 24 + 32, field, &v6_prefix),
                MpUnreach::Ipv6NlriMplsLabels {
                    nlri: Box::new([labeled_v6.clone(), labeled_v6]),
                },
            ),
            (
                AddressType::Ipv4MplsLabeledVpn,
                attribute(1, 128, 24 + 64 + 24, field, &[&RD[..], &v4_prefix].concat()),
                MpUnreach::Ipv4MplsVpnUnicast {
                    nlri: Box::new([vpn_v4.clone(), vpn_v4]),
                },
            ),
            (
                AddressType::Ipv6MplsLabeledVpn,
                attribute(2, 128, 24 + 64 + 32, field, &[&RD[..], &v6_prefix].concat()),
                MpUnreach::Ipv6MplsVpnUnicast {
                    nlri: Box::new([vpn_v6.clone(), vpn_v6]),
                },
            ),
        ];
        for (address_type, wire, expected) in cases {
            for limit in [1, 3, u8::MAX] {
                let parsed = MpUnreach::parse(
                    &mut SliceReader::new(&wire),
                    false,
                    &HashMap::from([(address_type, limit)]),
                    &HashMap::new(),
                );
                assert_eq!(
                    parsed.as_ref(),
                    Ok(&expected),
                    "{address_type:?} {field:02x?} limit {limit}"
                );
            }
        }
    }
}

#[test]
fn test_label_stack() -> Result<(), Ipv4NlriMplsLabelsAddressWritingError> {
    let good_wire = [0x38, 0x00, 0x06, 0x40, 0x00, 0x0c, 0x81, 0x0a];
    let good = Ipv4NlriMplsLabelsAddress::from(
        None,
        vec![MplsLabel::new(LABEL_100), MplsLabel::new(LABEL_200_BOTTOM)],
        Ipv4Net::from_str("10.0.0.0/8").unwrap(),
    )
    .unwrap();
    for limit in [2, 3, u8::MAX] {
        test_parsed_completely_with_three_inputs_bytes_reader(
            &good_wire, false, false, limit, &good,
        );
    }
    test_write(&good, &good_wire)?;
    Ok(())
}

/// Without the capability there's one label and the S bit is ignored
#[test]
fn test_single_label_ignores_bottom_of_stack() {
    let wire = [0x20, 0x00, 0x06, 0x40, 0x0a];
    let good = Ipv4NlriMplsLabelsAddress::from(
        None,
        vec![MplsLabel::new(LABEL_100)],
        Ipv4Net::from_str("10.0.0.0/8").unwrap(),
    )
    .unwrap();
    test_parsed_completely_with_three_inputs_bytes_reader(&wire, false, false, 1, &good);
}

/// RFC 8277: an update binding more labels to a prefix than allowed is treated
/// as a withdrawal, so its prefixes must still be parsed.
#[test]
fn test_label_stack_limit_exceeded() {
    let labels = vec![
        MplsLabel::new(LABEL_100),
        MplsLabel::new([0x00, 0x0c, 0x80]),
        MplsLabel::new([0x00, 0x12, 0xc1]),
    ];
    let v4 = Ipv4Net::from_str("10.0.0.0/8").unwrap();
    let v6 = Ipv6Net::from_str("2001:db8::/32").unwrap();
    let next_hop = Ipv4Addr::new(10, 10, 10, 10);
    let labeled_next_hop = LabeledNextHop::Ipv4(LabeledIpv4NextHop::new(rd(), next_hop));
    let cases = [
        (
            AddressType::Ipv4NlriMplsLabels,
            MpReach::Ipv4NlriMplsLabels {
                next_hop: next_hop.into(),
                next_hop_local: None,
                nlri: Box::new([
                    // within the limits
                    Ipv4NlriMplsLabelsAddress::from(
                        None,
                        vec![MplsLabel::new(LABEL_200_BOTTOM)],
                        v4,
                    )
                    .unwrap(),
                    Ipv4NlriMplsLabelsAddress::from(None, labels.clone(), v4).unwrap(),
                ]),
            },
        ),
        (
            AddressType::Ipv4MplsLabeledVpn,
            MpReach::Ipv4MplsVpnUnicast {
                next_hop: labeled_next_hop,
                nlri: Box::new([Ipv4MplsVpnUnicastAddress::new_no_path_id(
                    rd(),
                    labels.clone(),
                    Ipv4Unicast::from_net(v4).unwrap(),
                )]),
            },
        ),
        (
            AddressType::Ipv6NlriMplsLabels,
            MpReach::Ipv6NlriMplsLabels {
                next_hop: next_hop.into(),
                next_hop_local: None,
                nlri: Box::new(
                    [Ipv6NlriMplsLabelsAddress::from(None, labels.clone(), v6).unwrap()],
                ),
            },
        ),
        (
            AddressType::Ipv6MplsLabeledVpn,
            MpReach::Ipv6MplsVpnUnicast {
                next_hop: labeled_next_hop,
                nlri: Box::new([Ipv6MplsVpnUnicastAddress::new_no_path_id(
                    rd(),
                    labels,
                    Ipv6Unicast::from_net(v6).unwrap(),
                )]),
            },
        ),
    ];
    for (address_type, mp_reach) in cases {
        let update = BgpUpdateMessage::new(
            vec![],
            vec![
                PathAttribute::from(
                    true,
                    false,
                    false,
                    false,
                    PathAttributeValue::MpReach(mp_reach),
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
            ],
            vec![],
        );
        let mut wire = vec![];
        update.write(&mut wire).unwrap();
        for (limit, exceeded) in [(2, true), (3, false), (u8::MAX, false)] {
            for strict in [false, true] {
                let mut ctx = BgpParsingContext::new(
                    true,
                    HashMap::from([(address_type, limit)]),
                    HashMap::new(),
                    true,
                    true,
                    true,
                    strict,
                );
                let error = PathAttributeParsingError::MpReachErrorError(
                    MpReachParsingError::LabelStackLimitExceeded {
                        offset: 4,
                        address_type,
                        labels: 3,
                        limit,
                    },
                );
                let parsed = BgpUpdateMessage::parse(&mut SliceReader::new(&wire), &mut ctx);
                if exceeded && strict {
                    assert_eq!(
                        parsed,
                        Err(BgpUpdateMessageParsingError::PathAttributeError(error))
                    );
                    continue;
                }
                assert_eq!(parsed.as_ref(), Ok(&update));
                let expected = if exceeded { vec![error] } else { vec![] };
                assert_eq!(ctx.parsing_errors().path_attr_errors(), &expected);
            }
        }
    }
}

#[test]
fn test_limits() {
    let first = BgpCapability::MultipleLabels(Box::new([
        // a count of zero or one must be ignored
        MultipleLabel::new(AddressType::Ipv4MplsLabeledVpn, 0),
        MultipleLabel::new(AddressType::Ipv6MplsLabeledVpn, 1),
        // only the first tuple of an address type is used
        MultipleLabel::new(AddressType::Ipv4NlriMplsLabels, 3),
        MultipleLabel::new(AddressType::Ipv4NlriMplsLabels, 5),
    ]));
    // only the first copy of the capability is used
    let second = BgpCapability::MultipleLabels(Box::new([MultipleLabel::new(
        AddressType::Ipv6NlriMplsLabels,
        4,
    )]));
    let expected = HashMap::from([(AddressType::Ipv4NlriMplsLabels, 3)]);
    let mut ctx = BgpParsingContext::default();
    ctx.update_capabilities(&first, false);
    assert_eq!(ctx.multiple_labels(), &expected);

    let open = BgpOpenMessage::new(
        65001,
        180,
        Ipv4Addr::new(10, 0, 0, 1),
        vec![
            BgpOpenMessageParameter::Capabilities(Box::new([first])),
            BgpOpenMessageParameter::Capabilities(Box::new([second])),
        ],
    );
    assert_eq!(open.multiple_labels(), expected);
}

#[cfg(feature = "codec")]
mod codec {
    use super::*;
    use crate::BgpMessage;
    use crate::codec::BgpCodec;
    use crate::path_attribute::{AsPath, LocalPreference, Origin};
    use bytes::BytesMut;
    use tokio_util::codec::{Decoder, Encoder};

    fn open(count: Option<u8>) -> BgpMessage {
        let mut capabilities = vec![BgpCapability::FourOctetAs(FourOctetAsCapability::new(
            65001,
        ))];
        if let Some(count) = count {
            capabilities.push(BgpCapability::MultipleLabels(Box::new([
                MultipleLabel::new(AddressType::Ipv4NlriMplsLabels, count),
            ])));
        }
        BgpMessage::Open(BgpOpenMessage::new(
            65001,
            180,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![BgpOpenMessageParameter::Capabilities(
                capabilities.into_boxed_slice(),
            )],
        ))
    }

    /// Update captured from ExaBGP binding 10.0.0.0/8 to labels 100 and 200
    const UPDATE: [u8; 57] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x39, 0x02, 0x00, 0x00, 0x00, 0x22, 0x80, 0x0e, 0x11, 0x00, 0x01, 0x04, 0x04,
        0x0a, 0x0a, 0x0a, 0x0a, 0x00, 0x38, 0x00, 0x06, 0x40, 0x00, 0x0c, 0x81, 0x0a, 0x40, 0x01,
        0x01, 0x00, 0x40, 0x02, 0x00, 0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64,
    ];

    /// What is expected from [UPDATE] for the given number of labels: without
    /// the capability, the second label is read as part of the prefix.
    fn update(labels: usize) -> BgpMessage {
        let (labels, prefix) = if labels == 1 {
            (vec![MplsLabel::new(LABEL_100)], "0.12.129.10/32")
        } else {
            (
                vec![MplsLabel::new(LABEL_100), MplsLabel::new(LABEL_200_BOTTOM)],
                "10.0.0.0/8",
            )
        };
        let mp_reach = MpReach::Ipv4NlriMplsLabels {
            next_hop: Ipv4Addr::new(10, 10, 10, 10).into(),
            next_hop_local: None,
            nlri: Box::new([Ipv4NlriMplsLabelsAddress::from(
                None,
                labels,
                Ipv4Net::from_str(prefix).unwrap(),
            )
            .unwrap()]),
        };
        let attributes = [
            (true, false, PathAttributeValue::MpReach(mp_reach)),
            (false, true, PathAttributeValue::Origin(Origin::IGP)),
            (
                false,
                true,
                PathAttributeValue::AsPath(AsPath::As4PathSegments(Box::new([]))),
            ),
            (
                false,
                true,
                PathAttributeValue::LocalPreference(LocalPreference::new(100)),
            ),
        ];
        BgpMessage::Update(BgpUpdateMessage::new(
            vec![],
            attributes
                .into_iter()
                .map(|(optional, transitive, value)| {
                    PathAttribute::from(optional, transitive, false, false, value).unwrap()
                })
                .collect::<Vec<_>>(),
            vec![],
        ))
    }

    fn decode_update(codec: &mut BgpCodec) -> Option<BgpMessage> {
        codec
            .decode(&mut BytesMut::from(&UPDATE[..]))
            .unwrap()
            .map(|(msg, _)| msg)
    }

    fn receive(codec: &mut BgpCodec, msg: BgpMessage) {
        let mut buf = BytesMut::new();
        BgpCodec::new(true).encode(msg, &mut buf).unwrap();
        assert!(matches!(codec.decode(&mut buf), Ok(Some(_))));
        assert!(buf.is_empty());
    }

    #[test]
    fn test_negotiation() {
        // (count we send, count the peer sends, labels in the update)
        let cases = [
            (Some(3), Some(16), 2),
            // the count of the peer limits what we send, not what we receive
            (Some(3), Some(2), 2),
            // not advertised by both
            (Some(3), None, 1),
            (None, Some(3), 1),
            (Some(1), Some(3), 1),
        ];
        for (sent, received, expected) in cases {
            // the open messages could be exchanged in any order
            let mut codec = BgpCodec::new(true);
            codec.encode(open(sent), &mut BytesMut::new()).unwrap();
            receive(&mut codec, open(received));
            assert_eq!(
                decode_update(&mut codec),
                Some(update(expected)),
                "{sent:?} {received:?}"
            );

            let mut codec = BgpCodec::new(true);
            receive(&mut codec, open(received));
            codec.encode(open(sent), &mut BytesMut::new()).unwrap();
            assert_eq!(
                decode_update(&mut codec),
                Some(update(expected)),
                "{sent:?} {received:?}"
            );
        }
    }

    /// Only the messages of the peer are observed, such as in a packet capture
    #[test]
    fn test_one_direction() {
        let mut codec = BgpCodec::new(true);
        receive(&mut codec, open(Some(2)));
        assert_eq!(decode_update(&mut codec), Some(update(2)));

        let mut codec = BgpCodec::new(true);
        receive(&mut codec, open(None));
        assert_eq!(decode_update(&mut codec), Some(update(1)));
    }
}
