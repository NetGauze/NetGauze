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

//! Multiple Labels Capability ([RFC8277](https://datatracker.ietf.org/doc/html/rfc8277)),
//! and capabilities framing ([RFC5492](https://datatracker.ietf.org/doc/html/rfc5492)).
//! See also the captured sessions in `assets/pcaps/bgp/multiple-labels`.

use crate::BgpOpenMessage;
use crate::capabilities::*;
use crate::open::BgpOpenMessageParameter;
use crate::wire::deserializer::BgpParsingContext;
use crate::wire::deserializer::capabilities::*;
use crate::wire::serializer::capabilities::BGPCapabilityWritingError;
use crate::wire::serializer::open::BgpOpenMessageWritingError;
use netgauze_iana::address_family::AddressType;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::test_helpers::*;
use netgauze_parse_utils::traits::ParseFromWithOneInput;
use std::collections::HashMap;
use std::net::Ipv4Addr;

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
