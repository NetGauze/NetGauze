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

use crate::capabilities::*;
use crate::iana::BgpRoleValue;
use crate::wire::deserializer::capabilities::*;
use crate::wire::serializer::capabilities::*;
use netgauze_iana::address_family::{AddressFamily, AddressType};
use netgauze_parse_utils::error::ParseError;
use netgauze_parse_utils::test_helpers::{
    test_parse_error_bytes_reader, test_parsed_completely_bytes_reader, test_write,
};

#[test]
fn test_route_refresh() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x02, 0x00];
    let bad_wire = [0x02, 1];

    let good = BgpCapability::RouteRefresh;
    let bad = BgpCapabilityParsingError::InvalidRouteRefreshLength {
        offset: 1,
        length: 1,
    };

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(&bad_wire, &bad);
    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_enhanced_route_refresh() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x46, 0x00];
    let bad_wire = [0x46, 1];

    let good = BgpCapability::EnhancedRouteRefresh;
    let bad = BgpCapabilityParsingError::InvalidEnhancedRouteRefreshLength {
        offset: 1,
        length: 1,
    };

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(&bad_wire, &bad);
    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_unrecognized_capability() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x00, 0x01, 0x01];

    let good = BgpCapability::Unrecognized(UnrecognizedCapability::new(0, vec![1]));

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_four_octet_as() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x41, 0x04, 0x00, 0x00, 0x00, 0x064];
    let invalid_length_wire = [0x41, 0x03, 0x00, 0x00, 0x00, 0x064];
    let bad_incomplete_wire = [0x41, 0x04, 0x00, 0x00, 0x00];

    let good = BgpCapability::FourOctetAs(FourOctetAsCapability::new(100));
    let invalid_length = BgpCapabilityParsingError::FourOctetAsCapabilityError(
        FourOctetAsCapabilityParsingError::InvalidLength {
            offset: 1,
            length: invalid_length_wire[1],
        },
    );
    let bad_incomplete = BgpCapabilityParsingError::FourOctetAsCapabilityError(
        FourOctetAsCapabilityParsingError::Parse(ParseError::UnexpectedEof {
            offset: 2,
            needed: 4,
            available: 3,
        }),
    );

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &invalid_length_wire,
        &invalid_length,
    );
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &bad_incomplete_wire,
        &bad_incomplete,
    );

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_extended_message() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x06, 0x00];
    let bad_invalid_length_wire = [0x06, 0x01];
    let bad_incomplete_wire = [0x06];

    let good = BgpCapability::ExtendedMessage;
    let bad_invalid_length = BgpCapabilityParsingError::InvalidExtendedMessageLength {
        offset: 1,
        length: 1,
    };
    let bad_incomplete = BgpCapabilityParsingError::InvalidExtendedMessageLength {
        offset: 1,
        length: 0,
    };

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &bad_invalid_length_wire,
        &bad_invalid_length,
    );
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &bad_incomplete_wire,
        &bad_incomplete,
    );

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_multi_protocol_extension() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x01, 0x04, 0x00, 0x01, 0x00, 0x01];
    let bad_invalid_length_wire = [0x01, 0x03, 0x00, 0x01, 0x00, 0x01];
    let bad_incomplete_wire = [0x01, 0x04, 0x00, 0x01, 0x00];

    let good = BgpCapability::MultiProtocolExtensions(MultiProtocolExtensionsCapability::new(
        AddressType::Ipv4Unicast,
    ));

    let bad_invalid_length = BgpCapabilityParsingError::MultiProtocolExtensionsCapabilityError(
        MultiProtocolExtensionsCapabilityParsingError::InvalidLength {
            offset: 1,
            length: bad_invalid_length_wire[1],
        },
    );
    let bad_incomplete = BgpCapabilityParsingError::MultiProtocolExtensionsCapabilityError(
        MultiProtocolExtensionsCapabilityParsingError::Parse(ParseError::UnexpectedEof {
            offset: 5,
            needed: 1,
            available: 0,
        }),
    );

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &bad_invalid_length_wire,
        &bad_invalid_length,
    );
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &bad_incomplete_wire,
        &bad_incomplete,
    );

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_graceful_restart() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x40, 0x02, 0xc0, 0x78];
    let good_address_family_wire = [0x40, 0x06, 0xc0, 0x78, 0x00, 0x01, 0x01, 0x80];

    let good = BgpCapability::GracefulRestartCapability(GracefulRestartCapability::new(
        true,
        true,
        120,
        vec![],
    ));
    let good_address_family =
        BgpCapability::GracefulRestartCapability(GracefulRestartCapability::new(
            true,
            true,
            120,
            vec![GracefulRestartAddressFamily::new(
                true,
                AddressType::Ipv4Unicast,
            )],
        ));

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parsed_completely_bytes_reader(&good_address_family_wire, &good_address_family);
    test_write(&good, &good_wire)?;
    test_write(&good_address_family, &good_address_family_wire)?;
    Ok(())
}

#[test]
fn test_parse_add_path() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x45, 0x04, 0x00, 0x02, 0x01, 0x03];
    let good_long_wire = [0x45, 0x08, 0x00, 0x01, 0x01, 0x02, 0x00, 0x02, 0x01, 0x01];
    let bad_send_receive_wire = [0x45, 0x04, 0x00, 0x02, 0x01, 0x04];
    let bad_incomplete_wire = [0x45, 0x03, 0x00, 0x02, 0x01, 0x03];

    let good = BgpCapability::AddPath(AddPathCapability::new(vec![AddPathAddressFamily::new(
        AddressType::Ipv6Unicast,
        true,
        true,
    )]));
    let good_long = BgpCapability::AddPath(AddPathCapability::new(vec![
        AddPathAddressFamily::new(AddressType::Ipv4Unicast, true, false),
        AddPathAddressFamily::new(AddressType::Ipv6Unicast, false, true),
    ]));
    let bad_send_receive = BgpCapabilityParsingError::AddPathCapabilityError(
        AddPathCapabilityParsingError::InvalidAddPathSendReceiveValue {
            offset: 5,
            value: bad_send_receive_wire[1],
        },
    );
    let bad_incomplete = BgpCapabilityParsingError::AddPathCapabilityError(
        AddPathCapabilityParsingError::Parse(ParseError::UnexpectedEof {
            offset: 5,
            needed: 1,
            available: 0,
        }),
    );

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parsed_completely_bytes_reader(&good_long_wire, &good_long);
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &bad_send_receive_wire,
        &bad_send_receive,
    );
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &bad_incomplete_wire,
        &bad_incomplete,
    );

    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_extended_next_hop_encoding() -> Result<(), ExtendedNextHopEncodingCapabilityWritingError> {
    let good_wire = [0x00, 0x01, 0x00, 0x01, 0x00, 0x02];
    let invalid_length_wire = [0x00, 0x01, 0x00, 0x01, 0x00];
    let invalid_afi_wire = [0xff, 0xfe, 0x00, 0x01, 0x00, 0x02];
    let invalid_safi_wire = [0x00, 0x01, 0x00, 0x00, 0x00, 0x02];

    let good = ExtendedNextHopEncoding::new(AddressType::Ipv4Unicast, AddressFamily::IPv6);
    let invalid_length =
        ExtendedNextHopEncodingCapabilityParsingError::Parse(ParseError::UnexpectedEof {
            offset: 0,
            needed: 6,
            available: 5,
        });
    let invalid_afi = ExtendedNextHopEncodingCapabilityParsingError::UndefinedAddressFamily {
        offset: 0,
        afi: 65534,
    };
    let invalid_safi =
        ExtendedNextHopEncodingCapabilityParsingError::UndefinedSubsequentAddressFamily {
            // The SAFI is a 2-octet field here, spanning offsets 2..4
            offset: 2,
            safi: 0,
        };

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parse_error_bytes_reader::<
        ExtendedNextHopEncoding,
        ExtendedNextHopEncodingCapabilityParsingError,
    >(&invalid_length_wire, &invalid_length);
    test_parse_error_bytes_reader::<
        ExtendedNextHopEncoding,
        ExtendedNextHopEncodingCapabilityParsingError,
    >(&invalid_afi_wire, &invalid_afi);
    test_parse_error_bytes_reader::<
        ExtendedNextHopEncoding,
        ExtendedNextHopEncodingCapabilityParsingError,
    >(&invalid_safi_wire, &invalid_safi);

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_extended_next_hop_encodings() -> Result<(), BGPCapabilityWritingError> {
    let good_zero_afi_wire = [0x00];
    let good_one_afi_wire = [0x06, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02];
    let good_two_afi_wire = [
        0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02,
    ];

    let good_zero_afi = ExtendedNextHopEncodingCapability::new(vec![]);
    let good_one_afi = ExtendedNextHopEncodingCapability::new(vec![ExtendedNextHopEncoding::new(
        AddressType::Ipv4Unicast,
        AddressFamily::IPv6,
    )]);
    let good_two_afi = ExtendedNextHopEncodingCapability::new(vec![
        ExtendedNextHopEncoding::new(AddressType::Ipv4Unicast, AddressFamily::IPv6),
        ExtendedNextHopEncoding::new(AddressType::Ipv6Unicast, AddressFamily::IPv6),
    ]);

    test_parsed_completely_bytes_reader(&good_zero_afi_wire, &good_zero_afi);
    test_parsed_completely_bytes_reader(&good_one_afi_wire, &good_one_afi);
    test_parsed_completely_bytes_reader(&good_two_afi_wire, &good_two_afi);

    test_write(&good_zero_afi, &good_zero_afi_wire)?;
    test_write(&good_one_afi, &good_one_afi_wire)?;
    test_write(&good_two_afi, &good_two_afi_wire)?;
    Ok(())
}

#[test]
fn test_extended_next_hop_encoding_capability() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [
        5, 18, 0, 1, 0, 1, 0, 2, 0, 1, 0, 2, 0, 2, 0, 1, 0, 128, 0, 2,
    ];

    let good =
        BgpCapability::ExtendedNextHopEncoding(ExtendedNextHopEncodingCapability::new(vec![
            ExtendedNextHopEncoding::new(AddressType::Ipv4Unicast, AddressFamily::IPv6),
            ExtendedNextHopEncoding::new(AddressType::Ipv4Multicast, AddressFamily::IPv6),
            ExtendedNextHopEncoding::new(AddressType::Ipv4MplsLabeledVpn, AddressFamily::IPv6),
        ]));

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bgp_role_capability() -> Result<(), BGPCapabilityWritingError> {
    // RFC 9234 Section 4.1, Table 1
    let cases = [
        (0u8, BgpRoleValue::Provider),
        (1u8, BgpRoleValue::RS),
        (2u8, BgpRoleValue::RsClient),
        (3u8, BgpRoleValue::Customer),
        (4u8, BgpRoleValue::Peer),
    ];

    for (code, role) in cases {
        let good_wire = [9, 1, code];
        let good = BgpCapability::BgpRole(BgpRoleCapability::new(role));
        assert_eq!(u8::from(role), code);
        assert_eq!(BgpRoleValue::try_from(code), Ok(role));
        test_parsed_completely_bytes_reader(&good_wire, &good);
        test_write(&good, &good_wire)?;
    }

    for undefined_code in [5u8, 255u8] {
        let undefined_role_wire = [9, 1, undefined_code];
        let undefined_role = BgpCapabilityParsingError::BgpRoleCapabilityError(
            BgpRoleCapabilityParsingError::UndefinedBgpRoleValue {
                offset: 2,
                code: undefined_code,
            },
        );
        test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
            &undefined_role_wire,
            &undefined_role,
        );
    }

    let invalid_length_wire = [9, 255, 4];
    let invalid_length = BgpCapabilityParsingError::BgpRoleCapabilityError(
        BgpRoleCapabilityParsingError::InvalidLength {
            offset: 1,
            length: invalid_length_wire[1],
        },
    );
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(
        &invalid_length_wire,
        &invalid_length,
    );

    Ok(())
}

#[test]
fn test_experimental_capabilities() -> Result<(), BGPCapabilityWritingError> {
    // IANA defines the codes 239-254 as reserved for Experimental Use
    for code in 239..255 {
        let good_wire = [code, 0x01, 0x01];

        let code = ExperimentalCapabilityCode::from_repr(code).unwrap();
        let good = BgpCapability::Experimental(ExperimentalCapability::new(code, vec![1]));

        test_parsed_completely_bytes_reader(&good_wire, &good);
        test_write(&good, &good_wire)?;
    }
    Ok(())
}

/// Long-Lived Graceful Restart, [RFC9494](https://datatracker.ietf.org/doc/html/rfc9494)
///
/// `good_wire` is taken verbatim off the wire from FRRouting 10.8: capability
/// code 71, length 7, then the single tuple `<AFI=1, SAFI=1, F=1, LLST=0>`.
#[test]
fn test_long_lived_graceful_restart() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x47, 0x07, 0x00, 0x01, 0x01, 0x80, 0x00, 0x00, 0x00];
    let good =
        BgpCapability::LongLivedGracefulRestart(LongLivedGracefulRestartCapability::new(vec![
            LongLivedGracefulRestartAddressFamily::new(true, AddressType::Ipv4Unicast, 0),
        ]));

    // An empty capability is legal: it advertises LLGR for no address family.
    let empty_wire = [0x47, 0x00];
    let empty =
        BgpCapability::LongLivedGracefulRestart(LongLivedGracefulRestartCapability::new(vec![]));

    // Two families, forwarding state preserved only for the second, and a
    // stale time that exercises the full 24-bit field.
    let multi_wire = [
        0x47, 0x0e, 0x00, 0x01, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x02, 0x01, 0x80, 0xff, 0xff,
        0xff,
    ];
    let multi =
        BgpCapability::LongLivedGracefulRestart(LongLivedGracefulRestartCapability::new(vec![
            LongLivedGracefulRestartAddressFamily::new(false, AddressType::Ipv4Unicast, 3600),
            LongLivedGracefulRestartAddressFamily::new(
                true,
                AddressType::Ipv6Unicast,
                LongLivedGracefulRestartAddressFamily::MAX_STALE_TIME,
            ),
        ]));

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parsed_completely_bytes_reader(&empty_wire, &empty);
    test_parsed_completely_bytes_reader(&multi_wire, &multi);
    test_write(&good, &good_wire)?;
    test_write(&empty, &empty_wire)?;
    test_write(&multi, &multi_wire)?;
    Ok(())
}

/// The reserved bits of the flags octet MUST be ignored on receipt (RFC 9494
/// Section 4), so a peer setting them must not change how we decode.
#[test]
fn test_long_lived_graceful_restart_ignores_reserved_flag_bits() {
    let reserved_bits_set = [0x47, 0x07, 0x00, 0x01, 0x01, 0xff, 0x00, 0x00, 0x2a];
    let expected =
        BgpCapability::LongLivedGracefulRestart(LongLivedGracefulRestartCapability::new(vec![
            LongLivedGracefulRestartAddressFamily::new(true, AddressType::Ipv4Unicast, 42),
        ]));
    test_parsed_completely_bytes_reader(&reserved_bits_set, &expected);
}

/// The value is a whole number of 7-octet tuples; a length that is not a
/// multiple of 7 is malformed rather than an unknown address family.
#[test]
fn test_long_lived_graceful_restart_bad_length() {
    let bad_wire = [0x47, 0x05, 0x00, 0x01, 0x01, 0x80, 0x00];
    let bad = BgpCapabilityParsingError::LongLivedGracefulRestartCapabilityError(
        LongLivedGracefulRestartCapabilityParsingError::InvalidLength {
            offset: 1,
            length: 5,
        },
    );
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(&bad_wire, &bad);
}

/// FQDN / hostname capability,
/// [draft-walton-bgp-hostname-capability](https://datatracker.ietf.org/doc/html/draft-walton-bgp-hostname-capability-01)
///
/// `good_wire` is taken verbatim off the wire from FRRouting 10.8: capability
/// code 73, length 4, hostname "r1", and a zero-length domain name.
#[test]
fn test_fqdn_capability() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x49, 0x04, 0x02, 0x72, 0x31, 0x00];
    let good = BgpCapability::Fqdn(FqdnCapability::new("r1".into(), "".into()));

    // Both names populated
    let with_domain_wire = [
        0x49, 0x10, 0x03, 0x72, 0x74, 0x72, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
        0x63, 0x6f, 0x6d,
    ];
    let with_domain = BgpCapability::Fqdn(FqdnCapability::new("rtr".into(), "example.com".into()));

    // Both names empty is legal: two zero-length fields
    let empty_wire = [0x49, 0x02, 0x00, 0x00];
    let empty = BgpCapability::Fqdn(FqdnCapability::new("".into(), "".into()));

    // The draft specifies UTF-8, so non-ASCII names must round-trip
    let utf8_wire = [
        0x49, 0x0a, 0x05, 0x72, 0xc3, 0xb6, 0x75, 0x74, 0x03, 0x6e, 0x65, 0x74,
    ];
    let utf8 = BgpCapability::Fqdn(FqdnCapability::new("röut".into(), "net".into()));

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parsed_completely_bytes_reader(&with_domain_wire, &with_domain);
    test_parsed_completely_bytes_reader(&empty_wire, &empty);
    test_parsed_completely_bytes_reader(&utf8_wire, &utf8);
    test_write(&good, &good_wire)?;
    test_write(&with_domain, &with_domain_wire)?;
    test_write(&empty, &empty_wire)?;
    test_write(&utf8, &utf8_wire)?;
    Ok(())
}

/// A name that is not valid UTF-8 must be reported rather than silently
/// replaced, since the value is operator-facing.
#[test]
fn test_fqdn_capability_invalid_utf8() {
    // 0xff is not a valid UTF-8 byte
    let bad_wire = [0x49, 0x04, 0x02, 0x72, 0xff, 0x00];
    let bad =
        BgpCapabilityParsingError::FqdnCapabilityError(FqdnCapabilityParsingError::InvalidUtf8 {
            offset: 3,
            field: "hostname".into(),
            error: "invalid utf-8 sequence of 1 bytes from index 1".into(),
        });
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(&bad_wire, &bad);
}

/// PATHS-LIMIT capability,
/// [draft-abraitis-idr-addpath-paths-limit](https://datatracker.ietf.org/doc/html/draft-abraitis-idr-addpath-paths-limit)
///
/// `good_wire` is taken verbatim off the wire from FRRouting 10.8: capability
/// code 76, length 5, then the tuple `<AFI=1, SAFI=1, limit=0>`. A zero limit
/// carries no information (the draft says consumers SHOULD ignore the tuple)
/// but is preserved so the capability round-trips byte for byte.
#[test]
fn test_paths_limit_capability() -> Result<(), BGPCapabilityWritingError> {
    let good_wire = [0x4c, 0x05, 0x00, 0x01, 0x01, 0x00, 0x00];
    let good = BgpCapability::PathsLimit(PathsLimitCapability::new(vec![
        PathsLimitAddressFamily::new(AddressType::Ipv4Unicast, 0),
    ]));

    // FRRouting also advertises the capability with no tuples at all, which the
    // draft allows: the sender has no limits to communicate.
    let empty_wire = [0x4c, 0x00];
    let empty = BgpCapability::PathsLimit(PathsLimitCapability::new(vec![]));

    // Two families with real limits, exercising the full 16-bit field
    let multi_wire = [
        0x4c, 0x0a, 0x00, 0x01, 0x01, 0x00, 0x80, 0x00, 0x02, 0x01, 0xff, 0xff,
    ];
    let multi = BgpCapability::PathsLimit(PathsLimitCapability::new(vec![
        PathsLimitAddressFamily::new(AddressType::Ipv4Unicast, 128),
        PathsLimitAddressFamily::new(AddressType::Ipv6Unicast, u16::MAX),
    ]));

    test_parsed_completely_bytes_reader(&good_wire, &good);
    test_parsed_completely_bytes_reader(&empty_wire, &empty);
    test_parsed_completely_bytes_reader(&multi_wire, &multi);
    test_write(&good, &good_wire)?;
    test_write(&empty, &empty_wire)?;
    test_write(&multi, &multi_wire)?;
    Ok(())
}

/// The value is a whole number of 5-octet tuples; anything else is malformed
/// rather than an unknown address family.
#[test]
fn test_paths_limit_capability_bad_length() {
    let bad_wire = [0x4c, 0x04, 0x00, 0x01, 0x01, 0x00];
    let bad = BgpCapabilityParsingError::PathsLimitCapabilityError(
        PathsLimitCapabilityParsingError::InvalidLength {
            offset: 1,
            length: 4,
        },
    );
    test_parse_error_bytes_reader::<BgpCapability, BgpCapabilityParsingError>(&bad_wire, &bad);
}
