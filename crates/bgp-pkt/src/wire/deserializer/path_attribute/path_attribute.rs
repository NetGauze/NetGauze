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
// limitations under the License.Get the
// [netgauze_iana::address_family::AddressType] of a given NLRI

//! Deserializer for BGP Path Attributes

use crate::community::{Community, ExtendedCommunity, ExtendedCommunityIpv6, LargeCommunity};
use crate::iana::{AigpAttributeType, PathAttributeType, UndefinedPathAttributeType};
use crate::nlri::{
    BgpLsNlri, BgpLsVpnNlri, Ipv4MplsVpnUnicastAddress, Ipv4MulticastAddress,
    Ipv4NlriMplsLabelsAddress, Ipv4UnicastAddress, Ipv6MplsVpnUnicastAddress, Ipv6MulticastAddress,
    Ipv6NlriMplsLabelsAddress, Ipv6UnicastAddress, L2EvpnAddress, LabeledNextHop,
    RouteTargetMembershipAddress,
};
use crate::path_attribute::*;
use crate::wire::ACCUMULATED_IGP_METRIC;
use crate::wire::deserializer::BgpParsingContext;
use crate::wire::deserializer::community::*;
use crate::wire::deserializer::nlri::*;
use crate::wire::deserializer::path_attribute::{
    BgpLsAttributeParsingError, SegmentIdentifierParsingError,
};
use crate::wire::serializer::nlri::{IPV4_LEN, IPV6_LEN, IPV6_WITH_LINK_LOCAL_LEN};
use netgauze_iana::address_family::{AddressFamily, AddressType, SubsequentAddressFamily};
use netgauze_parse_utils::common::IpAddrParsingError;
use netgauze_parse_utils::error::ParseError;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::traits::{
    ParseFrom, ParseFromWithOneInput, ParseFromWithThreeInputs, ParseFromWithTwoInputs,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const OPTIONAL_PATH_ATTRIBUTE_MASK: u8 = 0x80;
const TRANSITIVE_PATH_ATTRIBUTE_MASK: u8 = 0x40;
const PARTIAL_PATH_ATTRIBUTE_MASK: u8 = 0x20;
pub(crate) const EXTENDED_LENGTH_PATH_ATTRIBUTE_MASK: u8 = 0x10;
pub(crate) const ORIGIN_LEN: u16 = 1;
pub(crate) const NEXT_HOP_LEN: u16 = 4;
pub(crate) const MULTI_EXIT_DISCRIMINATOR_LEN: u16 = 4;
pub(crate) const ORIGINATOR_LEN: u16 = 4;
pub(crate) const LOCAL_PREFERENCE_LEN: u16 = 4;
pub(crate) const ATOMIC_AGGREGATE_LEN: u16 = 0;
pub(crate) const AS2_AGGREGATOR_LEN: u16 = 6;
pub(crate) const AS4_AGGREGATOR_LEN: u16 = 8;

#[inline]
const fn check_length(attr_len: PathAttributeLength, expected: u16) -> bool {
    match attr_len {
        PathAttributeLength::U8(len) => len as u16 == expected,
        PathAttributeLength::U16(len) => len == expected,
    }
}

#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error, Serialize, Deserialize)]
pub enum PathAttributeParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error("in origin: {0}")]
    OriginError(#[from] OriginParsingError),
    #[error("in AS path: {0}")]
    AsPathError(#[from] AsPathParsingError),
    #[error("in next hop: {0}")]
    NextHopError(#[from] NextHopParsingError),
    #[error("in multi-exit discriminator: {0}")]
    MultiExitDiscriminatorError(#[from] MultiExitDiscriminatorParsingError),
    #[error("in local preference: {0}")]
    LocalPreferenceError(#[from] LocalPreferenceParsingError),
    #[error("in atomic aggregate: {0}")]
    AtomicAggregateError(#[from] AtomicAggregateParsingError),
    #[error("in aggregator: {0}")]
    AggregatorError(#[from] AggregatorParsingError),
    #[error("in communities: {0}")]
    CommunitiesError(#[from] CommunitiesParsingError),
    #[error("in extended communities: {0}")]
    ExtendedCommunitiesError(#[from] ExtendedCommunitiesParsingError),
    #[error("in IPv6 extended communities: {0}")]
    ExtendedCommunitiesErrorIpv6(#[from] ExtendedCommunitiesIpv6ParsingError),
    #[error("in large communities: {0}")]
    LargeCommunitiesError(#[from] LargeCommunitiesParsingError),
    #[error("in originator: {0}")]
    OriginatorError(#[from] OriginatorParsingError),
    #[error("in cluster list: {0}")]
    ClusterListError(#[from] ClusterListParsingError),
    #[error("in MP reach: {0}")]
    MpReachErrorError(#[from] MpReachParsingError),
    #[error("in MP unreach: {0}")]
    MpUnreachErrorError(#[from] MpUnreachParsingError),
    #[error("in only to customer: {0}")]
    OnlyToCustomerError(#[from] OnlyToCustomerParsingError),
    #[error("in AIGP: {0}")]
    AigpError(#[from] AigpParsingError),
    #[error("in BGP-LS: {0}")]
    BgpLsError(#[from] BgpLsAttributeParsingError),
    #[error("in segment identifier: {0}")]
    SegmentIdentifierParsingError(#[from] SegmentIdentifierParsingError),
    #[error("in unknown attribute: {0}")]
    UnknownAttributeError(#[from] UnknownAttributeParsingError),
    #[error("malformed path attribute {value:?} at byte offset {offset}: {invalid_attribute}")]
    InvalidPathAttribute {
        offset: usize,
        invalid_attribute: InvalidPathAttribute,
        value: Result<PathAttributeType, u8>,
    },
}

impl<'a> ParseFromWithOneInput<'a, &mut BgpParsingContext> for PathAttribute {
    type Error = PathAttributeParsingError;
    fn parse(cur: &mut SliceReader<'a>, ctx: &mut BgpParsingContext) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let (asn4, multiple_labels, add_path_map) = (ctx.asn4, &ctx.multiple_labels, &ctx.add_path);
        let attributes = cur.read_u8()?;
        let code = cur.read_u8()?;
        let optional = attributes & OPTIONAL_PATH_ATTRIBUTE_MASK == OPTIONAL_PATH_ATTRIBUTE_MASK;
        let transitive =
            attributes & TRANSITIVE_PATH_ATTRIBUTE_MASK == TRANSITIVE_PATH_ATTRIBUTE_MASK;
        let partial = attributes & PARTIAL_PATH_ATTRIBUTE_MASK == PARTIAL_PATH_ATTRIBUTE_MASK;
        let extended_length =
            attributes & EXTENDED_LENGTH_PATH_ATTRIBUTE_MASK == EXTENDED_LENGTH_PATH_ATTRIBUTE_MASK;
        let value = match PathAttributeType::try_from(code) {
            Ok(PathAttributeType::Origin) => {
                let value = Origin::parse(cur, extended_length)?;
                PathAttributeValue::Origin(value)
            }
            Ok(PathAttributeType::AsPath) => {
                let value = AsPath::parse(cur, extended_length, asn4)?;
                PathAttributeValue::AsPath(value)
            }
            Ok(PathAttributeType::As4Path) => {
                let value = As4Path::parse(cur, extended_length)?;
                PathAttributeValue::As4Path(value)
            }
            Ok(PathAttributeType::NextHop) => {
                let value = NextHop::parse(cur, extended_length)?;
                PathAttributeValue::NextHop(value)
            }
            Ok(PathAttributeType::MultiExitDiscriminator) => {
                let value = MultiExitDiscriminator::parse(cur, extended_length)?;
                PathAttributeValue::MultiExitDiscriminator(value)
            }
            Ok(PathAttributeType::LocalPreference) => {
                let value = LocalPreference::parse(cur, extended_length)?;
                PathAttributeValue::LocalPreference(value)
            }
            Ok(PathAttributeType::AtomicAggregate) => {
                let value = AtomicAggregate::parse(cur, extended_length)?;
                PathAttributeValue::AtomicAggregate(value)
            }
            Ok(PathAttributeType::Aggregator) => {
                let value = Aggregator::parse(cur, extended_length, asn4)?;
                PathAttributeValue::Aggregator(value)
            }
            Ok(PathAttributeType::Communities) => {
                let value = Communities::parse(cur, extended_length)?;
                PathAttributeValue::Communities(value)
            }
            Ok(PathAttributeType::ExtendedCommunities) => {
                let value = ExtendedCommunities::parse(cur, extended_length)?;
                PathAttributeValue::ExtendedCommunities(value)
            }
            Ok(PathAttributeType::ExtendedCommunitiesIpv6) => {
                let value = ExtendedCommunitiesIpv6::parse(cur, extended_length)?;
                PathAttributeValue::ExtendedCommunitiesIpv6(value)
            }
            Ok(PathAttributeType::LargeCommunities) => {
                let value = LargeCommunities::parse(cur, extended_length)?;
                PathAttributeValue::LargeCommunities(value)
            }
            Ok(PathAttributeType::OriginatorId) => {
                let value = Originator::parse(cur, extended_length)?;
                PathAttributeValue::Originator(value)
            }
            Ok(PathAttributeType::ClusterList) => {
                let value = ClusterList::parse(cur, extended_length)?;
                PathAttributeValue::ClusterList(value)
            }
            Ok(PathAttributeType::MpReachNlri) => {
                let value = MpReach::parse(cur, extended_length, multiple_labels, add_path_map)?;
                PathAttributeValue::MpReach(value)
            }
            Ok(PathAttributeType::MpUnreachNlri) => {
                let value = MpUnreach::parse(cur, extended_length, multiple_labels, add_path_map)?;
                PathAttributeValue::MpUnreach(value)
            }
            Ok(PathAttributeType::OnlyToCustomer) => {
                let value = OnlyToCustomer::parse(cur, extended_length)?;
                PathAttributeValue::OnlyToCustomer(value)
            }
            Ok(PathAttributeType::AccumulatedIgp) => {
                let value = Aigp::parse(cur, extended_length)?;
                PathAttributeValue::Aigp(value)
            }
            Ok(PathAttributeType::BgpLsAttribute) => {
                let value = BgpLsAttribute::parse(cur, extended_length)?;
                PathAttributeValue::BgpLs(value)
            }
            Ok(PathAttributeType::BgpPrefixSid) => {
                let value = PrefixSegmentIdentifier::parse(cur, extended_length)?;
                PathAttributeValue::PrefixSegmentIdentifier(value)
            }
            Ok(_code) => {
                let value = UnknownAttribute::parse(cur, code, extended_length)?;
                PathAttributeValue::UnknownAttribute(value)
            }
            Err(UndefinedPathAttributeType(_code)) => {
                let value = UnknownAttribute::parse(cur, code, extended_length)?;
                PathAttributeValue::UnknownAttribute(value)
            }
        };
        let attr = match PathAttribute::from(optional, transitive, partial, extended_length, value)
        {
            Ok(attr) => attr,
            Err((value, err)) => {
                return Err(PathAttributeParsingError::InvalidPathAttribute {
                    offset,
                    invalid_attribute: err,
                    value: value.path_attribute_type(),
                });
            }
        };
        Ok(attr)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum OriginParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(
        "invalid ORIGIN attribute length {length} at byte offset {offset} (expected {ORIGIN_LEN})"
    )]
    InvalidOriginLength {
        offset: usize,
        length: PathAttributeLength,
    },
    #[error(
        "unknown ORIGIN value {code} at byte offset {offset} (expected 0=IGP, 1=EGP, 2=INCOMPLETE)"
    )]
    UndefinedOrigin { offset: usize, code: u8 },
}

impl<'a> ParseFromWithOneInput<'a, bool> for Origin {
    type Error = OriginParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let length = if extended_length {
            let raw = cur.read_u16_be()?;
            PathAttributeLength::U16(raw)
        } else {
            let raw = cur.read_u8()?;
            PathAttributeLength::U8(raw)
        };
        if !check_length(length, ORIGIN_LEN) {
            return Err(OriginParsingError::InvalidOriginLength { offset, length });
        }
        let offset = cur.offset();
        let code = cur.read_u8()?;
        let origin = Origin::try_from(code)
            .map_err(|_| OriginParsingError::UndefinedOrigin { offset, code })?;
        Ok(origin)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum AsPathParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    /// RFC 7606: An AS_PATH is considered malformed, if it has a Path Segment
    /// Length field of zero.
    #[error("AS_PATH segment has a length of zero at byte offset {offset}")]
    ZeroSegmentLength { offset: usize },
    /// Invalid Length
    #[error(
        "invalid AS_PATH length at byte offset {offset}: found {found} bytes, expected {expecting}"
    )]
    InvalidAsPathLength {
        offset: usize,
        expecting: usize,
        found: usize,
    },
    #[error(
        "unknown AS_PATH segment type {code} at byte offset {offset} (expected 1=AS_SET, 2=AS_SEQUENCE, 3=AS_CONFED_SEQUENCE, 4=AS_CONFED_SET)"
    )]
    UndefinedAsPathSegmentType { offset: usize, code: u8 },
}

impl<'a> ParseFromWithTwoInputs<'a, bool, bool> for AsPath {
    type Error = AsPathParsingError;
    fn parse(
        cur: &mut SliceReader<'a>,
        extended_length: bool,
        asn4: bool,
    ) -> Result<Self, Self::Error> {
        let mut segments_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        if asn4 {
            let mut segments = Vec::new();
            while !segments_buf.is_empty() {
                let segment = As4PathSegment::parse(&mut segments_buf)?;
                segments.push(segment);
            }
            Ok(Self::As4PathSegments(segments.into_boxed_slice()))
        } else {
            let mut segments = Vec::new();
            while !segments_buf.is_empty() {
                let segment = As2PathSegment::parse(&mut segments_buf)?;
                segments.push(segment);
            }
            Ok(Self::As2PathSegments(segments.into_boxed_slice()))
        }
    }
}

impl<'a> ParseFrom<'a> for As2PathSegment {
    type Error = AsPathParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let code = cur.read_u8()?;
        let segment_type = AsPathSegmentType::try_from(code)
            .map_err(|_| AsPathParsingError::UndefinedAsPathSegmentType { offset, code })?;
        let offset = cur.offset();
        let count = cur.read_u8()?;
        if count == 0 {
            return Err(AsPathParsingError::ZeroSegmentLength { offset });
        }
        let count = count as usize;
        let expecting = count * 2;
        if cur.remaining() < expecting {
            return Err(AsPathParsingError::InvalidAsPathLength {
                offset,
                expecting,
                found: cur.remaining(),
            });
        }
        let mut as_numbers = Vec::with_capacity(count);
        for _ in 0..count {
            let asnum = cur.read_u16_be()?;
            as_numbers.push(asnum);
        }
        Ok(As2PathSegment::new(segment_type, as_numbers))
    }
}

impl<'a> ParseFrom<'a> for As4PathSegment {
    type Error = AsPathParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let code = cur.read_u8()?;
        let segment_type = AsPathSegmentType::try_from(code)
            .map_err(|_| AsPathParsingError::UndefinedAsPathSegmentType { offset, code })?;
        let offset = cur.offset();
        let count = cur.read_u8()?;
        if count == 0 {
            return Err(AsPathParsingError::ZeroSegmentLength { offset });
        }
        let count = count as usize;
        let expecting = count * 4;
        if cur.remaining() < expecting {
            return Err(AsPathParsingError::InvalidAsPathLength {
                offset,
                expecting,
                found: cur.remaining(),
            });
        }
        let mut as_numbers = Vec::with_capacity(count);
        for _ in 0..count {
            let asnum = cur.read_u32_be()?;
            as_numbers.push(asnum);
        }
        Ok(As4PathSegment::new(segment_type, as_numbers))
    }
}

impl<'a> ParseFromWithOneInput<'a, bool> for As4Path {
    type Error = AsPathParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let mut segments_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        let mut segments = Vec::new();
        while !segments_buf.is_empty() {
            let segment = As4PathSegment::parse(&mut segments_buf)?;
            segments.push(segment);
        }
        Ok(Self::new(segments))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum NextHopParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(
        "invalid NEXT_HOP attribute length {length} at byte offset {offset} (expected {NEXT_HOP_LEN})"
    )]
    InvalidNextHopLength {
        offset: usize,
        length: PathAttributeLength,
    },
}

impl<'a> ParseFromWithOneInput<'a, bool> for NextHop {
    type Error = NextHopParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let length = if extended_length {
            let raw = cur.read_u16_be()?;
            PathAttributeLength::U16(raw)
        } else {
            let raw = cur.read_u8()?;
            PathAttributeLength::U8(raw)
        };
        if !check_length(length, NEXT_HOP_LEN) {
            return Err(NextHopParsingError::InvalidNextHopLength { offset, length });
        }
        let address = cur.read_u32_be()?;
        let address = Ipv4Addr::from(address);
        Ok(NextHop::new(address))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum MultiExitDiscriminatorParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(
        "invalid MULTI_EXIT_DISC attribute length {length} at byte offset {offset} (expected {MULTI_EXIT_DISCRIMINATOR_LEN})"
    )]
    InvalidLength {
        offset: usize,
        length: PathAttributeLength,
    },
}

impl<'a> ParseFromWithOneInput<'a, bool> for MultiExitDiscriminator {
    type Error = MultiExitDiscriminatorParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let length = if extended_length {
            let raw = cur.read_u16_be()?;
            PathAttributeLength::U16(raw)
        } else {
            let raw = cur.read_u8()?;
            PathAttributeLength::U8(raw)
        };
        if !check_length(length, MULTI_EXIT_DISCRIMINATOR_LEN) {
            return Err(MultiExitDiscriminatorParsingError::InvalidLength { offset, length });
        }

        let metric = cur.read_u32_be()?;
        Ok(MultiExitDiscriminator::new(metric))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum LocalPreferenceParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(
        "invalid LOCAL_PREF attribute length {length} at byte offset {offset} (expected {LOCAL_PREFERENCE_LEN})"
    )]
    InvalidLength {
        offset: usize,
        length: PathAttributeLength,
    },
}

impl<'a> ParseFromWithOneInput<'a, bool> for LocalPreference {
    type Error = LocalPreferenceParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let length = if extended_length {
            let raw = cur.read_u16_be()?;
            PathAttributeLength::U16(raw)
        } else {
            let raw = cur.read_u8()?;
            PathAttributeLength::U8(raw)
        };
        if !check_length(length, LOCAL_PREFERENCE_LEN) {
            return Err(LocalPreferenceParsingError::InvalidLength { offset, length });
        }

        let pref = cur.read_u32_be()?;
        Ok(LocalPreference::new(pref))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum AtomicAggregateParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(
        "invalid ATOMIC_AGGREGATE attribute length {length} at byte offset {offset} (expected {ATOMIC_AGGREGATE_LEN})"
    )]
    InvalidLength {
        offset: usize,
        length: PathAttributeLength,
    },
}

impl<'a> ParseFromWithOneInput<'a, bool> for AtomicAggregate {
    type Error = AtomicAggregateParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let length = if extended_length {
            let raw = cur.read_u16_be()?;
            PathAttributeLength::U16(raw)
        } else {
            let raw = cur.read_u8()?;
            PathAttributeLength::U8(raw)
        };
        if !check_length(length, ATOMIC_AGGREGATE_LEN) {
            return Err(AtomicAggregateParsingError::InvalidLength { offset, length });
        }
        Ok(AtomicAggregate)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum AggregatorParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(
        "invalid AGGREGATOR attribute length {length} at byte offset {offset} (expected {AS2_AGGREGATOR_LEN} with 2-octet ASNs or {AS4_AGGREGATOR_LEN} with 4-octet ASNs)"
    )]
    InvalidLength {
        offset: usize,
        length: PathAttributeLength,
    },
}

impl<'a> ParseFromWithTwoInputs<'a, bool, bool> for Aggregator {
    type Error = AggregatorParsingError;
    fn parse(
        cur: &mut SliceReader<'a>,
        extended_length: bool,
        asn4: bool,
    ) -> Result<Self, Self::Error> {
        if asn4 {
            let as4_agg = As4Aggregator::parse(cur, extended_length)?;
            Ok(Aggregator::As4Aggregator(as4_agg))
        } else {
            let as2_agg = As2Aggregator::parse(cur, extended_length)?;
            Ok(Aggregator::As2Aggregator(as2_agg))
        }
    }
}

impl<'a> ParseFromWithOneInput<'a, bool> for As2Aggregator {
    type Error = AggregatorParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let length = if extended_length {
            let raw = cur.read_u16_be()?;
            PathAttributeLength::U16(raw)
        } else {
            let raw = cur.read_u8()?;
            PathAttributeLength::U8(raw)
        };
        if !check_length(length, AS2_AGGREGATOR_LEN) {
            return Err(AggregatorParsingError::InvalidLength { offset, length });
        }
        let asn = cur.read_u16_be()?;
        let origin = cur.read_u32_be()?;

        Ok(As2Aggregator::new(asn, Ipv4Addr::from(origin)))
    }
}

impl<'a> ParseFromWithOneInput<'a, bool> for As4Aggregator {
    type Error = AggregatorParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let length = if extended_length {
            let raw = cur.read_u16_be()?;
            PathAttributeLength::U16(raw)
        } else {
            let raw = cur.read_u8()?;
            PathAttributeLength::U8(raw)
        };
        if !check_length(length, AS4_AGGREGATOR_LEN) {
            return Err(AggregatorParsingError::InvalidLength { offset, length });
        }
        let asn = cur.read_u32_be()?;
        let origin = cur.read_u32_be()?;

        Ok(As4Aggregator::new(asn, Ipv4Addr::from(origin)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum MpReachParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error("unknown address family {afi} in MP_REACH_NLRI at byte offset {offset}")]
    UndefinedAddressFamily { offset: usize, afi: u16 },
    #[error("unknown subsequent address family {safi} in MP_REACH_NLRI at byte offset {offset}")]
    UndefinedSubsequentAddressFamily { offset: usize, safi: u8 },
    #[error("invalid MP_REACH_NLRI next hop for {address_type}: {error}")]
    IpAddrError {
        address_type: AddressType,
        error: IpAddrParsingError,
    },
    #[error("invalid MP_REACH_NLRI labeled next hop for {address_type}: {error}")]
    LabeledNextHopError {
        address_type: AddressType,
        error: LabeledNextHopParsingError,
    },
    #[error("in IPv4 unicast address: {0}")]
    Ipv4UnicastAddressError(#[from] Ipv4UnicastAddressParsingError),
    #[error("in IPv4 multicast address: {0}")]
    Ipv4MulticastAddressError(#[from] Ipv4MulticastAddressParsingError),
    #[error("in IPv4 NLRI MPLS labels address: {0}")]
    Ipv4NlriMplsLabelsAddressError(#[from] Ipv4NlriMplsLabelsAddressParsingError),
    #[error("in IPv4 MPLS VPN unicast address: {0}")]
    Ipv4MplsVpnUnicastAddressError(#[from] Ipv4MplsVpnUnicastAddressParsingError),
    #[error("in IPv6 unicast address: {0}")]
    Ipv6UnicastAddressError(#[from] Ipv6UnicastAddressParsingError),
    #[error("in IPv6 NLRI MPLS labels address: {0}")]
    Ipv6NlriMplsLabelsAddressError(#[from] Ipv6NlriMplsLabelsAddressParsingError),
    #[error("in IPv6 multicast address: {0}")]
    Ipv6MulticastAddressError(#[from] Ipv6MulticastAddressParsingError),
    #[error("in IPv6 MPLS VPN unicast address: {0}")]
    Ipv6MplsVpnUnicastAddressError(#[from] Ipv6MplsVpnUnicastAddressParsingError),
    #[error("in L2 EVPN address: {0}")]
    L2EvpnAddressError(#[from] L2EvpnAddressParsingError),
    #[error("in route target membership address: {0}")]
    RouteTargetMembershipAddressError(#[from] RouteTargetMembershipAddressParsingError),
    #[error("in BGP-LS NLRI: {0}")]
    BgpLsNlriParsingError(#[from] BgpLsNlriParsingError),
    #[error(
        "{labels} labels bound to a {address_type} prefix in MP_REACH_NLRI at byte offset {offset} exceed the limit of {limit}"
    )]
    LabelStackLimitExceeded {
        offset: usize,
        address_type: AddressType,
        labels: usize,
        limit: u8,
    },
}

/// Check that no prefix is bound to more labels than the receiver of the update
/// announced it can process.
///
/// [RFC8277](https://datatracker.ietf.org/doc/html/rfc8277) Section 2.1: such
/// an update MUST be handled as "treat-as-withdraw". That needs the prefixes,
/// so this is checked on an already parsed attribute.
pub(crate) fn check_label_stack_limit(
    offset: usize,
    mp_reach: &MpReach,
    multiple_labels: &HashMap<AddressType, u8>,
) -> Result<(), MpReachParsingError> {
    let (address_type, labels) = match mp_reach {
        MpReach::Ipv4NlriMplsLabels { nlri, .. } => (
            AddressType::Ipv4NlriMplsLabels,
            nlri.iter().map(|nlri| nlri.labels().len()).max(),
        ),
        MpReach::Ipv4MplsVpnUnicast { nlri, .. } => (
            AddressType::Ipv4MplsLabeledVpn,
            nlri.iter().map(|nlri| nlri.label_stack().len()).max(),
        ),
        MpReach::Ipv6NlriMplsLabels { nlri, .. } => (
            AddressType::Ipv6NlriMplsLabels,
            nlri.iter().map(|nlri| nlri.labels().len()).max(),
        ),
        MpReach::Ipv6MplsVpnUnicast { nlri, .. } => (
            AddressType::Ipv6MplsLabeledVpn,
            nlri.iter().map(|nlri| nlri.label_stack().len()).max(),
        ),
        _ => return Ok(()),
    };
    let labels = labels.unwrap_or(0);
    // A single label is always allowed, and 255 means there's no limit
    let limit = multiple_labels.get(&address_type).map_or(1, |x| *x).max(1);
    if limit != u8::MAX && labels > limit as usize {
        return Err(MpReachParsingError::LabelStackLimitExceeded {
            offset,
            address_type,
            labels,
            limit,
        });
    }
    Ok(())
}

/// Counts NLRI elements framed as: an optional 4-byte ADD-PATH path
/// identifier, followed by a 1-byte length *in bits*, followed by
/// `ceil(bits/8)` bytes of payload — the shared wire shape of every
/// prefix-style NLRI this crate parses. `max_bytes` caps the payload skip
/// the same way the real parser does: `Ipv4Net`/`Ipv6Net::parse` never
/// reads past the address family's own width (4/16 bytes) regardless of
/// what the length byte claims, while the MPLS-labeled, MPLS-VPN, and
/// Route Target membership variants have no such cap — their length byte
/// already covers a label stack/route distinguisher/prefix combined, so
/// pass `u8::MAX` (a no-op with `.min()`, since `ceil(u8::MAX/8)` is 32
/// regardless). Whatever internal structure lives inside that
/// already-known-size window never needs to be understood here — the
/// outer length byte alone determines how many bytes to skip, so this
/// never allocates and never touches the real per-element parser.
///
/// Purely advisory: a truncated or malformed buffer just stops the count
/// early rather than returning an error, so it never changes what error
/// the real parsing loop reports — only the capacity hint.
#[inline]
fn count_prefix_style_elements(mut cur: SliceReader<'_>, add_path: bool, max_bytes: u8) -> usize {
    let mut count = 0usize;
    loop {
        if cur.is_empty() {
            return count;
        }
        if add_path && cur.take_slice(4).is_err() {
            return count;
        }
        let Ok(bit_len) = cur.read_u8() else {
            return count;
        };
        let byte_len = bit_len.div_ceil(8).min(max_bytes);
        if cur.take_slice(byte_len as usize).is_err() {
            return count;
        }
        count += 1;
    }
}

/// Counts EVPN NLRI elements: an optional 4-byte ADD-PATH path identifier
/// followed by RFC 7432's route framing (1-byte route type, 1-byte
/// length, `length` bytes of route-type-specific payload — the same
/// outer shape regardless of which route type it is).
///
/// Purely advisory, same contract as [`count_prefix_style_elements`].
#[inline]
fn count_l2evpn_elements(mut cur: SliceReader<'_>, add_path: bool) -> usize {
    let mut count = 0usize;
    loop {
        if cur.is_empty() {
            return count;
        }
        if add_path && cur.take_slice(4).is_err() {
            return count;
        }
        let Ok(_route_type) = cur.read_u8() else {
            return count;
        };
        let Ok(len) = cur.read_u8() else {
            return count;
        };
        if cur.take_slice(len as usize).is_err() {
            return count;
        }
        count += 1;
    }
}

impl<'a> ParseFromWithThreeInputs<'a, bool, &HashMap<AddressType, u8>, &HashMap<AddressType, bool>>
    for MpReach
{
    type Error = MpReachParsingError;
    fn parse(
        cur: &mut SliceReader<'a>,
        extended_length: bool,
        multiple_labels: &HashMap<AddressType, u8>,
        add_path_map: &HashMap<AddressType, bool>,
    ) -> Result<Self, Self::Error> {
        let mut mp_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };

        let afi = AddressFamily::try_from(mp_buf.read_u16_be()?).map_err(|err| {
            MpReachParsingError::UndefinedAddressFamily {
                offset: mp_buf.offset() - 2,
                afi: err.0,
            }
        })?;
        let safi = SubsequentAddressFamily::try_from(mp_buf.read_u8()?).map_err(|err| {
            MpReachParsingError::UndefinedSubsequentAddressFamily {
                offset: mp_buf.offset() - 1,
                safi: err.0,
            }
        })?;
        match AddressType::from_afi_safi(afi, safi) {
            Ok(addr_type @ AddressType::Ipv4Unicast) => {
                let (next_hop, next_hop_local) =
                    parse_ip4_or_ipv6_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri = Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, 4));
                while !mp_buf.is_empty() {
                    let v = Ipv4UnicastAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpReach::Ipv4Unicast {
                    next_hop,
                    next_hop_local,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv4Multicast) => {
                let (next_hop, next_hop_local) =
                    parse_ip4_or_ipv6_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri = Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, 4));
                while !mp_buf.is_empty() {
                    let v = Ipv4MulticastAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpReach::Ipv4Multicast {
                    next_hop,
                    next_hop_local,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv4NlriMplsLabels) => {
                let (next_hop, next_hop_local) =
                    parse_ip4_or_ipv6_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = Ipv4NlriMplsLabelsAddress::parse(
                        &mut mp_buf,
                        add_path,
                        false,
                        *multiple_labels.get(&addr_type).unwrap_or(&1),
                    )?;
                    nlri.push(v);
                }
                Ok(MpReach::Ipv4NlriMplsLabels {
                    next_hop,
                    next_hop_local,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv4MplsLabeledVpn) => {
                let next_hop = parse_labeled_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = Ipv4MplsVpnUnicastAddress::parse(
                        &mut mp_buf,
                        add_path,
                        false,
                        *multiple_labels.get(&addr_type).unwrap_or(&1),
                    )?;
                    nlri.push(v);
                }
                Ok(MpReach::Ipv4MplsVpnUnicast {
                    next_hop,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv6Unicast) => {
                let next_hop_len = mp_buf.read_u8()?;
                let global = mp_buf.read_u128_be()?;
                let next_hop_global = Ipv6Addr::from(global);
                let next_hop_local = if next_hop_len == 32 {
                    let local = mp_buf.read_u128_be()?;
                    Some(Ipv6Addr::from(local))
                } else {
                    None
                };
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, 16));
                while !mp_buf.is_empty() {
                    let v = Ipv6UnicastAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpReach::Ipv6Unicast {
                    next_hop_global,
                    next_hop_local,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv6Multicast) => {
                let next_hop_len = mp_buf.read_u8()?;
                let global = mp_buf.read_u128_be()?;
                let next_hop_global = Ipv6Addr::from(global);
                let next_hop_local = if next_hop_len == 32 {
                    let local = mp_buf.read_u128_be()?;
                    Some(Ipv6Addr::from(local))
                } else {
                    None
                };
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, 16));
                while !mp_buf.is_empty() {
                    let v = Ipv6MulticastAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpReach::Ipv6Multicast {
                    next_hop_global,
                    next_hop_local,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv6NlriMplsLabels) => {
                let (next_hop, next_hop_local) =
                    parse_ip4_or_ipv6_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = Ipv6NlriMplsLabelsAddress::parse(
                        &mut mp_buf,
                        add_path,
                        false,
                        *multiple_labels.get(&addr_type).unwrap_or(&1),
                    )?;
                    nlri.push(v);
                }
                Ok(MpReach::Ipv6NlriMplsLabels {
                    next_hop,
                    next_hop_local,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv6MplsLabeledVpn) => {
                let next_hop = parse_labeled_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = Ipv6MplsVpnUnicastAddress::parse(
                        &mut mp_buf,
                        add_path,
                        false,
                        *multiple_labels.get(&addr_type).unwrap_or(&1),
                    )?;
                    nlri.push(v);
                }
                Ok(MpReach::Ipv6MplsVpnUnicast {
                    next_hop,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::L2VpnBgpEvpn) => {
                let next_hop = parse_ip_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri = Vec::with_capacity(count_l2evpn_elements(mp_buf, add_path));
                while !mp_buf.is_empty() {
                    let v = L2EvpnAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpReach::L2Evpn {
                    next_hop,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::RouteTargetConstrains) => {
                let next_hop = parse_ip_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = RouteTargetMembershipAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpReach::RouteTargetMembership {
                    next_hop,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::BgpLs) => {
                let (next_hop, next_hop_local) =
                    parse_ip4_or_ipv6_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                // Not exact-count sized: BgpLsNlri wraps a nested TLV tree
                // of its own (already exact-counted internally), so a
                // count-then-parse pass here would double that nested
                // allocation work rather than avoid it.
                let mut nlri = Vec::with_capacity(mp_buf.remaining() / 4);
                while !mp_buf.is_empty() {
                    let v = BgpLsNlri::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpReach::BgpLs {
                    next_hop,
                    next_hop_local,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::BgpLsVpn) => {
                let next_hop = parse_labeled_next_hop(&mut mp_buf, addr_type)?;
                let _ = mp_buf.read_u8()?;
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                // Not exact-count sized: same reasoning as BgpLsNlri above.
                let mut nlri = Vec::with_capacity(mp_buf.remaining() / 4);
                while !mp_buf.is_empty() {
                    let v = BgpLsVpnNlri::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpReach::BgpLsVpn {
                    next_hop,
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(_) | Err(_) => Ok(MpReach::Unknown {
                afi,
                safi,
                value: mp_buf.read_bytes(mp_buf.remaining())?.into(),
            }),
        }
    }
}

#[inline]
fn parse_ip_next_hop<'a>(
    mp_buf: &mut SliceReader<'a>,
    address_type: AddressType,
) -> Result<IpAddr, MpReachParsingError> {
    let next_hop = match IpAddr::parse(mp_buf) {
        Ok(next_hop) => next_hop,
        Err(error) => {
            return Err(MpReachParsingError::IpAddrError {
                address_type,
                error,
            });
        }
    };
    Ok(next_hop)
}

#[inline]
fn parse_ip4_or_ipv6_next_hop<'a>(
    mp_buf: &mut SliceReader<'a>,
    address_type: AddressType,
) -> Result<(IpAddr, Option<Ipv6Addr>), MpReachParsingError> {
    let offset = mp_buf.offset();
    let next_hop_len = mp_buf.read_u8()?;
    match next_hop_len {
        IPV4_LEN => {
            let next_hop = mp_buf.read_u32_be()?;
            let next_hop = Ipv4Addr::from(next_hop);
            Ok((IpAddr::V4(next_hop), None))
        }
        IPV6_LEN => {
            let next_hop = mp_buf.read_u128_be()?;
            let next_hop = Ipv6Addr::from(next_hop);
            Ok((IpAddr::V6(next_hop), None))
        }
        IPV6_WITH_LINK_LOCAL_LEN => {
            let next_hop = mp_buf.read_u128_be()?;
            let next_hop_local = mp_buf.read_u128_be()?;
            let next_hop = Ipv6Addr::from(next_hop);
            let next_hop_local = Ipv6Addr::from(next_hop_local);
            Ok((IpAddr::V6(next_hop), Some(next_hop_local)))
        }
        _ => Err(MpReachParsingError::IpAddrError {
            address_type,
            error: IpAddrParsingError::InvalidIpAddressLength {
                offset,
                length: next_hop_len,
            },
        }),
    }
}

#[inline]
fn parse_labeled_next_hop<'a>(
    mp_buf: &mut SliceReader<'a>,
    address_type: AddressType,
) -> Result<LabeledNextHop, MpReachParsingError> {
    let next_hop = match LabeledNextHop::parse(mp_buf) {
        Ok(next_hop) => next_hop,
        Err(error) => {
            return Err(MpReachParsingError::LabeledNextHopError {
                address_type,
                error,
            });
        }
    };
    Ok(next_hop)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum MpUnreachParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("unknown address family {afi} in MP_UNREACH_NLRI at byte offset {offset}")]
    UndefinedAddressFamily { offset: usize, afi: u16 },

    #[error("unknown subsequent address family {safi} in MP_UNREACH_NLRI at byte offset {offset}")]
    UndefinedSubsequentAddressFamily { offset: usize, safi: u8 },

    #[error("in IPv4 unicast address: {0}")]
    Ipv4UnicastAddressError(#[from] Ipv4UnicastAddressParsingError),

    #[error("in IPv4 multicast address: {0}")]
    Ipv4MulticastAddressError(#[from] Ipv4MulticastAddressParsingError),

    #[error("in IPv4 NLRI MPLS labels address: {0}")]
    Ipv4NlriMplsLabelsAddressError(#[from] Ipv4NlriMplsLabelsAddressParsingError),

    #[error("in IPv4 MPLS VPN unicast address: {0}")]
    Ipv4MplsVpnUnicastAddressError(#[from] Ipv4MplsVpnUnicastAddressParsingError),

    #[error("in IPv6 unicast address: {0}")]
    Ipv6UnicastAddressError(#[from] Ipv6UnicastAddressParsingError),

    #[error("in IPv6 multicast address: {0}")]
    Ipv6MulticastAddressError(#[from] Ipv6MulticastAddressParsingError),

    #[error("in IPv6 NLRI MPLS labels address: {0}")]
    Ipv6NlriMplsLabelsAddressError(#[from] Ipv6NlriMplsLabelsAddressParsingError),

    #[error("in IPv6 MPLS VPN unicast address: {0}")]
    Ipv6MplsVpnUnicastAddressError(#[from] Ipv6MplsVpnUnicastAddressParsingError),

    #[error("in L2 EVPN address: {0}")]
    L2EvpnAddressError(#[from] L2EvpnAddressParsingError),

    #[error("in route target membership address: {0}")]
    RouteTargetMembershipAddressError(#[from] RouteTargetMembershipAddressParsingError),

    #[error("in BGP-LS: {0}")]
    BgpLsError(#[from] BgpLsNlriParsingError),
}

impl<'a> ParseFromWithThreeInputs<'a, bool, &HashMap<AddressType, u8>, &HashMap<AddressType, bool>>
    for MpUnreach
{
    type Error = MpUnreachParsingError;

    fn parse(
        cur: &mut SliceReader<'a>,
        extended_length: bool,
        multiple_labels: &HashMap<AddressType, u8>,
        add_path_map: &HashMap<AddressType, bool>,
    ) -> Result<Self, Self::Error> {
        let mut mp_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        let offset = cur.offset();
        let afi = AddressFamily::try_from(mp_buf.read_u16_be()?)
            .map_err(|err| MpUnreachParsingError::UndefinedAddressFamily { offset, afi: err.0 })?;
        let safi = SubsequentAddressFamily::try_from(mp_buf.read_u8()?).map_err(|err| {
            MpUnreachParsingError::UndefinedSubsequentAddressFamily {
                offset,
                safi: err.0,
            }
        })?;
        match AddressType::from_afi_safi(afi, safi) {
            Ok(addr_type @ AddressType::Ipv4Unicast) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri = Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, 4));
                while !mp_buf.is_empty() {
                    let v = Ipv4UnicastAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpUnreach::Ipv4Unicast {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv4Multicast) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri = Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, 4));
                while !mp_buf.is_empty() {
                    let v = Ipv4MulticastAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpUnreach::Ipv4Multicast {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv4NlriMplsLabels) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = Ipv4NlriMplsLabelsAddress::parse(
                        &mut mp_buf,
                        add_path,
                        true,
                        *multiple_labels.get(&addr_type).unwrap_or(&1),
                    )?;
                    nlri.push(v);
                }
                Ok(MpUnreach::Ipv4NlriMplsLabels {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv4MplsLabeledVpn) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = Ipv4MplsVpnUnicastAddress::parse(
                        &mut mp_buf,
                        add_path,
                        true,
                        *multiple_labels.get(&addr_type).unwrap_or(&1),
                    )?;
                    nlri.push(v);
                }
                Ok(MpUnreach::Ipv4MplsVpnUnicast {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv6Unicast) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, 16));
                while !mp_buf.is_empty() {
                    let v = Ipv6UnicastAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpUnreach::Ipv6Unicast {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv6Multicast) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, 16));
                while !mp_buf.is_empty() {
                    let v = Ipv6MulticastAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpUnreach::Ipv6Multicast {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv6NlriMplsLabels) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = Ipv6NlriMplsLabelsAddress::parse(
                        &mut mp_buf,
                        add_path,
                        true,
                        *multiple_labels.get(&addr_type).unwrap_or(&1),
                    )?;
                    nlri.push(v);
                }
                Ok(MpUnreach::Ipv6NlriMplsLabels {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::Ipv6MplsLabeledVpn) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = Ipv6MplsVpnUnicastAddress::parse(
                        &mut mp_buf,
                        add_path,
                        true,
                        *multiple_labels.get(&addr_type).unwrap_or(&1),
                    )?;
                    nlri.push(v);
                }
                Ok(MpUnreach::Ipv6MplsVpnUnicast {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::L2VpnBgpEvpn) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri = Vec::with_capacity(count_l2evpn_elements(mp_buf, add_path));
                while !mp_buf.is_empty() {
                    let v = L2EvpnAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpUnreach::L2Evpn {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::RouteTargetConstrains) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                let mut nlri =
                    Vec::with_capacity(count_prefix_style_elements(mp_buf, add_path, u8::MAX));
                while !mp_buf.is_empty() {
                    let v = RouteTargetMembershipAddress::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpUnreach::RouteTargetMembership {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::BgpLs) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                // Not exact-count sized: BgpLsNlri wraps a nested TLV tree
                // of its own (already exact-counted internally), so a
                // count-then-parse pass here would double that nested
                // allocation work rather than avoid it.
                let mut nlri = Vec::with_capacity(mp_buf.remaining() / 4);
                while !mp_buf.is_empty() {
                    let v = BgpLsNlri::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpUnreach::BgpLs {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(addr_type @ AddressType::BgpLsVpn) => {
                let add_path = add_path_map.get(&addr_type).is_some_and(|x| *x);
                // Not exact-count sized: same reasoning as BgpLsNlri above.
                let mut nlri = Vec::with_capacity(mp_buf.remaining() / 4);
                while !mp_buf.is_empty() {
                    let v = BgpLsVpnNlri::parse(&mut mp_buf, add_path)?;
                    nlri.push(v);
                }
                Ok(MpUnreach::BgpLsVpn {
                    nlri: nlri.into_boxed_slice(),
                })
            }
            Ok(_) | Err(_) => Ok(MpUnreach::Unknown {
                afi,
                safi,
                nlri: mp_buf.read_bytes(mp_buf.remaining())?.into(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum UnknownAttributeParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(
        "Unknown attribute unexpected length {actual} while expecting {expecting} at offset {offset}"
    )]
    InvalidLength {
        offset: usize,
        expecting: usize,
        actual: usize,
    },
}

impl<'a> ParseFromWithTwoInputs<'a, u8, bool> for UnknownAttribute {
    type Error = UnknownAttributeParsingError;
    fn parse(
        cur: &mut SliceReader<'a>,
        code: u8,
        extended_length: bool,
    ) -> Result<Self, Self::Error> {
        let length = if extended_length {
            cur.read_u16_be()? as usize
        } else {
            cur.read_u8()? as usize
        };

        if length > cur.remaining() {
            return Err(UnknownAttributeParsingError::InvalidLength {
                offset: cur.offset() - 2,
                expecting: length,
                actual: cur.remaining(),
            });
        }
        let value = cur.read_bytes(length)?;
        Ok(UnknownAttribute::new(code, value.to_vec()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum CommunitiesParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error(transparent)]
    CommunityError(#[from] CommunityParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for Communities {
    type Error = CommunitiesParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let mut communities_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        let mut communities = Vec::with_capacity(communities_buf.remaining() / 4);
        while !communities_buf.is_empty() {
            let v = Community::parse(&mut communities_buf)?;
            communities.push(v);
        }
        Ok(Communities::new(communities))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ExtendedCommunitiesParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(transparent)]
    ExtendedCommunityError(#[from] ExtendedCommunityParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for ExtendedCommunities {
    type Error = ExtendedCommunitiesParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let mut communities_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        let mut communities = Vec::with_capacity(communities_buf.remaining() / 8);
        while !communities_buf.is_empty() {
            let v = ExtendedCommunity::parse(&mut communities_buf)?;
            communities.push(v);
        }
        Ok(ExtendedCommunities::new(communities))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ExtendedCommunitiesIpv6ParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error(transparent)]
    ExtendedCommunityIpv6Error(#[from] ExtendedCommunityIpv6ParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for ExtendedCommunitiesIpv6 {
    type Error = ExtendedCommunitiesIpv6ParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let mut communities_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        let mut communities = Vec::with_capacity(communities_buf.remaining() / 20);
        while !communities_buf.is_empty() {
            let v = ExtendedCommunityIpv6::parse(&mut communities_buf)?;
            communities.push(v);
        }
        Ok(ExtendedCommunitiesIpv6::new(communities.into_boxed_slice()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum LargeCommunitiesParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(transparent)]
    LargeCommunityError(#[from] LargeCommunityParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for LargeCommunities {
    type Error = LargeCommunitiesParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let mut communities_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        let mut communities = Vec::with_capacity(communities_buf.remaining() / 12);
        while !communities_buf.is_empty() {
            let v = LargeCommunity::parse(&mut communities_buf)?;
            communities.push(v);
        }
        Ok(LargeCommunities::new(communities))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum OriginatorParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
    #[error(
        "invalid ORIGINATOR_ID attribute length {length} at byte offset {offset} (expected {ORIGINATOR_LEN})"
    )]
    InvalidOriginatorLength {
        offset: usize,
        length: PathAttributeLength,
    },
}

impl<'a> ParseFromWithOneInput<'a, bool> for Originator {
    type Error = OriginatorParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let length = if extended_length {
            PathAttributeLength::U16(cur.read_u16_be()?)
        } else {
            PathAttributeLength::U8(cur.read_u8()?)
        };
        if !check_length(length, ORIGINATOR_LEN) {
            return Err(OriginatorParsingError::InvalidOriginatorLength { offset, length });
        }
        let id = cur.read_u32_be()?;
        Ok(Originator::new(Ipv4Addr::from(id)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ClusterIdParsingError {
    #[error("while parsing cluster id: {0}")]
    Parse(#[from] ParseError),
}

impl<'a> ParseFrom<'a> for ClusterId {
    type Error = ClusterIdParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let id = cur.read_u32_be()?;
        Ok(ClusterId::new(Ipv4Addr::from(id)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ClusterListParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error(transparent)]
    ClusterIdError(#[from] ClusterIdParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for ClusterList {
    type Error = ClusterListParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let mut data_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        let mut cluster_ids = Vec::with_capacity(data_buf.remaining() / 4);
        while !data_buf.is_empty() {
            let v = ClusterId::parse(&mut data_buf)?;
            cluster_ids.push(v);
        }
        Ok(ClusterList::new(cluster_ids))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum AigpParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("unknown AIGP TLV type {aigp_attribute_type} at byte offset {offset}")]
    UndefinedAigpAttributeType {
        offset: usize,
        aigp_attribute_type: u8,
    },

    #[error("invalid AIGP TLV length {length} at byte offset {offset}")]
    InvalidLength { offset: usize, length: u16 },
}

impl<'a> ParseFromWithOneInput<'a, bool> for Aigp {
    type Error = AigpParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let mut data_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };

        let aigp_type = AigpAttributeType::try_from(data_buf.read_u8()?).map_err(|error| {
            AigpParsingError::UndefinedAigpAttributeType {
                offset: data_buf.offset() - 1,
                aigp_attribute_type: error.0,
            }
        })?;
        match aigp_type {
            AigpAttributeType::AccumulatedIgpMetric => {
                let length = data_buf.read_u16_be()?;
                if length != ACCUMULATED_IGP_METRIC {
                    return Err(AigpParsingError::InvalidLength {
                        offset: data_buf.offset() - 2,
                        length,
                    });
                }
                let metric = data_buf.read_u64_be()?;
                Ok(Aigp::AccumulatedIgpMetric(metric))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum OnlyToCustomerParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for OnlyToCustomer {
    type Error = OnlyToCustomerParsingError;
    fn parse(cur: &mut SliceReader<'a>, extended_length: bool) -> Result<Self, Self::Error> {
        let mut data_buf = if extended_length {
            let len = cur.read_u16_be()?;
            cur.take_slice(len as usize)?
        } else {
            let len = cur.read_u8()?;
            cur.take_slice(len as usize)?
        };
        let asn = data_buf.read_u32_be()?;
        Ok(OnlyToCustomer::new(asn))
    }
}
