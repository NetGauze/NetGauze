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

//! Serializer for BGP Path Attributes

use crate::iana::AigpAttributeType;
use crate::nlri::*;
use crate::path_attribute::*;
use crate::wire::ACCUMULATED_IGP_METRIC;
use crate::wire::serializer::IpAddrWritingError;
use crate::wire::serializer::community::*;
use crate::wire::serializer::nlri::*;
use crate::wire::serializer::path_attribute::BgpLsAttributeWritingError;
use crate::wire::serializer::path_attribute::bgp_sid::SegmentIdentifierWritingError;
use netgauze_parse_utils::{WritablePdu, WritablePduWithOneInput, impl_from_io_error};
use std::net::IpAddr;

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum PathAttributeWritingError {
    #[error("IO error while writing path attribute: {0}")]
    StdIOError(Box<str>),

    #[error("in origin: {0}")]
    OriginError(#[from] OriginWritingError),

    #[error("in AS path: {0}")]
    AsPathError(#[from] AsPathWritingError),

    #[error("in next hop: {0}")]
    NextHopError(#[from] NextHopWritingError),

    #[error("in multi exit discriminator: {0}")]
    MultiExitDiscriminatorError(#[from] MultiExitDiscriminatorWritingError),

    #[error("in local preference: {0}")]
    LocalPreferenceError(#[from] LocalPreferenceWritingError),

    #[error("in atomic aggregate: {0}")]
    AtomicAggregateError(#[from] AtomicAggregateWritingError),

    #[error("in aggregator: {0}")]
    AggregatorError(#[from] AggregatorWritingError),

    #[error("in communities: {0}")]
    CommunitiesError(#[from] CommunitiesWritingError),

    #[error("in extended communities: {0}")]
    ExtendedCommunitiesError(#[from] ExtendedCommunitiesWritingError),

    #[error("in extended communities IPv6: {0}")]
    ExtendedCommunitiesIpv6Error(#[from] ExtendedCommunitiesIpv6WritingError),

    #[error("in large communities: {0}")]
    LargeCommunitiesError(#[from] LargeCommunitiesWritingError),

    #[error("in originator: {0}")]
    OriginatorError(#[from] OriginatorWritingError),

    #[error("in cluster list: {0}")]
    ClusterListError(#[from] ClusterListWritingError),

    #[error("in MP reach: {0}")]
    MpReachError(#[from] MpReachWritingError),

    #[error("in MP unreach: {0}")]
    MpUnreachError(#[from] MpUnreachWritingError),

    #[error("in BGP-LS attribute: {0}")]
    BgpLsAttributeError(#[from] BgpLsAttributeWritingError),

    #[error("in only to customer: {0}")]
    OnlyToCustomerError(#[from] OnlyToCustomerWritingError),

    #[error("in AIGP: {0}")]
    AigpError(#[from] AigpWritingError),

    #[error("in segment identifier: {0}")]
    SegmentIdentifierError(#[from] SegmentIdentifierWritingError),

    #[error("in unknown attribute: {0}")]
    UnknownAttributeError(#[from] UnknownAttributeWritingError),
}
impl_from_io_error!(PathAttributeWritingError);

impl WritablePdu<PathAttributeWritingError> for PathAttribute {
    const BASE_LENGTH: usize = 2;

    fn len(&self) -> usize {
        let value_len = match self.value() {
            PathAttributeValue::Origin(value) => value.len(self.extended_length()),
            PathAttributeValue::AsPath(value) => value.len(self.extended_length()),
            PathAttributeValue::As4Path(value) => value.len(self.extended_length()),
            PathAttributeValue::NextHop(value) => value.len(self.extended_length()),
            PathAttributeValue::MultiExitDiscriminator(value) => value.len(self.extended_length()),
            PathAttributeValue::LocalPreference(value) => value.len(self.extended_length()),
            PathAttributeValue::AtomicAggregate(value) => value.len(self.extended_length()),
            PathAttributeValue::Aggregator(value) => value.len(self.extended_length()),
            PathAttributeValue::Communities(value) => value.len(self.extended_length()),
            PathAttributeValue::ExtendedCommunities(value) => value.len(self.extended_length()),
            PathAttributeValue::ExtendedCommunitiesIpv6(value) => value.len(self.extended_length()),
            PathAttributeValue::LargeCommunities(value) => value.len(self.extended_length()),
            PathAttributeValue::Originator(value) => value.len(self.extended_length()),
            PathAttributeValue::ClusterList(value) => value.len(self.extended_length()),
            PathAttributeValue::MpReach(value) => value.len(self.extended_length()),
            PathAttributeValue::MpUnreach(value) => value.len(self.extended_length()),
            PathAttributeValue::BgpLs(value) => value.len(self.extended_length()),
            PathAttributeValue::OnlyToCustomer(value) => value.len(self.extended_length()),
            PathAttributeValue::Aigp(value) => value.len(self.extended_length()),
            PathAttributeValue::PrefixSegmentIdentifier(value) => value.len(self.extended_length()),
            PathAttributeValue::UnknownAttribute(value) => value.len(self.extended_length()) - 1,
        };
        Self::BASE_LENGTH + value_len
    }

    fn write<T: std::io::Write>(&self, writer: &mut T) -> Result<(), PathAttributeWritingError> {
        let mut attributes = 0x00u8;
        if self.optional() {
            attributes |= 0b10000000;
        }
        if self.transitive() {
            attributes |= 0b01000000;
        }
        if self.partial() {
            attributes |= 0b00100000;
        }
        if self.extended_length() {
            attributes |= 0b00010000;
        }
        writer.write_all(&[attributes])?;
        if let Ok(path_attribute_type) = self.path_attribute_type() {
            writer.write_all(&[path_attribute_type.into()])?;
        }
        match self.value() {
            PathAttributeValue::Origin(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::AsPath(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::As4Path(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::NextHop(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::MultiExitDiscriminator(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::LocalPreference(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::AtomicAggregate(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::Aggregator(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::Communities(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::ExtendedCommunities(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::ExtendedCommunitiesIpv6(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::LargeCommunities(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::Originator(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::ClusterList(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::MpReach(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::MpUnreach(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::BgpLs(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::OnlyToCustomer(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::Aigp(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::PrefixSegmentIdentifier(value) => {
                value.write(writer, self.extended_length())?;
            }
            PathAttributeValue::UnknownAttribute(value) => {
                value.write(writer, self.extended_length())?;
            }
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum OriginWritingError {
    #[error("IO error while writing origin: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(OriginWritingError);

impl WritablePduWithOneInput<bool, OriginWritingError> for Origin {
    // One octet length (if extended is not enabled) and second for the origin
    // value
    const BASE_LENGTH: usize = 2;

    fn len(&self, extended_length: bool) -> usize {
        if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), OriginWritingError> {
        write_length(self, extended_length, writer)?;
        writer.write_all(&[(*self) as u8])?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum AsPathWritingError {
    #[error("IO error while writing AS path: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(AsPathWritingError);

impl WritablePdu<AsPathWritingError> for As2PathSegment {
    // one octet length + one more for segment type
    const BASE_LENGTH: usize = 2;

    fn len(&self) -> usize {
        // Multiply self.as_numbers().len() by 2 since each is two octets
        Self::BASE_LENGTH + (self.as_numbers().len() * 2)
    }

    fn write<T: std::io::Write>(&self, writer: &mut T) -> Result<(), AsPathWritingError> {
        writer.write_all(&[self.segment_type() as u8])?;
        writer.write_all(&[self.as_numbers().len() as u8])?;
        for as_num in self.as_numbers() {
            writer.write_all(&(*as_num).to_be_bytes())?;
        }
        Ok(())
    }
}

impl WritablePdu<AsPathWritingError> for As4PathSegment {
    // one octet length + one more for segment type
    const BASE_LENGTH: usize = 2;

    fn len(&self) -> usize {
        // Multiply self.as_numbers().len() by 4 since each is four octets
        Self::BASE_LENGTH + (self.as_numbers().len() * 4)
    }

    fn write<T: std::io::Write>(&self, writer: &mut T) -> Result<(), AsPathWritingError> {
        writer.write_all(&[self.segment_type() as u8])?;
        writer.write_all(&[self.as_numbers().len() as u8])?;
        for as_num in self.as_numbers() {
            writer.write_all(&(*as_num).to_be_bytes())?;
        }
        Ok(())
    }
}

impl WritablePduWithOneInput<bool, AsPathWritingError> for AsPath {
    const BASE_LENGTH: usize = 1;

    fn len(&self, extended_length: bool) -> usize {
        let base = Self::BASE_LENGTH + usize::from(extended_length);

        let segment_len = match self {
            Self::As2PathSegments(segments) => {
                segments.iter().map(|segment| segment.len()).sum::<usize>()
            }
            Self::As4PathSegments(segments) => {
                segments.iter().map(|segment| segment.len()).sum::<usize>()
            }
        };
        base + segment_len
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), AsPathWritingError> {
        write_length(self, extended_length, writer)?;
        match self {
            Self::As2PathSegments(segments) => {
                for segment in segments {
                    segment.write(writer)?;
                }
            }
            Self::As4PathSegments(segments) => {
                for segment in segments {
                    segment.write(writer)?;
                }
            }
        }
        Ok(())
    }
}

impl WritablePduWithOneInput<bool, AsPathWritingError> for As4Path {
    const BASE_LENGTH: usize = 1;

    fn len(&self, extended_length: bool) -> usize {
        let base = Self::BASE_LENGTH + usize::from(extended_length);
        let segment_len = self
            .segments()
            .iter()
            .map(|segment| segment.len())
            .sum::<usize>();
        base + segment_len
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), AsPathWritingError> {
        write_length(self, extended_length, writer)?;
        for segment in self.segments() {
            segment.write(writer)?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum NextHopWritingError {
    #[error("IO error while writing next hop: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(NextHopWritingError);

impl WritablePduWithOneInput<bool, NextHopWritingError> for NextHop {
    // One octet length (if extended is not enabled) and 4 for ipv4
    const BASE_LENGTH: usize = 5;

    fn len(&self, extended_length: bool) -> usize {
        if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), NextHopWritingError> {
        write_length(self, extended_length, writer)?;
        writer.write_all(&self.next_hop().octets())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum MultiExitDiscriminatorWritingError {
    #[error("IO error while writing multi exit discriminator: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(MultiExitDiscriminatorWritingError);

impl WritablePduWithOneInput<bool, MultiExitDiscriminatorWritingError> for MultiExitDiscriminator {
    // One octet length (if extended is not enabled) and 4 for u32 metric
    const BASE_LENGTH: usize = 5;

    fn len(&self, extended_length: bool) -> usize {
        if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), MultiExitDiscriminatorWritingError> {
        write_length(self, extended_length, writer)?;
        writer.write_all(&self.metric().to_be_bytes())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum LocalPreferenceWritingError {
    #[error("IO error while writing local preference: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(LocalPreferenceWritingError);

impl WritablePduWithOneInput<bool, LocalPreferenceWritingError> for LocalPreference {
    // One octet length (if extended is not enabled) and 4 for u32 local pref
    const BASE_LENGTH: usize = 5;

    fn len(&self, extended_length: bool) -> usize {
        if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), LocalPreferenceWritingError> {
        write_length(self, extended_length, writer)?;
        writer.write_all(&self.metric().to_be_bytes())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum AtomicAggregateWritingError {
    #[error("IO error while writing atomic aggregate: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(AtomicAggregateWritingError);

impl WritablePduWithOneInput<bool, AtomicAggregateWritingError> for AtomicAggregate {
    // One octet length (if extended is not enabled)
    const BASE_LENGTH: usize = 1;

    fn len(&self, extended_length: bool) -> usize {
        if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), AtomicAggregateWritingError> {
        write_length(self, extended_length, writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum AggregatorWritingError {
    #[error("IO error while writing aggregator: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(AggregatorWritingError);

impl WritablePduWithOneInput<bool, AggregatorWritingError> for As2Aggregator {
    // one length (not extended) + two octets as2 + 4 more for ipv4
    const BASE_LENGTH: usize = 7;

    fn len(&self, extended_length: bool) -> usize {
        Self::BASE_LENGTH + usize::from(extended_length)
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), AggregatorWritingError> {
        write_length(self, extended_length, writer)?;
        writer.write_all(&(*self.asn()).to_be_bytes())?;
        writer.write_all(&self.origin().octets())?;
        Ok(())
    }
}

impl WritablePduWithOneInput<bool, AggregatorWritingError> for As4Aggregator {
    // one length (not extended) + four octets as4 + 4 more for ipv4
    const BASE_LENGTH: usize = 9;

    fn len(&self, extended_length: bool) -> usize {
        Self::BASE_LENGTH + usize::from(extended_length)
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), AggregatorWritingError> {
        write_length(self, extended_length, writer)?;
        writer.write_all(&(*self.asn()).to_be_bytes())?;
        writer.write_all(&self.origin().octets())?;
        Ok(())
    }
}

impl WritablePduWithOneInput<bool, AggregatorWritingError> for Aggregator {
    const BASE_LENGTH: usize = 0;

    fn len(&self, extended_length: bool) -> usize {
        match self {
            Self::As2Aggregator(agg) => agg.len(extended_length),
            Self::As4Aggregator(agg) => agg.len(extended_length),
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), AggregatorWritingError> {
        match self {
            Self::As2Aggregator(agg) => agg.write(writer, extended_length),
            Self::As4Aggregator(agg) => agg.write(writer, extended_length),
        }
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum OriginatorWritingError {
    #[error("IO error while writing originator: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(OriginatorWritingError);

impl WritablePduWithOneInput<bool, OriginatorWritingError> for Originator {
    // 4-octet for BGP ID
    const BASE_LENGTH: usize = 5;

    fn len(&self, extended_length: bool) -> usize {
        if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), OriginatorWritingError> {
        write_length(self, extended_length, writer)?;
        writer.write_all(&self.id().octets())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum ClusterIdWritingError {
    #[error("IO error while writing cluster id: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(ClusterIdWritingError);

impl WritablePdu<ClusterIdWritingError> for ClusterId {
    // 4-octet for BGP ID
    const BASE_LENGTH: usize = 4;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
    }

    fn write<T: std::io::Write>(&self, writer: &mut T) -> Result<(), ClusterIdWritingError> {
        writer.write_all(&self.id().octets())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum ClusterListWritingError {
    #[error("IO error while writing cluster list: {0}")]
    StdIOError(Box<str>),

    #[error("in cluster id: {0}")]
    ClusterIdError(#[from] ClusterIdWritingError),
}
impl_from_io_error!(ClusterListWritingError);

impl WritablePduWithOneInput<bool, ClusterListWritingError> for ClusterList {
    const BASE_LENGTH: usize = 1;

    fn len(&self, extended_length: bool) -> usize {
        let len = self.cluster_list().iter().map(|x| x.len()).sum::<usize>();
        len + if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), ClusterListWritingError> {
        write_length(self, extended_length, writer)?;
        for cluster_id in self.cluster_list() {
            cluster_id.write(writer)?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum UnknownAttributeWritingError {
    #[error("IO error while writing unknown attribute: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(UnknownAttributeWritingError);

impl WritablePduWithOneInput<bool, UnknownAttributeWritingError> for UnknownAttribute {
    // One octet length (if extended is not enabled) and one octet for code
    const BASE_LENGTH: usize = 2;

    fn len(&self, extended_length: bool) -> usize {
        Self::BASE_LENGTH + self.value().len() + usize::from(extended_length)
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), UnknownAttributeWritingError> {
        writer.write_all(&[self.code()])?;
        let len = self.len(extended_length) - Self::BASE_LENGTH;
        if extended_length || len > u8::MAX.into() {
            writer.write_all(&((len - 1) as u16).to_be_bytes())?;
        } else {
            writer.write_all(&[len as u8])?;
        }
        writer.write_all(self.value())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum CommunitiesWritingError {
    #[error("IO error while writing communities: {0}")]
    StdIOError(Box<str>),

    #[error("in community: {0}")]
    CommunityError(#[from] CommunityWritingError),
}
impl_from_io_error!(CommunitiesWritingError);

impl WritablePduWithOneInput<bool, CommunitiesWritingError> for Communities {
    // One octet length (if extended is not enabled)
    const BASE_LENGTH: usize = 1;

    fn len(&self, extended_length: bool) -> usize {
        let base = Self::BASE_LENGTH + usize::from(extended_length);
        let value_len = self.communities().iter().map(|x| x.len()).sum::<usize>();
        base + value_len
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), CommunitiesWritingError> {
        write_length(self, extended_length, writer)?;
        for community in self.communities() {
            community.write(writer)?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum ExtendedCommunitiesWritingError {
    #[error("IO error while writing extended communities: {0}")]
    StdIOError(Box<str>),

    #[error("in extended community: {0}")]
    ExtendedCommunityError(#[from] ExtendedCommunityWritingError),
}
impl_from_io_error!(ExtendedCommunitiesWritingError);

impl WritablePduWithOneInput<bool, ExtendedCommunitiesWritingError> for ExtendedCommunities {
    // One octet length (if extended is not enabled)
    const BASE_LENGTH: usize = 1;

    fn len(&self, extended_length: bool) -> usize {
        let base = Self::BASE_LENGTH + usize::from(extended_length);
        let value_len = self.communities().iter().map(|x| x.len()).sum::<usize>();
        base + value_len
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), ExtendedCommunitiesWritingError> {
        write_length(self, extended_length, writer)?;
        for community in self.communities() {
            community.write(writer)?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum ExtendedCommunitiesIpv6WritingError {
    #[error("IO error while writing extended communities IPv6: {0}")]
    StdIOError(Box<str>),

    #[error("in extended community IPv6: {0}")]
    ExtendedCommunityIpv6Error(#[from] ExtendedCommunityIpv6WritingError),
}
impl_from_io_error!(ExtendedCommunitiesIpv6WritingError);

impl WritablePduWithOneInput<bool, ExtendedCommunitiesIpv6WritingError>
    for ExtendedCommunitiesIpv6
{
    // One octet length (if extended is not enabled)
    const BASE_LENGTH: usize = 1;

    fn len(&self, extended_length: bool) -> usize {
        let base = Self::BASE_LENGTH + usize::from(extended_length);
        let value_len = self.communities().iter().map(|x| x.len()).sum::<usize>();
        base + value_len
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), ExtendedCommunitiesIpv6WritingError> {
        write_length(self, extended_length, writer)?;
        for community in self.communities() {
            community.write(writer)?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum LargeCommunitiesWritingError {
    #[error("IO error while writing large communities: {0}")]
    StdIOError(Box<str>),

    #[error("in large community: {0}")]
    LargeCommunityError(#[from] LargeCommunityWritingError),
}
impl_from_io_error!(LargeCommunitiesWritingError);

impl WritablePduWithOneInput<bool, LargeCommunitiesWritingError> for LargeCommunities {
    // One octet length (if extended is not enabled)
    const BASE_LENGTH: usize = 1;

    fn len(&self, extended_length: bool) -> usize {
        let base = Self::BASE_LENGTH + usize::from(extended_length);
        let value_len = self.communities().iter().map(|x| x.len()).sum::<usize>();
        base + value_len
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), LargeCommunitiesWritingError> {
        write_length(self, extended_length, writer)?;
        for community in self.communities() {
            community.write(writer)?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum MpReachWritingError {
    #[error("IO error while writing MP reach: {0}")]
    StdIOError(Box<str>),

    #[error("in IP address: {0}")]
    IpAddrError(#[from] IpAddrWritingError),

    #[error("in IPv4 unicast address: {0}")]
    Ipv4UnicastAddressError(#[from] Ipv4UnicastAddressWritingError),

    #[error("in IPv4 multicast address: {0}")]
    Ipv4MulticastAddressError(#[from] Ipv4MulticastAddressWritingError),

    #[error("in IPv6 unicast address: {0}")]
    Ipv6UnicastAddressError(#[from] Ipv6UnicastAddressWritingError),

    #[error("in IPv6 multicast address: {0}")]
    Ipv6MulticastAddressError(#[from] Ipv6MulticastAddressWritingError),

    #[error("in IPv4 MPLS VPN unicast address: {0}")]
    Ipv4MplsVpnUnicastAddressError(#[from] Ipv4MplsVpnUnicastAddressWritingError),

    #[error("in IPv6 MPLS VPN unicast address: {0}")]
    Ipv6MplsVpnUnicastAddressError(#[from] Ipv6MplsVpnUnicastAddressWritingError),

    #[error("in IPv4 NLRI MPLS labels address: {0}")]
    Ipv4NlriMplsLabelsAddressError(#[from] Ipv4NlriMplsLabelsAddressWritingError),

    #[error("in IPv6 NLRI MPLS labels address: {0}")]
    Ipv6NlriMplsLabelsAddressError(#[from] Ipv6NlriMplsLabelsAddressWritingError),

    #[error("in L2 EVPN address: {0}")]
    L2EvpnAddressError(#[from] L2EvpnAddressWritingError),

    #[error("in labeled next hop: {0}")]
    LabeledNextHopError(#[from] LabeledNextHopWritingError),

    #[error("in route target membership address: {0}")]
    RouteTargetMembershipAddressError(#[from] RouteTargetMembershipAddressWritingError),

    #[error("in BGP-LS NLRI: {0}")]
    BgpLsNlriWritingError(#[from] BgpLsNlriWritingError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherWritingError(#[from] RouteDistinguisherWritingError),
}
impl_from_io_error!(MpReachWritingError);

impl WritablePduWithOneInput<bool, MpReachWritingError> for MpReach {
    // 2-octets AFI, 1-octet SAFI, and 1-octet reserved , 1-octet len
    const BASE_LENGTH: usize = 5;

    fn len(&self, extended_length: bool) -> usize {
        // Multiply self.as_numbers().len() by 2 since each is two octets
        let payload_len: usize = match self {
            Self::Ipv4Unicast {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN as usize
                } else {
                    IPV6_LEN as usize
                };
                let local_len = if next_hop_local.is_some() {
                    IPV6_LEN as usize
                } else {
                    0
                };
                // One octet for the prefix length
                1 + next_hop_len + local_len + nlri_len
            }
            Self::Ipv4Multicast {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                let mut next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN
                } else {
                    IPV6_LEN
                };
                if next_hop_local.is_some() {
                    next_hop_len += IPV6_LEN
                }
                next_hop_len as usize + 1 + nlri_len
            }
            Self::Ipv4NlriMplsLabels {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN as usize
                } else {
                    IPV6_LEN as usize
                };
                let local_len = if next_hop_local.is_some() {
                    IPV6_LEN as usize
                } else {
                    0
                };
                // One octet for the prefix length
                1 + next_hop_len + local_len + nlri_len
            }
            Self::Ipv4MplsVpnUnicast { next_hop, nlri } => {
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                next_hop.len() + nlri_len
            }
            Self::Ipv6Unicast {
                next_hop_global: _,
                next_hop_local,
                nlri,
            } => {
                let local_len: usize = next_hop_local.map(|_| IPV6_LEN as usize).unwrap_or(0);
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                IPV6_LEN as usize + 1 + local_len + nlri_len
            }
            Self::Ipv6Multicast {
                next_hop_global: _,
                next_hop_local,
                nlri,
            } => {
                let local_len: usize = next_hop_local.map(|_| IPV6_LEN as usize).unwrap_or(0);
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                IPV6_LEN as usize + 1 + local_len + nlri_len
            }
            Self::Ipv6NlriMplsLabels {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN as usize
                } else {
                    IPV6_LEN as usize
                };
                let local_len = if next_hop_local.is_some() {
                    IPV6_LEN as usize
                } else {
                    0
                };
                1 + next_hop_len + local_len + nlri_len
            }
            Self::Ipv6MplsVpnUnicast { next_hop, nlri } => {
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                next_hop.len() + nlri_len
            }
            Self::L2Evpn { next_hop, nlri } => {
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN as usize
                } else {
                    IPV6_LEN as usize
                };
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                next_hop_len + 1 + nlri_len
            }
            Self::RouteTargetMembership { next_hop, nlri } => {
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN as usize
                } else {
                    IPV6_LEN as usize
                };
                let nlri_len: usize = nlri.iter().map(|x| x.len()).sum();
                next_hop_len + 1 + nlri_len
            }
            Self::BgpLs {
                nlri,
                next_hop,
                next_hop_local,
            } => {
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN as usize
                } else {
                    IPV6_LEN as usize
                };
                let local_len: usize = next_hop_local.map(|_| IPV6_LEN as usize).unwrap_or(0);

                let ls_nlri_len: usize = nlri.iter().map(&BgpLsNlri::len).sum();

                next_hop_len + local_len + 1 /* next-hop prefix length */
                    + ls_nlri_len
            }
            Self::BgpLsVpn { nlri, next_hop } => {
                let next_hop_len = next_hop.len();

                let ls_nlri_len: usize = nlri.iter().map(&BgpLsVpnNlri::len).sum();

                next_hop_len + ls_nlri_len
            }
            Self::Unknown {
                afi: _,
                safi: _,
                value,
            } => {
                // The reserved octet is part of the value
                return Self::BASE_LENGTH - 1 + usize::from(extended_length) + value.len();
            }
        };
        Self::BASE_LENGTH + usize::from(extended_length) + payload_len
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), MpReachWritingError> {
        write_length(self, extended_length, writer)?;
        match self {
            Self::Ipv4Unicast {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN
                } else {
                    IPV6_LEN
                };
                let local_len = if next_hop_local.is_some() {
                    IPV6_LEN
                } else {
                    0
                };
                writer.write_all(&[next_hop_len + local_len])?;
                match next_hop {
                    IpAddr::V4(addr) => {
                        writer.write_all(&addr.octets())?;
                    }
                    IpAddr::V6(addr) => {
                        writer.write_all(&addr.octets())?;
                    }
                }
                if let Some(addr) = next_hop_local {
                    writer.write_all(&addr.octets())?;
                }
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv4Multicast {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                let mut next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN
                } else {
                    IPV6_LEN
                };
                if next_hop_local.is_some() {
                    next_hop_len += IPV6_LEN
                }
                writer.write_all(&[next_hop_len])?;
                match next_hop {
                    IpAddr::V4(addr) => {
                        writer.write_all(&addr.octets())?;
                    }
                    IpAddr::V6(addr) => {
                        writer.write_all(&addr.octets())?;
                    }
                }
                if let Some(addr) = next_hop_local {
                    writer.write_all(&addr.octets())?;
                }
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv4NlriMplsLabels {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN
                } else {
                    IPV6_LEN
                };
                let local_len = if next_hop_local.is_some() {
                    IPV6_LEN
                } else {
                    0
                };
                writer.write_all(&[next_hop_len + local_len])?;
                match next_hop {
                    IpAddr::V4(addr) => {
                        writer.write_all(&addr.octets())?;
                    }
                    IpAddr::V6(addr) => {
                        writer.write_all(&addr.octets())?;
                    }
                }
                if let Some(addr) = next_hop_local {
                    writer.write_all(&addr.octets())?;
                }
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv4MplsVpnUnicast { next_hop, nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                next_hop.write(writer)?;
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv6Unicast {
                next_hop_global,
                next_hop_local,
                nlri,
            } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                if let Some(local) = next_hop_local {
                    writer.write_all(&[32])?;
                    writer.write_all(&next_hop_global.octets())?;
                    writer.write_all(&local.octets())?;
                } else {
                    writer.write_all(&[16])?;
                    writer.write_all(&next_hop_global.octets())?;
                }
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv6Multicast {
                next_hop_global,
                next_hop_local,
                nlri,
            } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                if let Some(local) = next_hop_local {
                    writer.write_all(&[32])?;
                    writer.write_all(&next_hop_global.octets())?;
                    writer.write_all(&local.octets())?;
                } else {
                    writer.write_all(&[16])?;
                    writer.write_all(&next_hop_global.octets())?;
                }
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv6NlriMplsLabels {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN
                } else {
                    IPV6_LEN
                };
                let local_len = if next_hop_local.is_some() {
                    IPV6_LEN
                } else {
                    0
                };
                writer.write_all(&[next_hop_len + local_len])?;
                match next_hop {
                    IpAddr::V4(addr) => {
                        writer.write_all(&addr.octets())?;
                    }
                    IpAddr::V6(addr) => {
                        writer.write_all(&addr.octets())?;
                    }
                }
                if let Some(addr) = next_hop_local {
                    writer.write_all(&addr.octets())?;
                }
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv6MplsVpnUnicast { next_hop, nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                next_hop.write(writer)?;
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::L2Evpn { next_hop, nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                next_hop.write(writer)?;
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::RouteTargetMembership { next_hop, nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                next_hop.write(writer)?;
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::BgpLs {
                next_hop,
                next_hop_local,
                nlri,
            } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                let next_hop_len = if next_hop.is_ipv4() {
                    IPV4_LEN
                } else {
                    IPV6_LEN
                };
                let local_len = next_hop_local.map(|_| IPV6_LEN).unwrap_or(0);
                writer.write_all(&[next_hop_len + local_len])?;
                match next_hop {
                    IpAddr::V4(addr) => writer.write_all(&addr.octets())?,
                    IpAddr::V6(addr) => writer.write_all(&addr.octets())?,
                }
                if let Some(local) = next_hop_local {
                    writer.write_all(&local.octets())?;
                }
                writer.write_all(&[0])?;
                for nlri in nlri {
                    nlri.write(writer)?;
                }
            }
            Self::BgpLsVpn { next_hop, nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                next_hop.write(writer)?;
                writer.write_all(&[0])?;

                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Unknown { value, .. } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                writer.write_all(value)?;
            }
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum MpUnreachWritingError {
    #[error("IO error while writing MP unreach: {0}")]
    StdIOError(Box<str>),

    #[error("in IPv4 unicast address: {0}")]
    Ipv4UnicastAddressError(#[from] Ipv4UnicastAddressWritingError),

    #[error("in IPv4 multicast address: {0}")]
    Ipv4MulticastAddressError(#[from] Ipv4MulticastAddressWritingError),

    #[error("in IPv4 NLRI MPLS labels address: {0}")]
    Ipv4NlriMplsLabelsAddressError(#[from] Ipv4NlriMplsLabelsAddressWritingError),

    #[error("in IPv4 MPLS VPN unicast: {0}")]
    Ipv4MplsVpnUnicastError(#[from] Ipv4MplsVpnUnicastAddressWritingError),

    #[error("in IPv6 unicast address: {0}")]
    Ipv6UnicastAddressError(#[from] Ipv6UnicastAddressWritingError),

    #[error("in IPv6 multicast address: {0}")]
    Ipv6MulticastAddressError(#[from] Ipv6MulticastAddressWritingError),

    #[error("in IPv6 NLRI MPLS labels address: {0}")]
    Ipv6NlriMplsLabelsAddressError(#[from] Ipv6NlriMplsLabelsAddressWritingError),

    #[error("in IPv6 MPLS VPN unicast address: {0}")]
    Ipv6MplsVpnUnicastAddressError(#[from] Ipv6MplsVpnUnicastAddressWritingError),

    #[error("in L2 EVPN address: {0}")]
    L2EvpnAddressError(#[from] L2EvpnAddressWritingError),

    #[error("in route target membership address: {0}")]
    RouteTargetMembershipAddressError(#[from] RouteTargetMembershipAddressWritingError),

    #[error("in BGP-LS: {0}")]
    BgpLsError(#[from] BgpLsNlriWritingError),
}
impl_from_io_error!(MpUnreachWritingError);

impl WritablePduWithOneInput<bool, MpUnreachWritingError> for MpUnreach {
    // 1 len, 2-octets AFI, 1-octet SAFI
    const BASE_LENGTH: usize = 4;

    fn len(&self, extended_length: bool) -> usize {
        // Multiply self.as_numbers().len() by 2 since each is two octets
        let payload_len: usize = match self {
            Self::Ipv4Unicast { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::Ipv4Multicast { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::Ipv4NlriMplsLabels { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::Ipv4MplsVpnUnicast { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::Ipv6Unicast { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::Ipv6Multicast { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::Ipv6NlriMplsLabels { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::Ipv6MplsVpnUnicast { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::L2Evpn { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::RouteTargetMembership { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::BgpLs { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::BgpLsVpn { nlri } => nlri.iter().map(|x| x.len()).sum(),
            Self::Unknown {
                afi: _,
                safi: _,
                nlri,
            } => nlri.len(),
        };
        Self::BASE_LENGTH + usize::from(extended_length) + payload_len
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), MpUnreachWritingError> {
        write_length(self, extended_length, writer)?;
        match self {
            Self::Ipv4Unicast { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv4Multicast { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv4NlriMplsLabels { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv4MplsVpnUnicast { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv6Unicast { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv6Multicast { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv6NlriMplsLabels { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Ipv6MplsVpnUnicast { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::L2Evpn { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::RouteTargetMembership { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::BgpLs { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::BgpLsVpn { nlri } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                for nlri in nlri {
                    nlri.write(writer)?
                }
            }
            Self::Unknown {
                afi: _afi,
                safi: _safi,
                nlri,
            } => {
                writer.write_all(&u16::from(self.afi()).to_be_bytes())?;
                writer.write_all(&[self.safi().into()])?;
                writer.write_all(nlri)?;
            }
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum OnlyToCustomerWritingError {
    #[error("IO error while writing only to customer: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(OnlyToCustomerWritingError);

impl WritablePduWithOneInput<bool, OnlyToCustomerWritingError> for OnlyToCustomer {
    // 1-octet length + 4-octets for ASN
    const BASE_LENGTH: usize = 5;

    fn len(&self, extended_length: bool) -> usize {
        if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), OnlyToCustomerWritingError> {
        write_length(self, extended_length, writer)?;
        writer.write_all(&self.asn().to_be_bytes())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum AigpWritingError {
    #[error("IO error while writing AIGP: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(AigpWritingError);

impl WritablePduWithOneInput<bool, AigpWritingError> for Aigp {
    // 1-octet length + 1-octet for type + 2 octet for length
    const BASE_LENGTH: usize = 4;

    fn len(&self, extended_length: bool) -> usize {
        let base = if extended_length {
            Self::BASE_LENGTH + 1
        } else {
            Self::BASE_LENGTH
        };
        base + match self {
            Self::AccumulatedIgpMetric(_) => 8,
        }
    }

    fn write<T: std::io::Write>(
        &self,
        writer: &mut T,
        extended_length: bool,
    ) -> Result<(), AigpWritingError> {
        write_length(self, extended_length, writer)?;
        match self {
            Self::AccumulatedIgpMetric(metric) => {
                writer.write_all(&[AigpAttributeType::AccumulatedIgpMetric as u8])?;
                writer.write_all(&ACCUMULATED_IGP_METRIC.to_be_bytes())?;
                writer.write_all(&(*metric).to_be_bytes())?;
            }
        }
        Ok(())
    }
}

// TODO restore original visibility
#[inline]
pub(crate) fn write_length<T: Sized + WritablePduWithOneInput<bool, E>, E, W: std::io::Write>(
    attribute: &T,
    extended_length: bool,
    writer: &mut W,
) -> Result<(), E>
where
    E: From<std::io::Error>,
{
    let len = attribute.len(extended_length) - 1;
    if extended_length || len > u8::MAX.into() {
        writer.write_all(&((len - 1) as u16).to_be_bytes())?;
    } else {
        writer.write_all(&[len as u8])?;
    }
    Ok(())
}
