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

use crate::iana::{L2EvpnRouteTypeCode, RouteDistinguisherTypeCode};
use crate::nlri::*;
use crate::wire::serializer::nlri::{
    IPV4_LEN_BITS, IPV6_LEN, IPV6_LEN_BITS, LABELED_IPV4_LEN, LABELED_IPV6_LEN,
    MAC_ADDRESS_LEN_BITS, MPLS_LABEL_LEN_BITS, RD_LEN,
};
use ipnet::{Ipv4Net, Ipv6Net};
use netgauze_parse_utils::common::{Ipv4PrefixParsingError, Ipv6PrefixParsingError};
use netgauze_parse_utils::error::ParseError;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::traits::{
    ParseFrom, ParseFromWithOneInput, ParseFromWithThreeInputs, ParseFromWithTwoInputs,
};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An IP Prefix route type for IPv4 has the Length field set to 34
/// [RFC9136](https://datatracker.ietf.org/doc/html/rfc9136)
pub(crate) const L2_EVPN_IPV4_PREFIX_ROUTE_LEN: usize = 34;
/// An IP Prefix route type for IPv6 has the Length field set to 58
/// [RFC9136](https://datatracker.ietf.org/doc/html/rfc9136)
pub(crate) const L2_EVPN_IPV6_PREFIX_ROUTE_LEN: usize = 58;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum MplsLabelParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("label stack at byte offset {offset} is deeper than the negotiated limit of {limit}")]
    LabelStackLimitExceeded { offset: usize, limit: u8 },
}

impl<'a> ParseFrom<'a> for MplsLabel {
    type Error = MplsLabelParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let label: [u8; 3] = cur.read_array()?;
        Ok(MplsLabel::new(label))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum RouteDistinguisherParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("unknown route distinguisher type {code} at byte offset {offset}")]
    UndefinedRouteDistinguisherTypeCode { offset: usize, code: u16 },

    #[error(
        "malformed leaf-A-D route distinguisher {num1}:{num2} at byte offset {offset} (must be all ones)"
    )]
    InvalidLeafAdRoutes { offset: usize, num1: u16, num2: u32 },
}

impl<'a> ParseFrom<'a> for RouteDistinguisher {
    type Error = RouteDistinguisherParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let rd_type = cur.read_u16_be()?;
        let rd_type = RouteDistinguisherTypeCode::try_from(rd_type).map_err(|error| {
            RouteDistinguisherParsingError::UndefinedRouteDistinguisherTypeCode {
                offset,
                code: error.0,
            }
        })?;

        match rd_type {
            RouteDistinguisherTypeCode::As2Administrator => {
                let asn2 = cur.read_u16_be()?;
                let number = cur.read_u32_be()?;
                Ok(RouteDistinguisher::As2Administrator { asn2, number })
            }
            RouteDistinguisherTypeCode::Ipv4Administrator => {
                let ip = cur.read_u32_be()?;
                let ip = Ipv4Addr::from(ip);
                let number = cur.read_u16_be()?;
                Ok(RouteDistinguisher::Ipv4Administrator { ip, number })
            }
            RouteDistinguisherTypeCode::As4Administrator => {
                let asn4 = cur.read_u32_be()?;
                let number = cur.read_u16_be()?;
                Ok(RouteDistinguisher::As4Administrator { asn4, number })
            }
            RouteDistinguisherTypeCode::LeafAdRoutes => {
                let num1 = cur.read_u16_be()?;
                let num2 = cur.read_u32_be()?;
                if num1 != u16::MAX || num2 != u32::MAX {
                    Err(RouteDistinguisherParsingError::InvalidLeafAdRoutes { offset, num1, num2 })
                } else {
                    Ok(RouteDistinguisher::LeafAdRoutes)
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum LabeledIpv4NextHopParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),
}

impl<'a> ParseFrom<'a> for LabeledIpv4NextHop {
    type Error = LabeledIpv4NextHopParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let rd = RouteDistinguisher::parse(cur)?;
        let ip = cur.read_u32_be()?;
        let ip = Ipv4Addr::from(ip);
        Ok(LabeledIpv4NextHop::new(rd, ip))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum LabeledIpv6NextHopParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),
}

impl<'a> ParseFrom<'a> for LabeledIpv6NextHop {
    type Error = LabeledIpv6NextHopParsingError;

    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let rd = RouteDistinguisher::parse(cur)?;
        let ip = cur.read_u128_be()?;
        let next_hop = Ipv6Addr::from(ip);
        let local = if cur.remaining() == IPV6_LEN as usize {
            let ip = cur.read_u128_be()?;
            Some(Ipv6Addr::from(ip))
        } else {
            None
        };
        Ok(LabeledIpv6NextHop::new(rd, next_hop, local))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum LabeledNextHopParsingError {
    #[error("while parsing labeled next hop: {0}")]
    Parse(#[from] ParseError),

    #[error(
        "invalid labeled next hop length {len} at byte offset {offset} (expected {LABELED_IPV4_LEN} or {LABELED_IPV6_LEN})"
    )]
    InvalidLength { offset: usize, len: u8 },

    #[error("in IPv4: {0}")]
    LabeledIpv4NextHopError(#[from] LabeledIpv4NextHopParsingError),

    #[error("in IPv6: {0}")]
    LabeledIpv6NextHopError(#[from] LabeledIpv6NextHopParsingError),
}

impl<'a> ParseFrom<'a> for LabeledNextHop {
    type Error = LabeledNextHopParsingError;

    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let prefix_len = cur.read_u8()?;
        let mut address_buf = cur.take_slice(prefix_len as usize)?;
        if prefix_len == LABELED_IPV4_LEN {
            let labeled_ipv4 = LabeledIpv4NextHop::parse(&mut address_buf)?;
            Ok(LabeledNextHop::Ipv4(labeled_ipv4))
        } else if prefix_len == LABELED_IPV6_LEN {
            let labeled_ipv6 = LabeledIpv6NextHop::parse(&mut address_buf)?;
            Ok(LabeledNextHop::Ipv6(labeled_ipv6))
        } else {
            Err(LabeledNextHopParsingError::InvalidLength {
                offset,
                len: prefix_len,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv4MplsVpnUnicastAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("invalid prefix length {len} at byte offset {offset}")]
    InvalidLength { offset: usize, len: u8 },

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),

    #[error("in unicast prefix: {0}")]
    Ipv4UnicastError(#[from] Ipv4UnicastParsingError),

    #[error("in label stack: {0}")]
    MplsLabelError(#[from] MplsLabelParsingError),
}

impl<'a> ParseFromWithThreeInputs<'a, bool, bool, u8> for Ipv4MplsVpnUnicastAddress {
    type Error = Ipv4MplsVpnUnicastAddressParsingError;
    fn parse(
        cur: &mut SliceReader<'a>,
        add_path: bool,
        is_unreach: bool,
        multiple_labels_limit: u8,
    ) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let offset = cur.offset();
        let prefix_len = cur.read_u8()?;
        let prefix_bytes = prefix_len.div_ceil(8);
        // consuming only the bytes specified by the prefix length field, since
        // MPLS stack is read until the last bit is set.
        let mut prefix_buf = cur.take_slice(prefix_bytes as usize)?;
        let label_stack =
            parse_mpls_label_stack(&mut prefix_buf, is_unreach, multiple_labels_limit)?;
        let rd = RouteDistinguisher::parse(&mut prefix_buf)?;
        // Check subtraction operation is safe first
        let remainder_prefix_len = match strip_label_stack_len(prefix_len, &label_stack)
            .and_then(|len| len.checked_sub(RD_LEN * 8))
        {
            None => {
                return Err(Ipv4MplsVpnUnicastAddressParsingError::InvalidLength {
                    offset,
                    len: prefix_len,
                });
            }
            Some(val) => val,
        };
        let network = <Ipv4Unicast as ParseFromWithTwoInputs<'_, _, _>>::parse(
            &mut prefix_buf,
            remainder_prefix_len,
            offset,
        )?;
        // Check all the bytes specified by the prefix length are consumed
        if !prefix_buf.is_empty() {
            return Err(Ipv4MplsVpnUnicastAddressParsingError::InvalidLength {
                offset,
                len: prefix_len,
            });
        }
        Ok(Ipv4MplsVpnUnicastAddress::new(
            path_id,
            rd,
            label_stack,
            network,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv6MplsVpnUnicastAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in label stack: {0}")]
    MplsLabelError(#[from] MplsLabelParsingError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),

    #[error("invalid prefix length {len} at byte offset {offset}")]
    InvalidLength { offset: usize, len: u8 },

    #[error("in unicast prefix: {0}")]
    Ipv6UnicastError(#[from] Ipv6UnicastParsingError),
}

impl<'a> ParseFromWithThreeInputs<'a, bool, bool, u8> for Ipv6MplsVpnUnicastAddress {
    type Error = Ipv6MplsVpnUnicastAddressParsingError;

    fn parse(
        cur: &mut SliceReader<'a>,
        add_path: bool,
        is_unreach: bool,
        multiple_labels_limit: u8,
    ) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let offset = cur.offset();
        let prefix_len = cur.read_u8()?;
        let prefix_bytes = prefix_len.div_ceil(8);
        // consuming only the bytes specified by the prefix length field, since
        // MPLS stack is read until the last bit is set.
        let mut prefix_buf = cur.take_slice(prefix_bytes as usize)?;
        let label_stack =
            parse_mpls_label_stack(&mut prefix_buf, is_unreach, multiple_labels_limit)?;
        let rd = RouteDistinguisher::parse(&mut prefix_buf)?;
        // Check subtraction operation is safe first
        let remainder_prefix_len = match strip_label_stack_len(prefix_len, &label_stack)
            .and_then(|len| len.checked_sub(RD_LEN * 8))
        {
            None => {
                return Err(Ipv6MplsVpnUnicastAddressParsingError::InvalidLength {
                    offset,
                    len: prefix_len,
                });
            }
            Some(val) => val,
        };
        let network = <Ipv6Unicast as ParseFromWithTwoInputs<'a, _, _>>::parse(
            &mut prefix_buf,
            remainder_prefix_len,
            offset,
        )?;
        // Check all the bytes specified by the prefix length are consumed
        if !prefix_buf.is_empty() {
            return Err(Ipv6MplsVpnUnicastAddressParsingError::InvalidLength {
                offset,
                len: prefix_len,
            });
        }
        Ok(Ipv6MplsVpnUnicastAddress::new(
            path_id,
            rd,
            label_stack,
            network,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv6UnicastParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in prefix: {0}")]
    Ipv6PrefixError(#[from] Ipv6PrefixParsingError),

    #[error("{network} is not a valid IPv6 unicast network at byte offset {offset}")]
    InvalidUnicastNetwork { offset: usize, network: Ipv6Net },
}

impl<'a> ParseFrom<'a> for Ipv6Unicast {
    type Error = Ipv6UnicastParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let net = <Ipv6Net as ParseFrom>::parse(cur)?;
        let unicast_net = Ipv6Unicast::from_net(net).map_err(|_| {
            Ipv6UnicastParsingError::InvalidUnicastNetwork {
                offset,
                network: net,
            }
        })?;
        Ok(unicast_net)
    }
}

impl<'a> ParseFromWithTwoInputs<'a, u8, usize> for Ipv6Unicast {
    type Error = Ipv6UnicastParsingError;
    fn parse(
        cur: &mut SliceReader<'a>,
        prefix_len: u8,
        offset: usize,
    ) -> Result<Self, Self::Error> {
        let net = <Ipv6Net as ParseFromWithTwoInputs<'a, _, _>>::parse(cur, prefix_len, offset)?;
        let unicast_net = Ipv6Unicast::from_net(net).map_err(|_| {
            Ipv6UnicastParsingError::InvalidUnicastNetwork {
                offset,
                network: net,
            }
        })?;
        Ok(unicast_net)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv6UnicastAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in prefix: {0}")]
    Ipv6UnicastError(#[from] Ipv6UnicastParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for Ipv6UnicastAddress {
    type Error = Ipv6UnicastAddressParsingError;
    fn parse(cur: &mut SliceReader<'a>, add_path: bool) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let net = <Ipv6Unicast as ParseFrom>::parse(cur)?;
        Ok(Ipv6UnicastAddress::new(path_id, net))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv6MulticastParsingError {
    #[error("in prefix: {0}")]
    Ipv6PrefixError(#[from] Ipv6PrefixParsingError),

    #[error("{network} is not a valid IPv6 multicast network at byte offset {offset}")]
    InvalidMulticastNetwork { offset: usize, network: Ipv6Net },
}

impl<'a> ParseFrom<'a> for Ipv6Multicast {
    type Error = Ipv6MulticastParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let network = <Ipv6Net as ParseFrom<'_>>::parse(cur)?;
        let net = Ipv6Multicast::from_net(network)
            .map_err(|_| Ipv6MulticastParsingError::InvalidMulticastNetwork { offset, network })?;
        Ok(net)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv6MulticastAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in prefix: {0}")]
    Ipv6MulticastError(#[from] Ipv6MulticastParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for Ipv6MulticastAddress {
    type Error = Ipv6MulticastAddressParsingError;
    fn parse(cur: &mut SliceReader<'a>, add_path: bool) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let net = Ipv6Multicast::parse(cur)?;
        Ok(Ipv6MulticastAddress::new(path_id, net))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv4UnicastParsingError {
    #[error("in prefix: {0}")]
    Ipv4PrefixError(#[from] Ipv4PrefixParsingError),

    #[error("{network} is not a valid IPv4 unicast network at byte offset {offset}")]
    InvalidUnicastNetwork { offset: usize, network: Ipv4Net },
}

impl<'a> ParseFrom<'a> for Ipv4Unicast {
    type Error = Ipv4UnicastParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let network = <Ipv4Net as ParseFrom>::parse(cur)?;
        let unicast = Self::from_net(network)
            .map_err(|_| Ipv4UnicastParsingError::InvalidUnicastNetwork { offset, network })?;
        Ok(unicast)
    }
}

impl<'a> ParseFromWithTwoInputs<'a, u8, usize> for Ipv4Unicast {
    type Error = Ipv4UnicastParsingError;
    fn parse(
        cur: &mut SliceReader<'a>,
        prefix_len: u8,
        offset: usize,
    ) -> Result<Self, Self::Error> {
        let ipv4_net =
            <Ipv4Net as ParseFromWithTwoInputs<'_, _, _>>::parse(cur, prefix_len, offset)?;
        let net = Self::from_net(ipv4_net).map_err(|_| {
            Ipv4UnicastParsingError::InvalidUnicastNetwork {
                offset,
                network: ipv4_net,
            }
        })?;
        Ok(net)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv4UnicastAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in prefix: {0}")]
    Ipv4UnicastError(#[from] Ipv4UnicastParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for Ipv4UnicastAddress {
    type Error = Ipv4UnicastAddressParsingError;
    fn parse(cur: &mut SliceReader<'a>, add_path: bool) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let net = <Ipv4Unicast as ParseFrom<'_>>::parse(cur)?;
        Ok(Ipv4UnicastAddress::new(path_id, net))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv4MulticastParsingError {
    #[error("in prefix: {0}")]
    Ipv4PrefixError(#[from] Ipv4PrefixParsingError),

    #[error("{network} is not a valid IPv4 multicast network at byte offset {offset}")]
    InvalidMulticastNetwork { offset: usize, network: Ipv4Net },
}

impl<'a> ParseFrom<'a> for Ipv4Multicast {
    type Error = Ipv4MulticastParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        let net = <Ipv4Net as ParseFrom<'_>>::parse(cur)?;
        let net = Ipv4Multicast::from_net(net).map_err(|_| {
            Ipv4MulticastParsingError::InvalidMulticastNetwork {
                offset,
                network: net,
            }
        })?;
        Ok(net)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv4MulticastAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in prefix: {0}")]
    Ipv4MulticastError(#[from] Ipv4MulticastParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for Ipv4MulticastAddress {
    type Error = Ipv4MulticastAddressParsingError;
    fn parse(cur: &mut SliceReader<'a>, add_path: bool) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let multicast = Ipv4Multicast::parse(cur)?;
        Ok(Ipv4MulticastAddress::new(path_id, multicast))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum MacAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
}
impl<'a> ParseFrom<'a> for MacAddress {
    type Error = MacAddressParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let mac_address: [u8; 6] = cur.read_array()?;
        Ok(MacAddress::new(mac_address))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum EthernetSegmentIdentifierParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
}

impl<'a> ParseFrom<'a> for EthernetSegmentIdentifier {
    type Error = EthernetSegmentIdentifierParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let segment = cur.read_array()?;
        Ok(EthernetSegmentIdentifier::new(segment))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum EthernetTagParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
}

impl<'a> ParseFrom<'a> for EthernetTag {
    type Error = EthernetTagParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let tag = cur.read_u32_be()?;
        Ok(EthernetTag::new(tag))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum EthernetAutoDiscoveryParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),

    #[error("in segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierParsingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagParsingError),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelParsingError),
}

impl<'a> ParseFrom<'a> for EthernetAutoDiscovery {
    type Error = EthernetAutoDiscoveryParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let rd = RouteDistinguisher::parse(cur)?;
        let segment_id = EthernetSegmentIdentifier::parse(cur)?;
        let tag = EthernetTag::parse(cur)?;
        let mpls_label = MplsLabel::parse(cur)?;
        Ok(EthernetAutoDiscovery::new(rd, segment_id, tag, mpls_label))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum MacIpAdvertisementParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error(
        "invalid MAC address length {length} at byte offset {offset} (expected {MAC_ADDRESS_LEN_BITS})"
    )]
    InvalidMacAddressLength { offset: usize, length: u8 },

    #[error(
        "invalid IP address length {length} at byte offset {offset} (expected 0, {IPV4_LEN_BITS}, or {IPV6_LEN_BITS})"
    )]
    InvalidIpAddressAddressLength { offset: usize, length: u8 },

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),

    #[error("in segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierParsingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagParsingError),

    #[error("in MAC address: {0}")]
    MacAddressError(#[from] MacAddressParsingError),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelParsingError),
}

impl<'a> ParseFrom<'a> for MacIpAdvertisement {
    type Error = MacIpAdvertisementParsingError;

    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let rd = RouteDistinguisher::parse(cur)?;
        let segment_id = EthernetSegmentIdentifier::parse(cur)?;
        let tag = EthernetTag::parse(cur)?;
        let offset = cur.offset();
        let mac_len = cur.read_u8()?;
        if mac_len != MAC_ADDRESS_LEN_BITS {
            return Err(MacIpAdvertisementParsingError::InvalidMacAddressLength {
                offset,
                length: mac_len,
            });
        }
        let mac = MacAddress::parse(cur)?;
        let offset = cur.offset();
        let ip_len = cur.read_u8()?;
        let ip = match ip_len {
            0 => None,
            IPV4_LEN_BITS => {
                let ip = cur.read_u32_be()?;
                Some(IpAddr::V4(Ipv4Addr::from(ip)))
            }
            IPV6_LEN_BITS => {
                let ip = cur.read_u128_be()?;
                Some(IpAddr::V6(Ipv6Addr::from(ip)))
            }
            _ => {
                return Err(
                    MacIpAdvertisementParsingError::InvalidIpAddressAddressLength {
                        offset,
                        length: ip_len,
                    },
                );
            }
        };

        let mpls_label = MplsLabel::parse(cur)?;
        let mpls_label2 = if !cur.is_empty() {
            Some(MplsLabel::parse(cur)?)
        } else {
            None
        };
        Ok(MacIpAdvertisement::new(
            rd,
            segment_id,
            tag,
            mac,
            ip,
            mpls_label,
            mpls_label2,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum InclusiveMulticastEthernetTagRouteParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error(
        "invalid IP address length {length} at byte offset {offset} (expected {IPV4_LEN_BITS} or {IPV6_LEN_BITS})"
    )]
    InvalidIpAddressAddressLength { offset: usize, length: u8 },

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagParsingError),
}

impl<'a> ParseFrom<'a> for InclusiveMulticastEthernetTagRoute {
    type Error = InclusiveMulticastEthernetTagRouteParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let rd = RouteDistinguisher::parse(cur)?;
        let tag = EthernetTag::parse(cur)?;
        let offset = cur.offset();
        let ip_len = cur.read_u8()?;
        let ip = match ip_len {
            IPV4_LEN_BITS => {
                let ip = cur.read_u32_be()?;
                IpAddr::V4(Ipv4Addr::from(ip))
            }
            IPV6_LEN_BITS => {
                let ip = cur.read_u128_be()?;
                IpAddr::V6(Ipv6Addr::from(ip))
            }
            _ => {
                return Err(
                    InclusiveMulticastEthernetTagRouteParsingError::InvalidIpAddressAddressLength {
                        offset,
                        length: ip_len,
                    },
                );
            }
        };
        Ok(InclusiveMulticastEthernetTagRoute::new(rd, tag, ip))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum EthernetSegmentRouteParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error(
        "invalid IP address length {length} at byte offset {offset} (expected {IPV4_LEN_BITS} or {IPV6_LEN_BITS})"
    )]
    InvalidIpAddressAddressLength { offset: usize, length: u8 },

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),

    #[error("in segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierParsingError),
}

impl<'a> ParseFrom<'a> for EthernetSegmentRoute {
    type Error = EthernetSegmentRouteParsingError;

    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let rd = RouteDistinguisher::parse(cur)?;
        let segment_id = EthernetSegmentIdentifier::parse(cur)?;
        let offset = cur.offset();
        let ip_len = cur.read_u8()?;
        let ip = match ip_len {
            IPV4_LEN_BITS => {
                let ip = cur.read_u32_be()?;
                IpAddr::V4(Ipv4Addr::from(ip))
            }
            IPV6_LEN_BITS => {
                let ip = cur.read_u128_be()?;
                IpAddr::V6(Ipv6Addr::from(ip))
            }
            _ => {
                return Err(
                    EthernetSegmentRouteParsingError::InvalidIpAddressAddressLength {
                        offset,
                        length: ip_len,
                    },
                );
            }
        };
        Ok(EthernetSegmentRoute::new(rd, segment_id, ip))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum L2EvpnRouteParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in ethernet auto-discovery route: {0}")]
    EthernetAutoDiscoveryError(#[from] EthernetAutoDiscoveryParsingError),

    #[error("in MAC/IP advertisement route: {0}")]
    MacIpAdvertisementError(#[from] MacIpAdvertisementParsingError),

    #[error("in inclusive multicast ethernet tag route: {0}")]
    InclusiveMulticastEthernetTagRouteError(#[from] InclusiveMulticastEthernetTagRouteParsingError),

    #[error("in ethernet segment route: {0}")]
    EthernetSegmentRouteError(#[from] EthernetSegmentRouteParsingError),

    #[error("in IP prefix route: {0}")]
    L2EvpnIpPrefixRouteError(#[from] L2EvpnIpPrefixRouteParsingError),
}

impl<'a> ParseFrom<'a> for L2EvpnRoute {
    type Error = L2EvpnRouteParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let typ_code = cur.read_u8()?;
        let len = cur.read_u8()?;
        let mut route_buf = cur.take_slice(len as usize)?;
        let typ = L2EvpnRouteTypeCode::try_from(typ_code);
        let value = match typ {
            Ok(L2EvpnRouteTypeCode::EthernetAutoDiscovery) => {
                let value = EthernetAutoDiscovery::parse(&mut route_buf)?;
                L2EvpnRoute::EthernetAutoDiscovery(value)
            }
            Ok(L2EvpnRouteTypeCode::MacIpAdvertisement) => {
                let value = MacIpAdvertisement::parse(&mut route_buf)?;
                L2EvpnRoute::MacIpAdvertisement(value)
            }
            Ok(L2EvpnRouteTypeCode::InclusiveMulticastEthernetTagRoute) => {
                let value = InclusiveMulticastEthernetTagRoute::parse(&mut route_buf)?;
                L2EvpnRoute::InclusiveMulticastEthernetTagRoute(value)
            }
            Ok(L2EvpnRouteTypeCode::EthernetSegmentRoute) => {
                let value = EthernetSegmentRoute::parse(&mut route_buf)?;
                L2EvpnRoute::EthernetSegmentRoute(value)
            }
            Ok(L2EvpnRouteTypeCode::IpPrefix) => {
                let value = L2EvpnIpPrefixRoute::parse(&mut route_buf)?;
                L2EvpnRoute::IpPrefixRoute(value)
            }
            Ok(_) | Err(_) => L2EvpnRoute::Unknown {
                code: typ_code,
                value: route_buf.read_bytes(route_buf.remaining())?.into(),
            },
        };
        Ok(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum L2EvpnAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in route: {0}")]
    L2EvpnRouteError(#[from] L2EvpnRouteParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for L2EvpnAddress {
    type Error = L2EvpnAddressParsingError;
    fn parse(cur: &mut SliceReader<'a>, add_path: bool) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let route = L2EvpnRoute::parse(cur)?;
        Ok(L2EvpnAddress::new(path_id, route))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum L2EvpnIpv4PrefixRouteParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),

    #[error("in segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierParsingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagParsingError),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelParsingError),

    #[error("in prefix: {0}")]
    Ipv4PrefixError(#[from] Ipv4PrefixParsingError),
}

impl<'a> ParseFrom<'a> for L2EvpnIpv4PrefixRoute {
    type Error = L2EvpnIpv4PrefixRouteParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let rd = RouteDistinguisher::parse(cur)?;
        let segment_id = EthernetSegmentIdentifier::parse(cur)?;
        let tag = EthernetTag::parse(cur)?;
        let offset = cur.offset();
        let prefix_len = cur.read_u8()?;
        let network = cur.read_u32_be()?;
        let prefix = match Ipv4Net::new(Ipv4Addr::from(network), prefix_len) {
            Ok(prefix) => prefix,
            Err(_) => {
                return Err(L2EvpnIpv4PrefixRouteParsingError::Ipv4PrefixError(
                    Ipv4PrefixParsingError::InvalidIpv4PrefixLen { offset, prefix_len },
                ));
            }
        };
        let gateway = cur.read_u32_be()?;
        let gateway = Ipv4Addr::from(gateway);
        let mpls_label = MplsLabel::parse(cur)?;
        Ok(L2EvpnIpv4PrefixRoute::new(
            rd, segment_id, tag, prefix, gateway, mpls_label,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum L2EvpnIpv6PrefixRouteParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherParsingError),

    #[error("in segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierParsingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagParsingError),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelParsingError),

    #[error("in prefix: {0}")]
    Ipv6PrefixError(#[from] Ipv6PrefixParsingError),
}

impl<'a> ParseFrom<'a> for L2EvpnIpv6PrefixRoute {
    type Error = L2EvpnIpv6PrefixRouteParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let rd = RouteDistinguisher::parse(cur)?;
        let segment_id = EthernetSegmentIdentifier::parse(cur)?;
        let tag = EthernetTag::parse(cur)?;
        let offset = cur.offset();
        let prefix_len = cur.read_u8()?;
        let network = cur.read_u128_be()?;
        let prefix = match Ipv6Net::new(Ipv6Addr::from(network), prefix_len) {
            Ok(prefix) => prefix,
            Err(_) => {
                return Err(L2EvpnIpv6PrefixRouteParsingError::Ipv6PrefixError(
                    Ipv6PrefixParsingError::InvalidIpv6PrefixLen { offset, prefix_len },
                ));
            }
        };
        let gateway = cur.read_u128_be()?;
        let gateway = Ipv6Addr::from(gateway);
        let mpls_label = MplsLabel::parse(cur)?;
        Ok(L2EvpnIpv6PrefixRoute::new(
            rd, segment_id, tag, prefix, gateway, mpls_label,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum L2EvpnIpPrefixRouteParsingError {
    #[error(
        "invalid buffer length {length} at byte offset {offset} (expected {L2_EVPN_IPV4_PREFIX_ROUTE_LEN} or {L2_EVPN_IPV6_PREFIX_ROUTE_LEN})"
    )]
    InvalidBufferLength { offset: usize, length: usize },

    #[error("in IPv4: {0}")]
    L2EvpnIpv4PrefixRouteError(#[from] L2EvpnIpv4PrefixRouteParsingError),

    #[error("in IPv6: {0}")]
    L2EvpnIpv6PrefixRouteError(#[from] L2EvpnIpv6PrefixRouteParsingError),
}

impl<'a> ParseFrom<'a> for L2EvpnIpPrefixRoute {
    type Error = L2EvpnIpPrefixRouteParsingError;
    fn parse(cur: &mut SliceReader<'a>) -> Result<Self, Self::Error> {
        let offset = cur.offset();
        match cur.remaining() {
            L2_EVPN_IPV4_PREFIX_ROUTE_LEN => {
                let value = L2EvpnIpv4PrefixRoute::parse(cur)?;
                Ok(L2EvpnIpPrefixRoute::V4(value))
            }
            L2_EVPN_IPV6_PREFIX_ROUTE_LEN => {
                let value = L2EvpnIpv6PrefixRoute::parse(cur)?;
                Ok(L2EvpnIpPrefixRoute::V6(value))
            }
            _ => Err(L2EvpnIpPrefixRouteParsingError::InvalidBufferLength {
                offset,
                length: cur.remaining(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum RouteTargetMembershipAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error(
        "invalid route target membership prefix length {length} at byte offset {offset} (must be 0 or 32-96)"
    )]
    InvalidPrefixLen { offset: usize, length: u8 },

    #[error("in membership: {0}")]
    RouteTargetMembershipParsingError(#[from] RouteTargetMembershipParsingError),
}

impl<'a> ParseFromWithOneInput<'a, bool> for RouteTargetMembershipAddress {
    type Error = RouteTargetMembershipAddressParsingError;
    fn parse(cur: &mut SliceReader<'a>, add_path: bool) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let offset = cur.offset();
        let prefix_len = cur.read_u8()?;
        let membership = if prefix_len == 0 {
            None
        } else if !(32..=96).contains(&prefix_len) {
            return Err(RouteTargetMembershipAddressParsingError::InvalidPrefixLen {
                offset,
                length: prefix_len,
            });
        } else {
            let membership = RouteTargetMembership::parse(cur, prefix_len)?;
            Some(membership)
        };
        Ok(RouteTargetMembershipAddress::new(path_id, membership))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum RouteTargetMembershipParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),
}

impl<'a> ParseFromWithOneInput<'a, u8> for RouteTargetMembership {
    type Error = RouteTargetMembershipParsingError;
    fn parse(cur: &mut SliceReader<'a>, prefix_len: u8) -> Result<Self, Self::Error> {
        let origin_as = cur.read_u32_be()?;
        let route_target = cur.read_bytes(((prefix_len - 32) / 8) as usize)?;
        Ok(RouteTargetMembership::new(origin_as, route_target.to_vec()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv4NlriMplsLabelsAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in label stack: {0}")]
    MplsLabelError(#[from] MplsLabelParsingError),

    #[error("in prefix: {0}")]
    Ipv4PrefixError(#[from] Ipv4PrefixParsingError),

    #[error("{error} at byte offset {offset}")]
    InvalidIpv4NlriMplsLabelsAddress {
        offset: usize,
        error: InvalidIpv4NlriMplsLabelsAddress,
    },

    #[error("invalid prefix length {len} at byte offset {offset} (shorter than the label stack)")]
    InvalidLength { offset: usize, len: u8 },
}

impl<'a> ParseFromWithThreeInputs<'a, bool, bool, u8> for Ipv4NlriMplsLabelsAddress {
    type Error = Ipv4NlriMplsLabelsAddressParsingError;
    fn parse(
        cur: &mut SliceReader<'a>,
        add_path: bool,
        is_unreach: bool,
        multiple_labels_limit: u8,
    ) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let offset = cur.offset();
        let nlri_len = cur.read_u8()?;
        let prefix_bytes = nlri_len.div_ceil(8);
        let mut nlri_buf = cur.take_slice(prefix_bytes as usize)?;
        let label_stack = parse_mpls_label_stack(&mut nlri_buf, is_unreach, multiple_labels_limit)?;
        let Some(prefix_len) = strip_label_stack_len(nlri_len, &label_stack) else {
            return Err(Ipv4NlriMplsLabelsAddressParsingError::InvalidLength {
                offset,
                len: nlri_len,
            });
        };
        let offset = cur.offset();
        let prefix = <Ipv4Net as ParseFromWithTwoInputs<'_, _, _>>::parse(
            &mut nlri_buf,
            prefix_len,
            offset,
        )?;
        match Ipv4NlriMplsLabelsAddress::from(path_id, label_stack, prefix) {
            Ok(address) => Ok(address),
            Err(error) => Err(
                Ipv4NlriMplsLabelsAddressParsingError::InvalidIpv4NlriMplsLabelsAddress {
                    offset,
                    error,
                },
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ipv6NlriMplsLabelsAddressParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in label stack: {0}")]
    MplsLabelError(#[from] MplsLabelParsingError),

    #[error("in prefix: {0}")]
    Ipv6PrefixError(#[from] Ipv6PrefixParsingError),

    #[error("{error} at byte offset {offset}")]
    InvalidIpv6NlriMplsLabelsAddress {
        offset: usize,
        error: InvalidIpv6NlriMplsLabelsAddress,
    },

    #[error("invalid prefix length {len} at byte offset {offset} (shorter than the label stack)")]
    InvalidLength { offset: usize, len: u8 },
}

impl<'a> ParseFromWithThreeInputs<'a, bool, bool, u8> for Ipv6NlriMplsLabelsAddress {
    type Error = Ipv6NlriMplsLabelsAddressParsingError;

    fn parse(
        cur: &mut SliceReader<'a>,
        add_path: bool,
        is_unreach: bool,
        multiple_labels_limit: u8,
    ) -> Result<Self, Self::Error> {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let offset = cur.offset();
        let nlri_len = cur.read_u8()?;
        let prefix_bytes = nlri_len.div_ceil(8);
        let mut nlri_buf = cur.take_slice(prefix_bytes as usize)?;
        let label_stack = parse_mpls_label_stack(&mut nlri_buf, is_unreach, multiple_labels_limit)?;
        let Some(prefix_len) = strip_label_stack_len(nlri_len, &label_stack) else {
            return Err(Ipv6NlriMplsLabelsAddressParsingError::InvalidLength {
                offset,
                len: nlri_len,
            });
        };
        let prefix = <Ipv6Net as ParseFromWithTwoInputs<'_, _, _>>::parse(
            &mut nlri_buf,
            prefix_len,
            offset,
        )?;
        match Ipv6NlriMplsLabelsAddress::from(path_id, label_stack, prefix) {
            Ok(address) => Ok(address),
            Err(error) => Err(
                Ipv6NlriMplsLabelsAddressParsingError::InvalidIpv6NlriMplsLabelsAddress {
                    offset,
                    error,
                },
            ),
        }
    }
}

/// Bits left in an NLRI of `nlri_len` bits after its label stack, or `None` if
/// the label stack is longer than the NLRI.
#[inline]
fn strip_label_stack_len(nlri_len: u8, label_stack: &[MplsLabel]) -> Option<u8> {
    let labels_len = u8::try_from(label_stack.len())
        .ok()?
        .checked_mul(MPLS_LABEL_LEN_BITS)?;
    nlri_len.checked_sub(labels_len)
}

/// Counts how many labels a label stack contains, without allocating, up to
/// the bottom-of-stack bit or `labels_limit`. `MplsLabel` is a bare 3-byte
/// record, so peeking it costs nothing.
///
/// Purely advisory: a truncated buffer just stops the count early rather
/// than returning an error, so it never changes what error the real
/// parsing loop reports — only the capacity hint.
#[inline]
fn count_mpls_labels(mut cur: SliceReader<'_>, labels_limit: u8) -> usize {
    let mut count = 0usize;
    while labels_limit == u8::MAX || count < labels_limit as usize {
        let Ok(label) = MplsLabel::parse(&mut cur) else {
            break;
        };
        count += 1;
        if label.is_bottom() {
            break;
        }
    }
    count
}

/// Parse the labels preceding the prefix in a labeled NLRI as defined by
/// [RFC8277](https://datatracker.ietf.org/doc/html/rfc8277).
///
/// `multiple_labels_limit` is the number of labels the receiver of the message
/// announced it can process if the Multiple Labels Capability is negotiated
/// (255 for no limit), otherwise it's one.
#[inline]
fn parse_mpls_label_stack(
    cur: &mut SliceReader<'_>,
    is_unreach: bool,
    multiple_labels_limit: u8,
) -> Result<Vec<MplsLabel>, MplsLabelParsingError> {
    // Section 2.4: a withdrawal always carries a single three octets
    // Compatibility field, and its value (including what would be the S bit)
    // MUST be ignored.
    // Section 2.2: without the capability there's always a single label, and
    // its S bit MUST be ignored.
    if is_unreach || multiple_labels_limit <= 1 {
        return Ok(vec![MplsLabel::parse(cur)?]);
    }
    // Section 2.3: the stack ends at the label with the S bit set.
    let offset = cur.offset();
    let mut label_stack = Vec::with_capacity(count_mpls_labels(*cur, multiple_labels_limit));
    loop {
        let label = MplsLabel::parse(cur)?;
        label_stack.push(label);
        if label.is_bottom() {
            return Ok(label_stack);
        }
        if multiple_labels_limit != u8::MAX && label_stack.len() >= multiple_labels_limit as usize {
            // What follows is another label, not the prefix.
            return Err(MplsLabelParsingError::LabelStackLimitExceeded {
                offset,
                limit: multiple_labels_limit,
            });
        }
    }
}
