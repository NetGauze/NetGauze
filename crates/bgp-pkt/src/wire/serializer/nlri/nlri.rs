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
use crate::wire::serializer::round_len;
use netgauze_parse_utils::{WritablePdu, impl_from_io_error};
use std::io::Write;
use std::net::IpAddr;

/// Length for Route Distinguisher
pub(crate) const RD_LEN: u8 = 8;
pub(crate) const IPV4_LEN: u8 = 4;
pub(crate) const IPV4_LEN_BITS: u8 = 32;
pub(crate) const LABELED_IPV4_LEN: u8 = RD_LEN + IPV4_LEN;
pub(crate) const IPV6_LEN: u8 = 16;
pub(crate) const IPV6_WITH_LINK_LOCAL_LEN: u8 = 32;
pub(crate) const IPV6_LEN_BITS: u8 = 128;
pub(crate) const LABELED_IPV6_LEN: u8 = RD_LEN + IPV6_LEN;
pub(crate) const LABELED_IPV6_WITH_LINK_LOCAL_LEN: u8 = 2 * LABELED_IPV6_LEN;
pub(crate) const MPLS_LABEL_LEN_BITS: u8 = 24;
pub(crate) const MAC_ADDRESS_LEN_BITS: u8 = 48;

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum RouteDistinguisherWritingError {
    #[error("IO error while writing route distinguisher: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(RouteDistinguisherWritingError);

impl WritablePdu<RouteDistinguisherWritingError> for RouteDistinguisher {
    const BASE_LENGTH: usize = RD_LEN as usize;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), RouteDistinguisherWritingError> {
        writer.write_all(&(<RouteDistinguisher as Into<u64>>::into(*self)).to_be_bytes())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum MplsLabelWritingError {
    #[error("IO error while writing MPLS label: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(MplsLabelWritingError);

impl WritablePdu<MplsLabelWritingError> for MplsLabel {
    // We don't include the TTL here
    const BASE_LENGTH: usize = 3;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), MplsLabelWritingError> {
        writer.write_all(self.value())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum LabeledIpv4NextHopWritingError {
    #[error("IO error while writing labeled IPv4 next hop: {0}")]
    StdIOError(Box<str>),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),
}
impl_from_io_error!(LabeledIpv4NextHopWritingError);

impl WritablePdu<LabeledIpv4NextHopWritingError> for LabeledIpv4NextHop {
    const BASE_LENGTH: usize = LABELED_IPV4_LEN as usize;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), LabeledIpv4NextHopWritingError> {
        self.rd().write(writer)?;
        writer.write_all(&self.next_hop().octets())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum LabeledIpv6NextHopWritingError {
    #[error("IO error while writing labeled IPv6 next hop: {0}")]
    StdIOError(Box<str>),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),
}
impl_from_io_error!(LabeledIpv6NextHopWritingError);

impl WritablePdu<LabeledIpv6NextHopWritingError> for LabeledIpv6NextHop {
    const BASE_LENGTH: usize = LABELED_IPV6_LEN as usize;

    fn len(&self) -> usize {
        match self.next_hop_local() {
            Some(_) => LABELED_IPV6_WITH_LINK_LOCAL_LEN as usize,
            None => Self::BASE_LENGTH,
        }
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), LabeledIpv6NextHopWritingError> {
        self.rd().write(writer)?;
        writer.write_all(&self.next_hop().octets())?;
        if let Some(local) = self.next_hop_local() {
            // the route distinguisher of the link-local address is always zero
            writer.write_all(&[0; RD_LEN as usize])?;
            writer.write_all(&local.octets())?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum LabeledNextHopWritingError {
    #[error("IO error while writing labeled next hop: {0}")]
    StdIOError(Box<str>),

    #[error("in labeled IPv4 next hop: {0}")]
    LabeledIpv4NextHopError(#[from] LabeledIpv4NextHopWritingError),

    #[error("in labeled IPv6 next hop: {0}")]
    LabeledIpv6NextHopError(#[from] LabeledIpv6NextHopWritingError),
}
impl_from_io_error!(LabeledNextHopWritingError);

impl WritablePdu<LabeledNextHopWritingError> for LabeledNextHop {
    // 1-octet for length
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + match self {
                Self::Ipv4(value) => value.len(),
                Self::Ipv6(value) => value.len(),
            }
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), LabeledNextHopWritingError> {
        writer.write_all(&[(self.len() - Self::BASE_LENGTH) as u8])?;
        match self {
            Self::Ipv4(value) => value.write(writer)?,
            Self::Ipv6(value) => value.write(writer)?,
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv6UnicastWritingError {
    #[error("IO error while writing IPv6 unicast: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(Ipv6UnicastWritingError);

impl WritablePdu<Ipv6UnicastWritingError> for Ipv6Unicast {
    // 1-octet for the prefix length
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + round_len(self.address().prefix_len()) as usize
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv6UnicastWritingError> {
        let len = self.len() - Self::BASE_LENGTH;
        writer.write_all(&[self.address().prefix_len()])?;
        writer.write_all(&self.address().network().octets()[..len])?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv6UnicastAddressWritingError {
    #[error("IO error while writing IPv6 unicast address: {0}")]
    StdIOError(Box<str>),

    #[error("in IPv6 unicast: {0}")]
    Ipv6UnicastError(#[from] Ipv6UnicastWritingError),
}
impl_from_io_error!(Ipv6UnicastAddressWritingError);

impl WritablePdu<Ipv6UnicastAddressWritingError> for Ipv6UnicastAddress {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + self.path_id().map_or(0, |_| 4) + self.network().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv6UnicastAddressWritingError> {
        if let Some(path_id) = self.path_id() {
            writer.write_all(&path_id.to_be_bytes())?;
        }
        self.network().write(writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv6MulticastWritingError {
    #[error("IO error while writing IPv6 multicast: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(Ipv6MulticastWritingError);

impl WritablePdu<Ipv6MulticastWritingError> for Ipv6Multicast {
    // 1-octet for the prefix length
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + round_len(self.address().prefix_len()) as usize
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv6MulticastWritingError> {
        let len = self.len() - Self::BASE_LENGTH;
        writer.write_all(&[self.address().prefix_len()])?;
        writer.write_all(&self.address().network().octets()[..len])?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv6MulticastAddressWritingError {
    #[error("IO error while writing IPv6 multicast address: {0}")]
    StdIOError(Box<str>),

    #[error("in IPv6 multicast: {0}")]
    Ipv6MulticastError(#[from] Ipv6MulticastWritingError),
}
impl_from_io_error!(Ipv6MulticastAddressWritingError);

impl WritablePdu<Ipv6MulticastAddressWritingError> for Ipv6MulticastAddress {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + self.path_id().map_or(0, |_| 4) + self.network().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv6MulticastAddressWritingError> {
        if let Some(path_id) = self.path_id() {
            writer.write_all(&path_id.to_be_bytes())?;
        }
        self.network().write(writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv6MplsVpnUnicastAddressWritingError {
    #[error("IO error while writing IPv6 MPLS VPN unicast address: {0}")]
    StdIOError(Box<str>),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelWritingError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),

    #[error("in IPv6 unicast: {0}")]
    Ipv6UnicastError(#[from] Ipv6UnicastAddressWritingError),
}
impl_from_io_error!(Ipv6MplsVpnUnicastAddressWritingError);

impl WritablePdu<Ipv6MplsVpnUnicastAddressWritingError> for Ipv6MplsVpnUnicastAddress {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.path_id().map_or(0, |_| 4)
            + self.rd().len()
            + self.network().len()
            + self.label_stack().iter().map(|x| x.len()).sum::<usize>()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv6MplsVpnUnicastAddressWritingError> {
        if let Some(path_id) = self.path_id() {
            writer.write_all(&path_id.to_be_bytes())?;
        }
        let prefix_len = self.rd().len() * 8
            + self.label_stack().len() * 3 * 8
            + self.network().address().prefix_len() as usize;
        writer.write_all(&[prefix_len as u8])?;
        for label in self.label_stack() {
            label.write(writer)?;
        }
        self.rd().write(writer)?;
        let network_octets = &self.network().address().network().octets();
        let prefix_len = self.network().len() - 1;
        writer.write_all(&network_octets[0..prefix_len])?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv4UnicastWritingError {
    #[error("IO error while writing IPv4 unicast: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(Ipv4UnicastWritingError);

impl WritablePdu<Ipv4UnicastWritingError> for Ipv4Unicast {
    // 1-octet for the prefix length
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + round_len(self.address().prefix_len()) as usize
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv4UnicastWritingError> {
        let len = self.len() - Self::BASE_LENGTH;
        writer.write_all(&[self.address().prefix_len()])?;
        writer.write_all(&self.address().network().octets()[..len])?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv4UnicastAddressWritingError {
    #[error("IO error while writing IPv4 unicast address: {0}")]
    StdIOError(Box<str>),

    #[error("in IPv4 unicast: {0}")]
    Ipv4UnicastError(#[from] Ipv4UnicastWritingError),
}
impl_from_io_error!(Ipv4UnicastAddressWritingError);

impl WritablePdu<Ipv4UnicastAddressWritingError> for Ipv4UnicastAddress {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + self.path_id().map_or(0, |_| 4) + self.network().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv4UnicastAddressWritingError> {
        if let Some(path_id) = self.path_id() {
            writer.write_all(&path_id.to_be_bytes())?;
        }
        self.network().write(writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv4MulticastWritingError {
    #[error("IO error while writing IPv4 multicast: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(Ipv4MulticastWritingError);

impl WritablePdu<Ipv4MulticastWritingError> for Ipv4Multicast {
    // 1-octet for the prefix length
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + round_len(self.address().prefix_len()) as usize
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv4MulticastWritingError> {
        let len = self.len() - Self::BASE_LENGTH;
        writer.write_all(&[self.address().prefix_len()])?;
        writer.write_all(&self.address().network().octets()[..len])?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv4MulticastAddressWritingError {
    #[error("IO error while writing IPv4 multicast address: {0}")]
    StdIOError(Box<str>),

    #[error("in IPv4 multicast: {0}")]
    Ipv4MulticastError(#[from] Ipv4MulticastWritingError),
}
impl_from_io_error!(Ipv4MulticastAddressWritingError);

impl WritablePdu<Ipv4MulticastAddressWritingError> for Ipv4MulticastAddress {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + self.path_id().map_or(0, |_| 4) + self.network().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv4MulticastAddressWritingError> {
        if let Some(path_id) = self.path_id() {
            writer.write_all(&path_id.to_be_bytes())?;
        }
        self.network().write(writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv4MplsVpnUnicastAddressWritingError {
    #[error("IO error while writing IPv4 MPLS VPN unicast address: {0}")]
    StdIOError(Box<str>),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelWritingError),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),

    #[error("in IPv4 unicast: {0}")]
    Ipv4UnicastError(#[from] Ipv4UnicastWritingError),
}
impl_from_io_error!(Ipv4MplsVpnUnicastAddressWritingError);

impl WritablePdu<Ipv4MplsVpnUnicastAddressWritingError> for Ipv4MplsVpnUnicastAddress {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.path_id().map_or(0, |_| 4)
            + self.rd().len()
            + self.network().len()
            + self.label_stack().iter().map(|x| x.len()).sum::<usize>()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv4MplsVpnUnicastAddressWritingError> {
        if let Some(path_id) = self.path_id() {
            writer.write_all(&path_id.to_be_bytes())?;
        }
        let prefix_len = self.rd().len() * 8
            + self.label_stack().len() * 3 * 8
            + self.network().address().prefix_len() as usize;
        writer.write_all(&[prefix_len as u8])?;
        for label in self.label_stack() {
            label.write(writer)?;
        }
        self.rd().write(writer)?;
        let network_octets = &self.network().address().network().octets();
        let prefix_len = self.network().len() - 1;
        writer.write_all(&network_octets[0..prefix_len])?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum MacAddressWritingError {
    #[error("IO error while writing MAC address: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(MacAddressWritingError);

impl WritablePdu<MacAddressWritingError> for MacAddress {
    const BASE_LENGTH: usize = 6;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), MacAddressWritingError> {
        writer.write_all(self.value())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum EthernetTagWritingError {
    #[error("IO error while writing ethernet tag: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(EthernetTagWritingError);

impl WritablePdu<EthernetTagWritingError> for EthernetTag {
    const BASE_LENGTH: usize = 4;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), EthernetTagWritingError> {
        writer.write_all(&self.value().to_be_bytes())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum EthernetSegmentIdentifierWritingError {
    #[error("IO error while writing ethernet segment identifier: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(EthernetSegmentIdentifierWritingError);

impl WritablePdu<EthernetSegmentIdentifierWritingError> for EthernetSegmentIdentifier {
    const BASE_LENGTH: usize = 10;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), EthernetSegmentIdentifierWritingError> {
        writer.write_all(self.value())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum EthernetAutoDiscoveryWritingError {
    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),

    #[error("in ethernet segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierWritingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagWritingError),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelWritingError),
}

impl WritablePdu<EthernetAutoDiscoveryWritingError> for EthernetAutoDiscovery {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.rd().len()
            + self.segment_id().len()
            + self.tag().len()
            + self.mpls_label().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), EthernetAutoDiscoveryWritingError> {
        self.rd().write(writer)?;
        self.segment_id().write(writer)?;
        self.tag().write(writer)?;
        self.mpls_label().write(writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum MacIpAdvertisementWritingError {
    #[error("IO error while writing MAC IP advertisement: {0}")]
    StdIOError(Box<str>),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),

    #[error("in ethernet segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierWritingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagWritingError),

    #[error("in MAC address: {0}")]
    MacAddressError(#[from] MacAddressWritingError),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelWritingError),
}
impl_from_io_error!(MacIpAdvertisementWritingError);

impl WritablePdu<MacIpAdvertisementWritingError> for MacIpAdvertisement {
    // 1-mac address len + 1 ip address len
    const BASE_LENGTH: usize = 2;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.rd().len()
            + self.segment_id().len()
            + self.tag().len()
            + self.mac().len()
            + self.ip().map_or(0, |x| {
                if x.is_ipv4() {
                    IPV4_LEN as usize
                } else {
                    IPV6_LEN as usize
                }
            })
            + self.mpls_label1().len()
            + self.mpls_label2().map_or(0, |x| x.len())
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), MacIpAdvertisementWritingError> {
        self.rd().write(writer)?;
        self.segment_id().write(writer)?;
        self.tag().write(writer)?;
        writer.write_all(&[MAC_ADDRESS_LEN_BITS])?;
        self.mac().write(writer)?;
        match self.ip() {
            None => writer.write_all(&[0])?,
            Some(IpAddr::V4(addr)) => {
                writer.write_all(&[IPV4_LEN_BITS])?;
                writer.write_all(&addr.octets())?;
            }
            Some(IpAddr::V6(addr)) => {
                writer.write_all(&[IPV6_LEN_BITS])?;
                writer.write_all(&addr.octets())?;
            }
        }
        self.mpls_label1().write(writer)?;
        if let Some(label) = self.mpls_label2() {
            label.write(writer)?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum InclusiveMulticastEthernetTagRouteWritingError {
    #[error("IO error while writing inclusive multicast ethernet tag route: {0}")]
    StdIOError(Box<str>),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagWritingError),
}
impl_from_io_error!(InclusiveMulticastEthernetTagRouteWritingError);

impl WritablePdu<InclusiveMulticastEthernetTagRouteWritingError>
    for InclusiveMulticastEthernetTagRoute
{
    // 1-octet for ip length
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.rd().len()
            + self.tag().len()
            + if self.ip().is_ipv4() {
                IPV4_LEN as usize
            } else {
                IPV6_LEN as usize
            }
    }

    fn write<T: Write>(
        &self,
        writer: &mut T,
    ) -> Result<(), InclusiveMulticastEthernetTagRouteWritingError> {
        self.rd().write(writer)?;
        self.tag().write(writer)?;
        match self.ip() {
            IpAddr::V4(addr) => {
                writer.write_all(&[IPV4_LEN_BITS])?;
                writer.write_all(&addr.octets())?;
            }
            IpAddr::V6(addr) => {
                writer.write_all(&[IPV6_LEN_BITS])?;
                writer.write_all(&addr.octets())?;
            }
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum EthernetSegmentRouteWritingError {
    #[error("IO error while writing ethernet segment route: {0}")]
    StdIOError(Box<str>),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),

    #[error("in ethernet segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierWritingError),
}
impl_from_io_error!(EthernetSegmentRouteWritingError);

impl WritablePdu<EthernetSegmentRouteWritingError> for EthernetSegmentRoute {
    // 1-octet for ip length
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.rd().len()
            + self.segment_id().len()
            + if self.ip().is_ipv4() {
                IPV4_LEN as usize
            } else {
                IPV6_LEN as usize
            }
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), EthernetSegmentRouteWritingError> {
        self.rd().write(writer)?;
        self.segment_id().write(writer)?;
        match self.ip() {
            IpAddr::V4(addr) => {
                writer.write_all(&[IPV4_LEN_BITS])?;
                writer.write_all(&addr.octets())?;
            }
            IpAddr::V6(addr) => {
                writer.write_all(&[IPV6_LEN_BITS])?;
                writer.write_all(&addr.octets())?;
            }
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum L2EvpnRouteWritingError {
    #[error("IO error while writing L2 EVPN route: {0}")]
    StdIOError(Box<str>),

    #[error("in ethernet auto-discovery: {0}")]
    EthernetAutoDiscoveryError(#[from] EthernetAutoDiscoveryWritingError),

    #[error("in MAC IP advertisement: {0}")]
    MacIpAdvertisementError(#[from] MacIpAdvertisementWritingError),

    #[error("in inclusive multicast ethernet tag: {0}")]
    InclusiveMulticastEthernetTagWritingError(
        #[from] InclusiveMulticastEthernetTagRouteWritingError,
    ),

    #[error("in ethernet segment route: {0}")]
    EthernetSegmentRouteError(#[from] EthernetSegmentRouteWritingError),

    #[error("in L2 EVPN IP prefix route: {0}")]
    L2EvpnIpPrefixRouteError(#[from] L2EvpnIpPrefixRouteWritingError),
}
impl_from_io_error!(L2EvpnRouteWritingError);

impl WritablePdu<L2EvpnRouteWritingError> for L2EvpnRoute {
    // 1-octet type + 1-octet length
    const BASE_LENGTH: usize = 2;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + match self {
                Self::EthernetAutoDiscovery(value) => value.len(),
                Self::MacIpAdvertisement(value) => value.len(),
                Self::InclusiveMulticastEthernetTagRoute(value) => value.len(),
                Self::EthernetSegmentRoute(value) => value.len(),
                Self::IpPrefixRoute(value) => value.len(),
                Self::Unknown { value, .. } => value.len(),
            }
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), L2EvpnRouteWritingError> {
        match self.route_type() {
            Ok(code) => writer.write_all(&[code as u8])?,
            Err(code) => writer.write_all(&[code])?,
        }
        writer.write_all(&[(self.len() - Self::BASE_LENGTH) as u8])?;
        match self {
            Self::EthernetAutoDiscovery(value) => value.write(writer)?,
            Self::MacIpAdvertisement(value) => value.write(writer)?,
            Self::InclusiveMulticastEthernetTagRoute(value) => value.write(writer)?,
            Self::EthernetSegmentRoute(value) => value.write(writer)?,
            Self::IpPrefixRoute(value) => value.write(writer)?,
            Self::Unknown { value, .. } => {
                writer.write_all(value)?;
            }
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum L2EvpnAddressWritingError {
    #[error("IO error while writing L2 EVPN address: {0}")]
    StdIOError(Box<str>),

    #[error("in L2 EVPN route: {0}")]
    L2EvpnRouteError(#[from] L2EvpnRouteWritingError),
}
impl_from_io_error!(L2EvpnAddressWritingError);

impl WritablePdu<L2EvpnAddressWritingError> for L2EvpnAddress {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + self.path_id().map_or(0, |_| 4) + self.route().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), L2EvpnAddressWritingError> {
        if let Some(path_id) = self.path_id() {
            writer.write_all(&path_id.to_be_bytes())?;
        }
        self.route().write(writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum L2EvpnIpv4PrefixRouteWritingError {
    #[error("IO error while writing L2 EVPN IPv4 prefix route: {0}")]
    StdIOError(Box<str>),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),

    #[error("in ethernet segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierWritingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagWritingError),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelWritingError),
}
impl_from_io_error!(L2EvpnIpv4PrefixRouteWritingError);

impl WritablePdu<L2EvpnIpv4PrefixRouteWritingError> for L2EvpnIpv4PrefixRoute {
    // 1-octet prefix len + 2 * 4 prefix & gateway + 3 MPLS Label
    const BASE_LENGTH: usize = 12;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + self.rd().len() + self.segment_id().len() + self.tag().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), L2EvpnIpv4PrefixRouteWritingError> {
        self.rd().write(writer)?;
        self.segment_id().write(writer)?;
        self.tag().write(writer)?;
        writer.write_all(&[self.prefix().prefix_len()])?;
        writer.write_all(&self.prefix().network().octets())?;
        writer.write_all(&self.gateway().octets())?;
        self.label().write(writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum L2EvpnIpv6PrefixRouteWritingError {
    #[error("IO error while writing L2 EVPN IPv6 prefix route: {0}")]
    StdIOError(Box<str>),

    #[error("in route distinguisher: {0}")]
    RouteDistinguisherError(#[from] RouteDistinguisherWritingError),

    #[error("in ethernet segment identifier: {0}")]
    EthernetSegmentIdentifierError(#[from] EthernetSegmentIdentifierWritingError),

    #[error("in ethernet tag: {0}")]
    EthernetTagError(#[from] EthernetTagWritingError),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelWritingError),
}
impl_from_io_error!(L2EvpnIpv6PrefixRouteWritingError);

impl WritablePdu<L2EvpnIpv6PrefixRouteWritingError> for L2EvpnIpv6PrefixRoute {
    // 1-octet prefix len + 2 * 16 prefix & gateway + 3 MPLS Label
    const BASE_LENGTH: usize = 36;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + self.rd().len() + self.segment_id().len() + self.tag().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), L2EvpnIpv6PrefixRouteWritingError> {
        self.rd().write(writer)?;
        self.segment_id().write(writer)?;
        self.tag().write(writer)?;
        writer.write_all(&[self.prefix().prefix_len()])?;
        writer.write_all(&self.prefix().network().octets())?;
        writer.write_all(&self.gateway().octets())?;
        self.label().write(writer)?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum L2EvpnIpPrefixRouteWritingError {
    #[error("in L2 EVPN IPv4 prefix route: {0}")]
    L2EvpnIpv4PrefixRouteError(#[from] L2EvpnIpv4PrefixRouteWritingError),

    #[error("in L2 EVPN IPv6 prefix route: {0}")]
    L2EvpnIpv6PrefixRouteError(#[from] L2EvpnIpv6PrefixRouteWritingError),
}

impl WritablePdu<L2EvpnIpPrefixRouteWritingError> for L2EvpnIpPrefixRoute {
    const BASE_LENGTH: usize = 0;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + match self {
                Self::V4(value) => value.len(),
                Self::V6(value) => value.len(),
            }
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), L2EvpnIpPrefixRouteWritingError> {
        match self {
            Self::V4(value) => value.write(writer)?,
            Self::V6(value) => value.write(writer)?,
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum RouteTargetMembershipAddressWritingError {
    #[error("IO error while writing route target membership address: {0}")]
    StdIOError(Box<str>),

    #[error("in route target membership: {0}")]
    RouteTargetMembershipWritingError(#[from] RouteTargetMembershipWritingError),
}
impl_from_io_error!(RouteTargetMembershipAddressWritingError);

impl WritablePdu<RouteTargetMembershipAddressWritingError> for RouteTargetMembershipAddress {
    // 1-octet prefix len
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.path_id().map_or(0, |_| 4)
            + self.membership().map_or(0, |x| x.len())
    }

    fn write<T: Write>(
        &self,
        writer: &mut T,
    ) -> Result<(), RouteTargetMembershipAddressWritingError> {
        if let Some(path_id) = self.path_id() {
            writer.write_all(&path_id.to_be_bytes())?;
        }
        if let Some(membership) = self.membership() {
            let prefix_len = membership.len() * 8;
            writer.write_all(&[prefix_len as u8])?;
            membership.write(writer)?;
        } else {
            // Default route with zero prefix length
            writer.write_all(&[0])?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum RouteTargetMembershipWritingError {
    #[error("IO error while writing route target membership: {0}")]
    StdIOError(Box<str>),
}
impl_from_io_error!(RouteTargetMembershipWritingError);

impl WritablePdu<RouteTargetMembershipWritingError> for RouteTargetMembership {
    // 4-octet origin AS
    const BASE_LENGTH: usize = 4;

    fn len(&self) -> usize {
        Self::BASE_LENGTH + self.route_target().len()
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), RouteTargetMembershipWritingError> {
        writer.write_all(&self.origin_as().to_be_bytes())?;
        writer.write_all(self.route_target())?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv4NlriMplsLabelsAddressWritingError {
    #[error("IO error while writing IPv4 NLRI MPLS labels address: {0}")]
    StdIOError(Box<str>),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelWritingError),

    /// prefix length is exceeding 255 limit
    #[error("prefix length {0} bits (label stack + prefix) exceeds the 255 bit maximum")]
    InvalidPrefixLength(usize),
}
impl_from_io_error!(Ipv4NlriMplsLabelsAddressWritingError);

impl WritablePdu<Ipv4NlriMplsLabelsAddressWritingError> for Ipv4NlriMplsLabelsAddress {
    // 1-octet len
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.labels().iter().map(|x| x.len()).sum::<usize>()
            + round_len(self.prefix().prefix_len()) as usize
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv4NlriMplsLabelsAddressWritingError> {
        let len = self.labels().len() * MPLS_LABEL_LEN_BITS as usize
            + self.prefix().prefix_len() as usize;
        if len > u8::MAX as usize {
            return Err(Ipv4NlriMplsLabelsAddressWritingError::InvalidPrefixLength(
                len,
            ));
        }
        writer.write_all(&[len as u8])?;
        for label in self.labels() {
            label.write(writer)?;
        }
        let prefix_len = round_len(self.prefix().prefix_len()) as usize;
        writer.write_all(&self.prefix().network().octets()[..prefix_len])?;
        Ok(())
    }
}

#[derive(thiserror::Error, Eq, PartialEq, Clone, Debug)]
pub enum Ipv6NlriMplsLabelsAddressWritingError {
    #[error("IO error while writing IPv6 NLRI MPLS labels address: {0}")]
    StdIOError(Box<str>),

    #[error("in MPLS label: {0}")]
    MplsLabelError(#[from] MplsLabelWritingError),

    /// prefix length is exceeding 255 limit
    #[error("prefix length {0} bits (label stack + prefix) exceeds the 255 bit maximum")]
    InvalidPrefixLength(usize),
}
impl_from_io_error!(Ipv6NlriMplsLabelsAddressWritingError);

impl WritablePdu<Ipv6NlriMplsLabelsAddressWritingError> for Ipv6NlriMplsLabelsAddress {
    // 1 octet prefix len
    const BASE_LENGTH: usize = 1;

    fn len(&self) -> usize {
        Self::BASE_LENGTH
            + self.labels().iter().map(|x| x.len()).sum::<usize>()
            + round_len(self.prefix().prefix_len()) as usize
    }

    fn write<T: Write>(&self, writer: &mut T) -> Result<(), Ipv6NlriMplsLabelsAddressWritingError> {
        let len = self.labels().len() * MPLS_LABEL_LEN_BITS as usize
            + self.prefix().prefix_len() as usize;
        if len > u8::MAX as usize {
            return Err(Ipv6NlriMplsLabelsAddressWritingError::InvalidPrefixLength(
                len,
            ));
        }
        writer.write_all(&[len as u8])?;
        for label in self.labels() {
            label.write(writer)?;
        }
        let prefix_len = round_len(self.prefix().prefix_len()) as usize;
        writer.write_all(&self.prefix().network().octets()[..prefix_len])?;
        Ok(())
    }
}
