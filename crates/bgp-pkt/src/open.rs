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

//! Representations for BGP Open message
use crate::capabilities::{AddPathAddressFamily, BgpCapability, MultipleLabel};
use crate::{Deserialize, Serialize};
use netgauze_iana::address_family::AddressType;
use std::collections::HashMap;
use std::net::Ipv4Addr;

pub const BGP_VERSION: u8 = 4;

/// BGP Open message
/// ```text
/// 0                   1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+
/// |    Version    |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |     My Autonomous System      |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |           Hold Time           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                         BGP Identifier                        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | Opt Parm Len  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// |             Optional Parameters (variable)                    |
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BgpOpenMessage {
    version: u8,
    my_as: u16,
    hold_time: u16,
    #[cfg_attr(feature = "fuzz", arbitrary(with = crate::arbitrary_ipv4))]
    bgp_id: Ipv4Addr,
    params: Box<[BgpOpenMessageParameter]>,
}

impl BgpOpenMessage {
    pub fn new(
        my_as: u16,
        hold_time: u16,
        bgp_id: Ipv4Addr,
        params: impl Into<Box<[BgpOpenMessageParameter]>>,
    ) -> BgpOpenMessage {
        BgpOpenMessage {
            version: BGP_VERSION,
            my_as,
            hold_time,
            bgp_id,
            params: params.into(),
        }
    }

    pub const fn version(&self) -> u8 {
        self.version
    }

    pub const fn my_as(&self) -> u16 {
        self.my_as
    }

    pub const fn hold_time(&self) -> u16 {
        self.hold_time
    }

    pub const fn bgp_id(&self) -> Ipv4Addr {
        self.bgp_id
    }

    pub const fn params(&self) -> &[BgpOpenMessageParameter] {
        &self.params
    }

    /// Read the ASN4 value
    pub fn my_asn4(&self) -> u32 {
        self.capabilities()
            .into_iter()
            .filter_map(|cap| {
                if let BgpCapability::FourOctetAs(asn4) = cap {
                    Some(asn4.asn4())
                } else {
                    None
                }
            })
            .collect::<Vec<u32>>()
            .pop()
            .unwrap_or(self.my_as as u32)
    }

    /// Shortcut to get a list of all the capabilities from all the parameters
    pub fn capabilities(&self) -> Vec<&BgpCapability> {
        self.params
            .iter()
            .flat_map(|x| match x {
                BgpOpenMessageParameter::Capabilities(capabilities_vec) => capabilities_vec,
            })
            .collect()
    }

    /// Address types with ADD-PATH, and whether the sender of this message is
    /// able to send and to receive multiple paths for them.
    ///
    /// See [RFC7911](https://datatracker.ietf.org/doc/html/rfc7911).
    pub fn add_path(&self) -> HashMap<AddressType, AddPathAddressFamily> {
        self.capabilities()
            .into_iter()
            .filter_map(|cap| match cap {
                BgpCapability::AddPath(add_path) => Some(add_path.address_families()),
                _ => None,
            })
            .flatten()
            .map(|family| (family.address_type(), family.clone()))
            .collect()
    }

    /// Number of labels per address type that the sender of this message can
    /// process in a received update, see [MultipleLabel::limits].
    ///
    /// [RFC8277](https://datatracker.ietf.org/doc/html/rfc8277): only the
    /// first copy of the Multiple Labels Capability is significant.
    pub fn multiple_labels(&self) -> HashMap<AddressType, u8> {
        self.capabilities()
            .into_iter()
            .find_map(|cap| match cap {
                BgpCapability::MultipleLabels(labels) => Some(MultipleLabel::limits(labels)),
                _ => None,
            })
            .unwrap_or_default()
    }
}

/// Optional Parameter included in [`BgpOpenMessage`].
///
/// ```text
/// 0                   1
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-...
/// |  Parm. Type   | Parm. Length  |  Parameter Value (variable)
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-...
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum BgpOpenMessageParameter {
    /// Capabilities Advertisement
    Capabilities(Box<[BgpCapability]>),
}

impl BgpOpenMessageParameter {
    /// Helper function to create an BgpOpenMessageParameter with list of
    /// capabilities
    pub fn new_capabilities(
        capabilities: impl Into<Box<[BgpCapability]>>,
    ) -> BgpOpenMessageParameter {
        Self::Capabilities(capabilities.into())
    }
}
