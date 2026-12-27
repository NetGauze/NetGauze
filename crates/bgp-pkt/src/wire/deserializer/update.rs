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

//! Deserializer for BGP Update message

use crate::BgpUpdateMessage;
use crate::iana::PathAttributeType;
use crate::nlri::{Ipv4Unicast, Ipv4UnicastAddress};
use crate::notification::UpdateMessageError;
use crate::path_attribute::{PathAttribute, PathAttributeValue};
use crate::wire::deserializer::BgpParsingContext;
use crate::wire::deserializer::path_attribute::{
    EXTENDED_LENGTH_PATH_ATTRIBUTE_MASK, LOCAL_PREFERENCE_LEN, MULTI_EXIT_DISCRIMINATOR_LEN,
    NEXT_HOP_LEN, OriginParsingError, PathAttributeParsingError, check_label_stack_limit,
};
use ipnet::Ipv4Net;
use netgauze_iana::address_family::AddressType;
use netgauze_parse_utils::common::Ipv4PrefixParsingError;
use netgauze_parse_utils::error::ParseError;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::traits::{ParseFrom, ParseFromWithOneInput};
use serde::{Deserialize, Serialize};

/// BGP Update Message Parsing errors
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum BgpUpdateMessageParsingError {
    #[error("{0}")]
    Parse(#[from] ParseError),

    #[error("in path attribute: {0}")]
    PathAttributeError(#[from] PathAttributeParsingError),

    #[error("in IPv4 prefix: {0}")]
    Ipv4PrefixError(#[from] Ipv4PrefixParsingError),

    #[error("{network} is not a valid IPv4 unicast network in NLRI at byte offset {offset}")]
    InvalidIpv4UnicastNetwork { offset: usize, network: Ipv4Net },

    #[error("missing mandatory well-known attribute {attribute} at byte offset {offset}")]
    MissingWellKnownAttribute {
        offset: usize,
        attribute: PathAttributeType,
    },
}

/// Counts entries in a withdrawn-routes/NLRI buffer without materializing
/// them, mirroring [`Ipv4Net`]'s own prefix-length-to-byte-count logic, so
/// `parse_nlri` can size its `Vec::with_capacity` exactly instead of
/// guessing from a flat minimum-size heuristic.
///
/// Purely advisory: a malformed buffer stops the count early rather than
/// returning an error, so it never changes what error the real parsing
/// loop reports (or its type) — it only ever affects the capacity hint.
#[inline]
fn count_nlri(mut cur: SliceReader<'_>, add_path: bool) -> usize {
    let mut count = 0usize;
    loop {
        if cur.is_empty() {
            return count;
        }
        if add_path && cur.read_u32_be().is_err() {
            return count;
        }
        let Ok(prefix_len) = cur.read_u8() else {
            return count;
        };
        let prefix_size = if prefix_len >= u8::MAX - 7 {
            u8::MAX
        } else {
            prefix_len.div_ceil(8)
        };
        if cur.read_bytes(prefix_size.min(4) as usize).is_err() {
            return count;
        }
        count += 1;
    }
}

#[inline]
fn parse_nlri<'a>(
    cur: &mut SliceReader<'a>,
    add_path: bool,
    is_update: bool,
    ctx: &mut BgpParsingContext,
) -> Result<Box<[Ipv4UnicastAddress]>, BgpUpdateMessageParsingError> {
    let mut nlri_vec = Vec::with_capacity(count_nlri(*cur, add_path));
    while !cur.is_empty() {
        let path_id = if add_path {
            Some(cur.read_u32_be()?)
        } else {
            None
        };
        let offset = cur.offset();
        let ipv4_net = Ipv4Net::parse(cur)?;
        match Ipv4Unicast::from_net(ipv4_net) {
            Ok(unicast) => {
                let address = Ipv4UnicastAddress::new(path_id, unicast);
                nlri_vec.push(address);
            }
            Err(err) => {
                // RFC 4271: If a prefix in the NLRI field is semantically
                // incorrect (e.g., an unexpected multicast IP
                // address), an error SHOULD be logged locally, and the
                // prefix SHOULD be ignored.
                if is_update && ctx.fail_on_non_unicast_update_nlri {
                    ctx.parsing_errors.non_unicast_update_nlri.push(ipv4_net);
                }
                if !is_update && !ctx.fail_on_non_unicast_withdraw_nlri {
                    ctx.parsing_errors.non_unicast_withdraw_nlri.push(ipv4_net);
                } else if is_update && !ctx.fail_on_non_unicast_update_nlri {
                    ctx.parsing_errors.non_unicast_update_nlri.push(ipv4_net);
                } else {
                    return Err(BgpUpdateMessageParsingError::InvalidIpv4UnicastNetwork {
                        offset,
                        network: err.0,
                    });
                }
            }
        };
    }
    Ok(nlri_vec.into_boxed_slice())
}

/// Counts path attributes in a buffer without parsing their values,
/// mirroring [skip_path_attribute]'s header framing, so the real parsing
/// loop can size its `Vec::with_capacity` exactly instead of guessing from
/// a flat minimum-size heuristic.
///
/// Purely advisory: a malformed buffer stops the count early rather than
/// returning an error, so it never changes what error the real parsing
/// loop reports (or its type) — it only ever affects the capacity hint.
#[inline(always)]
fn count_path_attributes(mut cur: SliceReader<'_>) -> usize {
    let mut count = 0usize;
    loop {
        if cur.is_empty() {
            return count;
        }
        let Ok(attributes) = cur.read_u8() else {
            return count;
        };
        let Ok(_code) = cur.read_u8() else {
            return count;
        };
        let extended_length =
            attributes & EXTENDED_LENGTH_PATH_ATTRIBUTE_MASK == EXTENDED_LENGTH_PATH_ATTRIBUTE_MASK;
        let len = if extended_length {
            let Ok(len) = cur.read_u16_be() else {
                return count;
            };
            len as usize
        } else {
            let Ok(len) = cur.read_u8() else {
                return count;
            };
            len as usize
        };
        if cur.take_slice(len).is_err() {
            return count;
        }
        count += 1;
    }
}

/// Move the reader past one path attribute regardless of its value.
///
/// If the attribute claims to be longer than what is left in the buffer, then
/// its length cannot be right. NEXT_HOP, MULTI_EXIT_DISC, and LOCAL_PREF are
/// skipped by their well-known length instead, and the others cannot be
/// skipped.
#[inline]
fn skip_path_attribute(cur: &mut SliceReader<'_>) -> Result<(), ParseError> {
    let attributes = cur.read_u8()?;
    let code = cur.read_u8()?;
    let extended_length =
        attributes & EXTENDED_LENGTH_PATH_ATTRIBUTE_MASK == EXTENDED_LENGTH_PATH_ATTRIBUTE_MASK;
    let mut len = if extended_length {
        cur.read_u16_be()? as usize
    } else {
        cur.read_u8()? as usize
    };
    if len > cur.remaining() {
        len = match PathAttributeType::try_from(code) {
            Ok(PathAttributeType::NextHop) => NEXT_HOP_LEN as usize,
            Ok(PathAttributeType::MultiExitDiscriminator) => MULTI_EXIT_DISCRIMINATOR_LEN as usize,
            Ok(PathAttributeType::LocalPreference) => LOCAL_PREFERENCE_LEN as usize,
            _ => len,
        };
    }
    cur.take_slice(len)?;
    Ok(())
}

impl<'a> ParseFromWithOneInput<'a, &mut BgpParsingContext> for BgpUpdateMessage {
    type Error = BgpUpdateMessageParsingError;
    fn parse(cur: &mut SliceReader<'a>, ctx: &mut BgpParsingContext) -> Result<Self, Self::Error> {
        let add_path = ctx
            .add_path
            .get(&AddressType::Ipv4Unicast)
            .is_some_and(|x| *x);
        let len = cur.read_u16_be()?;
        let mut withdrawn_buf = cur.take_slice(len as usize)?;
        let withdrawn_routes = parse_nlri(&mut withdrawn_buf, add_path, false, ctx)?;
        let len = cur.read_u16_be()?;
        let mut path_attributes_buf = cur.take_slice(len as usize)?;
        let path_attributes_offset = path_attributes_buf.offset();
        let mut path_attributes = Vec::with_capacity(count_path_attributes(path_attributes_buf));
        let mut has_as_path = false;
        let mut has_mp_reach = false;
        while !path_attributes_buf.is_empty() {
            let mut next_buf = path_attributes_buf;
            match PathAttribute::parse(&mut next_buf, &mut *ctx) {
                Ok(element) => {
                    match element.value() {
                        PathAttributeValue::AsPath(_) => has_as_path = true,
                        PathAttributeValue::MpReach(mp_reach) => {
                            has_mp_reach = true;
                            if let Err(err) = check_label_stack_limit(
                                path_attributes_buf.offset(),
                                mp_reach,
                                &ctx.multiple_labels,
                            ) {
                                let err = PathAttributeParsingError::from(err);
                                if ctx.fail_on_malformed_path_attr {
                                    return Err(err.into());
                                }
                                // The attribute is kept for its prefixes,
                                // they're needed to treat them as withdrawn.
                                ctx.parsing_errors.path_attr_errors.push(err);
                            }
                        }
                        _ => {}
                    }
                    path_attributes.push(element);
                    path_attributes_buf = next_buf;
                }
                Err(err) => {
                    if ctx.fail_on_malformed_path_attr {
                        return Err(match err {
                            PathAttributeParsingError::Parse(err) => err.into(),
                            err => err.into(),
                        });
                    }
                    // The error could have been raised anywhere in the
                    // attribute, resume from the one after it.
                    let skipped = skip_path_attribute(&mut path_attributes_buf);
                    ctx.parsing_errors.path_attr_errors.push(err);
                    if let Err(err) = skipped {
                        // RFC 7606 Section 4: when an attribute exceeds the
                        // Total Attribute Length, "treat-as-withdraw" MUST be
                        // used whatever the attribute is, and the NLRI is
                        // still located by the Total Attribute Length.
                        ctx.parsing_errors.path_attr_errors.push(err.into());
                        break;
                    }
                }
            }
        }
        let nlri_vec = parse_nlri(cur, add_path, true, ctx)?;
        // RFC 4271 Section 4.3 & Section 5.1.2, RFC 4760 Section 3:
        // AS_PATH is a well-known mandatory attribute for every UPDATE message
        // that advertises reachable routes (via NLRI or MP_REACH_NLRI). Empty
        // UPDATEs (End-of-RIB) and withdrawal-only UPDATEs do not require
        // AS_PATH.
        if ctx.fail_on_malformed_path_attr && (!nlri_vec.is_empty() || has_mp_reach) && !has_as_path
        {
            return Err(BgpUpdateMessageParsingError::MissingWellKnownAttribute {
                offset: path_attributes_offset,
                attribute: PathAttributeType::AsPath,
            });
        }
        Ok(BgpUpdateMessage::new(
            withdrawn_routes,
            path_attributes.into_boxed_slice(),
            nlri_vec,
        ))
    }
}

impl From<BgpUpdateMessageParsingError> for UpdateMessageError {
    fn from(value: BgpUpdateMessageParsingError) -> Self {
        // For EoF errors we follow: RFC 4271 Error checking of an UPDATE
        // message begins by examining the path attributes. If the
        // Withdrawn Routes Length or Total Attribute Length is too
        // large (i.e., if Withdrawn Routes Length
        // + Total Attribute Length + 23 exceeds the message Length), then the
        // Error Subcode MUST be set to Malformed Attribute List.
        match value {
            BgpUpdateMessageParsingError::Parse(err) => match err {
                ParseError::UnexpectedEof { .. } => UpdateMessageError::MalformedAttributeList {
                    value: vec![].into(),
                },
                ParseError::InvalidPaddingLength { .. } => UpdateMessageError::Unspecific {
                    value: vec![].into(),
                },
            },
            BgpUpdateMessageParsingError::PathAttributeError(attr_err) => {
                // TODO need to be refined in accordance with RFC 7606
                match attr_err {
                    PathAttributeParsingError::Parse(_) => {
                        UpdateMessageError::MalformedAttributeList {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::OriginError(err) => match err {
                        OriginParsingError::Parse(_) => {
                            UpdateMessageError::InvalidOriginAttribute {
                                value: vec![].into(),
                            }
                        }
                        OriginParsingError::InvalidOriginLength { .. } => {
                            UpdateMessageError::InvalidOriginAttribute {
                                value: vec![].into(),
                            }
                        }
                        OriginParsingError::UndefinedOrigin { .. } => {
                            UpdateMessageError::InvalidOriginAttribute {
                                value: vec![].into(),
                            }
                        }
                    },
                    PathAttributeParsingError::AsPathError(_) => {
                        UpdateMessageError::MalformedAsPath {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::NextHopError(_) => {
                        UpdateMessageError::InvalidNextHopAttribute {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::MultiExitDiscriminatorError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::LocalPreferenceError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::AtomicAggregateError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::AggregatorError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::CommunitiesError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::ExtendedCommunitiesError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::ExtendedCommunitiesErrorIpv6(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::LargeCommunitiesError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::OriginatorError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::ClusterListError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::MpReachErrorError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::MpUnreachErrorError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::OnlyToCustomerError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::AigpError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::UnknownAttributeError(_) => {
                        UpdateMessageError::Unspecific {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::InvalidPathAttribute { .. } => {
                        UpdateMessageError::AttributeFlagsError {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::BgpLsError(_) => {
                        // TODO what to do here ?
                        UpdateMessageError::Unspecific {
                            value: vec![].into(),
                        }
                    }
                    PathAttributeParsingError::SegmentIdentifierParsingError(_) => {
                        UpdateMessageError::OptionalAttributeError {
                            value: vec![].into(),
                        }
                    }
                }
            }
            BgpUpdateMessageParsingError::Ipv4PrefixError(prefix_err) => {
                if matches!(prefix_err, Ipv4PrefixParsingError::Parse(_)) {
                    return UpdateMessageError::MalformedAttributeList {
                        value: vec![].into(),
                    };
                }
                UpdateMessageError::InvalidNetworkField {
                    value: vec![].into(),
                }
            }
            BgpUpdateMessageParsingError::InvalidIpv4UnicastNetwork { .. } => {
                // RFC 4271: If a prefix in the NLRI field is semantically
                // incorrect (e.g., an unexpected multicast IP
                // address), an error SHOULD be logged locally, and the
                // prefix SHOULD be ignored.
                // If parser is configured to be strict and this error
                // triggered, then report Unspecific error
                UpdateMessageError::Unspecific {
                    value: vec![].into(),
                }
            }
            BgpUpdateMessageParsingError::MissingWellKnownAttribute { attribute, .. } => {
                // RFC 4271 Section 6.3: The Data field MUST contain the
                // Attribute Type Code of the missing, well-known attribute.
                UpdateMessageError::MissingWellKnownAttribute {
                    value: Box::new([attribute as u8]),
                }
            }
        }
    }
}
