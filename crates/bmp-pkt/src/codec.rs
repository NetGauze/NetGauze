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

//! Codecs to decode and encode BMP Protocol messages from byte streams

use crate::iana::BmpVersion;
use crate::wire::deserializer::BmpMessageParsingError;
use crate::wire::serializer::BmpMessageWritingError;
use crate::{BmpMessage, BmpPeerType, PeerKey, v3, v4};
use bytes::{Buf, BufMut, BytesMut};
use netgauze_bgp_pkt::BgpMessage;
use netgauze_iana::address_family::AddressType;
use std::collections::HashMap;

use crate::wire::deserializer::{BmpParsingContext, loc_rib_add_path};
use netgauze_bgp_pkt::capabilities::AddPathAddressFamily;
use netgauze_parse_utils::WritablePdu;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::traits::ParseFromWithOneInput;
use serde::{Deserialize, Serialize};
use tokio_util::codec::{Decoder, Encoder};

/// Min length for a valid BMP Message: 1-octet version + 4-octet length
pub const BMP_MESSAGE_MIN_LENGTH: usize = 5;

#[derive(Debug, PartialEq, thiserror::Error, Serialize, Deserialize)]
pub enum BmpCodecDecoderError {
    #[error("IO error while reading BMP stream: {0}")]
    IoError(String),

    #[error("incomplete BMP message, awaiting more data{}",
            match .0 { Some(n) => format!(" ({n} more byte(s) needed)"), None => String::new() })]
    Incomplete(Option<usize>),

    #[error("{0}")]
    BmpMessageParsingError(BmpMessageParsingError),
}

impl From<std::io::Error> for BmpCodecDecoderError {
    fn from(error: std::io::Error) -> Self {
        Self::IoError(error.to_string())
    }
}

/// Encoder and Decoder for [`BmpMessage`]
#[derive(Debug, Default)]
pub struct BmpCodec {
    /// Helper to track in the decoder if we are inside a BMP message or not
    in_message: bool,
    ctx: BmpParsingContext,
}

/// Address types with ADD-PATH in the routes of one direction of a BGP session
///
/// [RFC 7911 Section 5](https://datatracker.ietf.org/doc/html/rfc7911#section-5):
/// a Path Identifier is used for an address type only if the sender of the
/// routes can send multiple paths, and the receiver can receive them.
fn negotiate_add_path(
    sender: &HashMap<AddressType, AddPathAddressFamily>,
    receiver: &HashMap<AddressType, AddPathAddressFamily>,
) -> HashMap<AddressType, bool> {
    sender
        .iter()
        .filter_map(|(address_type, sender)| {
            let receiver = receiver.get(address_type)?;
            Some((*address_type, sender.send() && receiver.receive()))
        })
        .collect()
}

impl BmpCodec {
    pub fn update_parsing_ctx(&mut self, msg: &BmpMessage) {
        self.ctx.update(msg)
    }
}

impl BmpParsingContext {
    /// Update the parsing context based on information presented in the payload
    /// of BMP message. It updates BGP parsing flags such as: Add Path and
    /// Multi label MPLS capabilities
    pub fn update(&mut self, msg: &BmpMessage) {
        fn handle_peer_up(ctx: &mut BmpParsingContext, peer_up: &v3::PeerUpNotificationMessage) {
            let (sent_open, received_open) =
                match (peer_up.sent_message(), peer_up.received_message()) {
                    (BgpMessage::Open(sent_open), BgpMessage::Open(received_open)) => {
                        (sent_open, received_open)
                    }
                    _ => return,
                };

            // The O flag of the Peer Up is ignored: it applies to the session,
            // whether routes are from the Adj-RIB-In or the Adj-RIB-Out is only
            // known from the messages carrying them, see
            // [RFC 8671 Section 6](https://datatracker.ietf.org/doc/html/rfc8671#section-6).
            let sent_add_path = sent_open.add_path();
            let received_add_path = received_open.add_path();

            // [RFC 8277 Section 2.1](https://datatracker.ietf.org/doc/html/rfc8277#section-2.1):
            // multiple labels can be used for an address type only if both OPEN
            // messages have it. The counts can differ: each is what its sender
            // can process. They aren't enforced here, since the routes are only
            // observed: a router exceeding the count is reported as is instead
            // of losing the message.
            let received_multiple_labels = received_open.multiple_labels();
            let multiple_labels: HashMap<AddressType, u8> = sent_open
                .multiple_labels()
                .into_keys()
                .filter(|address_type| received_multiple_labels.contains_key(address_type))
                .map(|address_type| (address_type, u8::MAX))
                .collect();

            let peer_header = peer_up.peer_header();
            let peer_key = PeerKey::from_peer_header(peer_header);
            // According to [RFC 9069 Section 6.1.1](https://datatracker.ietf.org/doc/html/rfc9069#name-multiple-loc-rib-peers)
            // In some implementations, it might be required to have more than
            // one emulated peer for Loc-RIB to convey different
            // address families for the same Loc-RIB. In this case,
            // the peer distinguisher and BGP ID should be the same
            // since they represent the same Loc-RIB instance. Each
            // emulated peer instance MUST send a Peer Up with
            // the OPEN message indicating the address family capabilities.
            // A BMP receiver MUST process these capabilities to know which peer
            // belongs to which address family.
            if matches!(peer_key.peer_type(), BmpPeerType::LocRibInstancePeer { .. }) {
                // The open message is duplicated, and there's only one
                // direction
                let bgp_ctx = ctx.entry(peer_key).or_default().adj_rib_in_mut();
                bgp_ctx
                    .add_path_mut()
                    .extend(loc_rib_add_path(sent_add_path.values()));
                bgp_ctx.multiple_labels_mut().extend(multiple_labels);
                return;
            }

            // The peer is known by the BGP ID in the header, and the one it
            // sent
            let received_peer_key = PeerKey::new(
                peer_header.address(),
                peer_header.peer_type(),
                peer_header.rd(),
                peer_header.peer_as(),
                received_open.bgp_id(),
            );
            let add_path_in = negotiate_add_path(&received_add_path, &sent_add_path);
            let add_path_out = negotiate_add_path(&sent_add_path, &received_add_path);
            for key in [peer_key, received_peer_key] {
                let peer_ctx = ctx.entry(key).or_default();
                let adj_rib_in = peer_ctx.adj_rib_in_mut();
                adj_rib_in.add_path_mut().clone_from(&add_path_in);
                adj_rib_in
                    .multiple_labels_mut()
                    .clone_from(&multiple_labels);
                let adj_rib_out = peer_ctx.adj_rib_out_mut();
                adj_rib_out.add_path_mut().clone_from(&add_path_out);
                adj_rib_out
                    .multiple_labels_mut()
                    .clone_from(&multiple_labels);
            }
        }

        match msg {
            BmpMessage::V3(value) => match value {
                v3::BmpMessageValue::PeerDownNotification(peer_down) => {
                    let peer_key = PeerKey::from_peer_header(peer_down.peer_header());
                    self.remove(&peer_key);
                }
                v3::BmpMessageValue::Termination(_) => {
                    self.clear();
                }
                v3::BmpMessageValue::PeerUpNotification(peer_up) => {
                    handle_peer_up(self, peer_up);
                }
                _ => {}
            },
            BmpMessage::V4(value) => match value {
                v4::BmpMessageValue::PeerDownNotification(notif) => {
                    let peer_key = PeerKey::from_peer_header(notif.peer_header());
                    self.remove(&peer_key);
                }
                v4::BmpMessageValue::PeerUpNotification(peer_up) => handle_peer_up(self, peer_up),
                v4::BmpMessageValue::Termination(_) => {
                    self.clear();
                }
                _ => {}
            },
        }
    }
}

impl Encoder<BmpMessage> for BmpCodec {
    type Error = BmpMessageWritingError;

    fn encode(&mut self, bmp_msg: BmpMessage, dst: &mut BytesMut) -> Result<(), Self::Error> {
        dst.reserve(bmp_msg.len());
        let mut writer = dst.writer();
        bmp_msg.write(&mut writer)?;
        Ok(())
    }
}

impl Decoder for BmpCodec {
    type Item = BmpMessage;
    type Error = BmpCodecDecoderError;

    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if self.in_message || buf.len() >= BMP_MESSAGE_MIN_LENGTH {
            let version: u8 = buf[0];
            // Fail early if the version is invalid
            if BmpVersion::try_from(version).is_err() {
                buf.advance(1);
                return Err(BmpCodecDecoderError::BmpMessageParsingError(
                    BmpMessageParsingError::UndefinedBmpVersion {
                        offset: 0,
                        value: version,
                    },
                ));
            }
            // Read the length, starting form after the version
            let length = u32::from_be_bytes(
                buf[1..BMP_MESSAGE_MIN_LENGTH]
                    .try_into()
                    .expect("the 4-octet length field spans buf[1..BMP_MESSAGE_MIN_LENGTH]"),
            ) as usize;
            // BMP has no synchronization marker (RFC 7854 §4.1). If the length
            // is too small to even cover the common header, advance past the
            // header so we resync on the next bytes rather than getting stuck
            // re-reading the same bad header.
            if length < BMP_MESSAGE_MIN_LENGTH {
                self.in_message = false;
                buf.advance(BMP_MESSAGE_MIN_LENGTH);
                return Err(BmpCodecDecoderError::BmpMessageParsingError(
                    BmpMessageParsingError::InvalidBmpLength {
                        offset: 1,
                        length: length as u32,
                    },
                ));
            }
            if buf.len() < length {
                // We still didn't read all the bytes for the message yet
                self.in_message = true;
                Ok(None)
            } else {
                self.in_message = false;
                let frame = buf.split_to(length);
                // SliceReader receives the full BMP message: version + length +
                // payload.
                let mut reader = SliceReader::new(&frame[..]);
                let msg = match BmpMessage::parse(&mut reader, &mut self.ctx) {
                    Ok(msg) => {
                        self.update_parsing_ctx(&msg);
                        msg
                    }
                    Err(error) => {
                        // `split_to(length)` already advanced `buf` past this
                        // frame, so we don't need an extra advance here.
                        let err = BmpCodecDecoderError::BmpMessageParsingError(error);
                        return Err(err);
                    }
                };
                Ok(Some(msg))
            }
        } else {
            // We don't have enough data yet to start processing
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v3::{InitiationInformation, PeerDownNotificationReason, TerminationInformation};
    use crate::*;
    use chrono::TimeZone;
    use netgauze_bgp_pkt::capabilities::{
        BgpCapability, ExtendedNextHopEncoding, ExtendedNextHopEncodingCapability,
        FourOctetAsCapability, MultiProtocolExtensionsCapability,
    };
    use netgauze_bgp_pkt::open::{BgpOpenMessage, BgpOpenMessageParameter};
    use netgauze_iana::address_family::{AddressFamily, AddressType};
    use std::collections::HashMap;
    use std::net::Ipv6Addr;
    use std::str::FromStr;

    /// Build a valid 14-byte BMP v3 Termination message carrying the string
    /// "test" — used as a known-good marker for resync tests.
    fn good_termination_wire() -> ([u8; 14], BmpMessage) {
        let wire = [3, 0, 0, 0, 14, 5, 0, 0, 0, 4, b't', b'e', b's', b't'];
        let msg = BmpMessage::V3(v3::BmpMessageValue::Termination(
            v3::TerminationMessage::new(vec![TerminationInformation::String("test".into())]),
        ));
        (wire, msg)
    }

    /// Length values 0..BMP_MESSAGE_MIN_LENGTH are all invalid because they
    /// can't even hold the common header. Each should produce
    /// `InvalidBmpLength` and advance the buffer by BMP_MESSAGE_MIN_LENGTH so
    /// the codec doesn't get stuck on the bad header.
    #[test]
    fn test_invalid_length_below_min() {
        for bad_length in 0u32..BMP_MESSAGE_MIN_LENGTH as u32 {
            let mut codec = BmpCodec::default();
            let mut buf = BytesMut::new();
            // Common header with a deliberately too-small length, plus one
            // extra trailing byte so we can verify the advance amount.
            buf.extend_from_slice(&[3u8]);
            buf.extend_from_slice(&bad_length.to_be_bytes());
            buf.extend_from_slice(&[0xAAu8]);
            assert_eq!(buf.len(), BMP_MESSAGE_MIN_LENGTH + 1);

            let result = codec.decode(&mut buf);
            assert_eq!(
                result,
                Err(BmpCodecDecoderError::BmpMessageParsingError(
                    BmpMessageParsingError::InvalidBmpLength {
                        offset: 1,
                        length: bad_length,
                    },
                )),
                "unexpected result for length={bad_length}",
            );
            // We should have advanced past the whole bad header (5 bytes),
            // leaving the single trailing sentinel byte.
            assert_eq!(
                &buf[..],
                &[0xAAu8],
                "buffer not properly advanced for length={bad_length}",
            );
        }
    }

    /// After hitting an invalid length, the codec must resync so a subsequent
    /// well-formed message in the same buffer parses correctly.
    #[test]
    fn test_invalid_length_resync_to_next_good_message() {
        let (good_wire, good_msg) = good_termination_wire();
        let bad_wire = [0x03u8, 0x00, 0x00, 0x00, 0x01]; // version=3, length=1
        let mut codec = BmpCodec::default();
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&bad_wire);
        buf.extend_from_slice(&good_wire);

        // First decode reports the bad length and advances past the bad header.
        assert_eq!(
            codec.decode(&mut buf),
            Err(BmpCodecDecoderError::BmpMessageParsingError(
                BmpMessageParsingError::InvalidBmpLength {
                    offset: 1,
                    length: 1,
                },
            )),
        );
        // Second decode picks up the good message that immediately followed.
        assert_eq!(codec.decode(&mut buf), Ok(Some(good_msg)));
        assert!(buf.is_empty(), "buffer should be fully consumed");
    }

    /// A header with `length == BMP_MESSAGE_MIN_LENGTH` (5) has no room for
    /// the message-type byte or any payload. The codec must hand the full
    /// 5-byte frame to the deserializer (so its own checks can run) and not
    /// panic.
    #[test]
    fn test_length_equal_to_min_is_handed_to_parser() {
        let mut codec = BmpCodec::default();
        let mut buf = BytesMut::from(&[0x03u8, 0x00, 0x00, 0x00, 0x05][..]);
        let result = codec.decode(&mut buf);
        // The codec doesn't reject length == MIN itself (it's >= the header
        // size); the deserializer is what fails when it tries to read the
        // message-type byte from an empty payload.
        assert!(result.is_err(), "expected parser error, got {result:?}");
        // The full 5-byte frame should have been split off the buffer.
        assert!(buf.is_empty(), "frame should have been split off");
    }

    /// If `length` is valid but the buffer doesn't yet have all the bytes,
    /// decode must return `Ok(None)` so the caller knows to read more, and
    /// must mark itself as in-message so the next call retries even if the
    /// buffer is shorter than BMP_MESSAGE_MIN_LENGTH at entry.
    #[test]
    fn test_partial_message_waits_for_more_data() {
        let (good_wire, good_msg) = good_termination_wire();
        let mut codec = BmpCodec::default();
        let mut buf = BytesMut::new();
        // Feed only the first 10 bytes of a 14-byte message.
        buf.extend_from_slice(&good_wire[..10]);

        assert_eq!(codec.decode(&mut buf), Ok(None));
        // Buffer is preserved untouched while we wait for more data.
        assert_eq!(&buf[..], &good_wire[..10]);

        // Deliver the remaining 4 bytes; the next decode should yield the
        // message.
        buf.extend_from_slice(&good_wire[10..]);
        assert_eq!(codec.decode(&mut buf), Ok(Some(good_msg)));
        assert!(buf.is_empty());
    }

    /// A length value larger than what the BMP spec can ever produce
    /// (e.g. `u32::MAX`) is structurally legal in the header but the codec
    /// must not allocate or split anything until enough bytes arrive — it
    /// just keeps waiting.
    #[test]
    fn test_extreme_length_does_not_split_prematurely() {
        let mut codec = BmpCodec::default();
        let mut buf = BytesMut::new();
        // version=3, length=u32::MAX, plus a couple of payload bytes.
        buf.extend_from_slice(&[0x03u8, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01]);
        let before_len = buf.len();
        assert_eq!(codec.decode(&mut buf), Ok(None));
        assert_eq!(
            buf.len(),
            before_len,
            "decode must not consume bytes while waiting for the rest of the message",
        );
    }

    #[test]
    fn test_codec() -> Result<(), BmpMessageWritingError> {
        let msg = BmpMessage::V3(v3::BmpMessageValue::Initiation(v3::InitiationMessage::new(
            vec![
                InitiationInformation::SystemDescription("test11".into()),
                InitiationInformation::SystemName("PE2".into()),
            ],
        )));
        let mut code = BmpCodec::default();
        let mut buf = BytesMut::with_capacity(msg.len());
        let mut empty_buf = BytesMut::with_capacity(msg.len());
        let mut error_buf = BytesMut::from(&[0xffu8, 0x00u8, 0x00u8, 0x00u8, 0x01u8, 0xffu8][..]);

        code.encode(msg.clone(), &mut buf)?;
        let decode = code.decode(&mut buf);
        let decode_empty = code.decode(&mut empty_buf);
        let decode_error = code.decode(&mut error_buf);

        assert!(decode.is_ok());
        assert_eq!(decode.unwrap(), Some(msg));
        assert!(decode_empty.is_ok());
        assert_eq!(decode_empty.unwrap(), None);
        assert!(decode_error.is_err());
        Ok(())
    }

    #[test]
    fn test_peer_key_add_remove() -> Result<(), BmpMessageWritingError> {
        let peer_header = PeerHeader::new(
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
        );

        let peer_up = BmpMessage::V3(v3::BmpMessageValue::PeerUpNotification(
            v3::PeerUpNotificationMessage::build(
                peer_header.clone(),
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
                                MultiProtocolExtensionsCapability::new(
                                    AddressType::Ipv4MplsLabeledVpn,
                                ),
                            ),
                        ])),
                        BgpOpenMessageParameter::Capabilities(Box::new([
                            BgpCapability::FourOctetAs(FourOctetAsCapability::new(64512)),
                        ])),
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
                                MultiProtocolExtensionsCapability::new(
                                    AddressType::Ipv4MplsLabeledVpn,
                                ),
                            ),
                        ])),
                        BgpOpenMessageParameter::Capabilities(Box::new([
                            BgpCapability::FourOctetAs(FourOctetAsCapability::new(64512)),
                        ])),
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
                    ]
                    .into_boxed_slice(),
                )),
                vec![],
            )
            .unwrap(),
        ));

        let peer_down = BmpMessage::V3(v3::BmpMessageValue::PeerDownNotification(
            v3::PeerDownNotificationMessage::build(
                peer_header.clone(),
                PeerDownNotificationReason::LocalSystemClosedFsmEventFollows(2),
            )
            .unwrap(),
        ));

        let terminate = BmpMessage::V3(v3::BmpMessageValue::Termination(
            v3::TerminationMessage::new(vec![TerminationInformation::String("test".into())]),
        ));

        let mut codec = BmpCodec::default();
        let peer_key = PeerKey::from_peer_header(&peer_header);
        // Check initially empty
        assert!(!codec.ctx.contains_key(&peer_key));

        // Check peer registered correctly
        codec.update_parsing_ctx(&peer_up);
        assert!(codec.ctx.contains_key(&peer_key));

        // Check peer removed after a Peer Down Message
        codec.update_parsing_ctx(&peer_down);
        assert!(!codec.ctx.contains_key(&peer_key));

        // Register again
        codec.update_parsing_ctx(&peer_up);
        assert!(codec.ctx.contains_key(&peer_key));

        // Check peer removed after a terminate message
        codec.update_parsing_ctx(&terminate);
        assert!(!codec.ctx.contains_key(&peer_key));
        Ok(())
    }

    #[test]
    fn test_multiple_peer_up_for_loc_rib() {
        // announces add path for IPv4
        let up1_wire = vec![
            0x04, 0x00, 0x00, 0x00, 0xa6, 0x03, 0x03, 0x80, 0x00, 0x02, 0xfb, 0xf0, 0x00, 0x30,
            0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xfb, 0xf0, 0x00, 0x30, 0xcb, 0x00, 0x71, 0x30, 0x68, 0x9a,
            0xf6, 0x17, 0x00, 0x07, 0xf7, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x31, 0x01, 0x04, 0x5b, 0xa0, 0x00, 0xb4, 0xcb, 0x00, 0x71, 0x30, 0x14, 0x02,
            0x12, 0x41, 0x04, 0xfb, 0xf0, 0x00, 0x30, 0x01, 0x04, 0x00, 0x01, 0x00, 0x01, 0x45,
            0x04, 0x00, 0x01, 0x01, 0x03, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x31, 0x01, 0x04, 0x5b, 0xa0, 0x00,
            0xb4, 0xcb, 0x00, 0x71, 0x30, 0x14, 0x02, 0x12, 0x41, 0x04, 0xfb, 0xf0, 0x00, 0x30,
            0x01, 0x04, 0x00, 0x01, 0x00, 0x01, 0x45, 0x04, 0x00, 0x01, 0x01, 0x03,
        ];

        // announces add path for IPv6
        let up2_wire = vec![
            0x04, 0x00, 0x00, 0x00, 0xa6, 0x03, 0x03, 0x80, 0x00, 0x02, 0xfb, 0xf0, 0x00, 0x30,
            0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xfb, 0xf0, 0x00, 0x30, 0xcb, 0x00, 0x71, 0x30, 0x68, 0x9a,
            0xf6, 0x17, 0x00, 0x07, 0xf7, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x31, 0x01, 0x04, 0x5b, 0xa0, 0x00, 0xb4, 0xcb, 0x00, 0x71, 0x30, 0x14, 0x02,
            0x12, 0x41, 0x04, 0xfb, 0xf0, 0x00, 0x30, 0x01, 0x04, 0x00, 0x02, 0x00, 0x01, 0x45,
            0x04, 0x00, 0x02, 0x01, 0x03, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x31, 0x01, 0x04, 0x5b, 0xa0, 0x00,
            0xb4, 0xcb, 0x00, 0x71, 0x30, 0x14, 0x02, 0x12, 0x41, 0x04, 0xfb, 0xf0, 0x00, 0x30,
            0x01, 0x04, 0x00, 0x02, 0x00, 0x01, 0x45, 0x04, 0x00, 0x02, 0x01, 0x03,
        ];

        let peer_key = PeerKey::new(
            None,
            BmpPeerType::LocRibInstancePeer { filtered: true },
            Some(RouteDistinguisher::As4Administrator {
                asn4: 4226809904,
                number: 23,
            }),
            4226809904,
            Ipv4Addr::new(203, 0, 113, 48),
        );
        let mut codec = BmpCodec::default();
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&up1_wire);
        buf.extend_from_slice(&up2_wire);

        // check after each decoded BGP open the ADD Path ctx is including the
        // new address family
        let _ = codec
            .decode(&mut buf)
            .expect("decode up1_wire failed")
            .expect("no message decoded from up1");
        // Only IPv4 add path is added to the BGP decoding context for the first
        // peer up message
        let add_path1 = codec
            .ctx
            .get_peer(&peer_key)
            .expect("peer lookup failed")
            .adj_rib_in()
            .add_path();
        assert_eq!(
            add_path1,
            &HashMap::from([(AddressType::Ipv4Unicast, true)])
        );
        let _ = codec
            .decode(&mut buf)
            .expect("decode up1_wire failed")
            .expect("no message decoded from up2");
        // IPv6 add path is added to the BGP decoding context without deleting
        // the add path for IPv4
        let add_path2 = codec
            .ctx
            .get_peer(&peer_key)
            .expect("peer lookup failed")
            .adj_rib_in()
            .add_path();
        assert_eq!(
            add_path2,
            &HashMap::from([
                (AddressType::Ipv4Unicast, true),
                (AddressType::Ipv6Unicast, true)
            ])
        );
    }
}

#[cfg(test)]
mod add_path_negotiation_tests {
    use super::*;
    use crate::PeerHeader;
    use ipnet::Ipv4Net;
    use netgauze_bgp_pkt::capabilities::{
        AddPathAddressFamily, AddPathCapability, BgpCapability, FourOctetAsCapability,
        MultipleLabel,
    };
    use netgauze_bgp_pkt::nlri::{
        Ipv4NlriMplsLabelsAddress, Ipv4Unicast, Ipv4UnicastAddress, MplsLabel,
    };
    use netgauze_bgp_pkt::open::{BgpOpenMessage, BgpOpenMessageParameter};
    use netgauze_bgp_pkt::path_attribute::{AsPath, MpReach, PathAttribute, PathAttributeValue};
    use netgauze_bgp_pkt::update::BgpUpdateMessage;
    use netgauze_iana::address_family::AddressType;
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;

    /// Reports what the parsing context concludes for the routes in one
    /// direction after a Peer Up. Its O flag must not matter.
    fn negotiated(
        local: (bool, bool),
        remote: (bool, bool),
        adj_rib_out: bool,
        to_msg: impl Fn(v3::PeerUpNotificationMessage) -> BmpMessage,
    ) -> bool {
        let results = [false, true].map(|peer_up_flag| {
            let (peer_up, key) = build_peer_up(local, remote, peer_up_flag);
            let mut ctx = BmpParsingContext::default();
            ctx.update(&to_msg(peer_up));
            ctx.get_peer(&key)
                .and_then(|c| {
                    let bgp_ctx = if adj_rib_out {
                        c.adj_rib_out()
                    } else {
                        c.adj_rib_in()
                    };
                    bgp_ctx.add_path().get(&AddressType::Ipv4Unicast).copied()
                })
                .unwrap_or(false)
        });
        assert_eq!(results[0], results[1], "the O flag of the Peer Up was used");
        results[0]
    }

    /// Reports what the parsing context concludes for a v4 Peer Up.
    fn negotiated_add_path_v4(
        local: (bool, bool),
        remote: (bool, bool),
        adj_rib_out: bool,
    ) -> bool {
        negotiated(local, remote, adj_rib_out, |peer_up| {
            BmpMessage::V4(v4::BmpMessageValue::PeerUpNotification(peer_up))
        })
    }

    /// Reports what the parsing context concludes for a v3 Peer Up.
    fn negotiated_add_path(local: (bool, bool), remote: (bool, bool), adj_rib_out: bool) -> bool {
        negotiated(local, remote, adj_rib_out, |peer_up| {
            BmpMessage::V3(v3::BmpMessageValue::PeerUpNotification(peer_up))
        })
    }

    /// Builds a Peer Up where both OPENs advertise ADD-PATH with the given
    /// send/receive flags.
    fn build_peer_up(
        local: (bool, bool),
        remote: (bool, bool),
        adj_rib_out: bool,
    ) -> (v3::PeerUpNotificationMessage, PeerKey) {
        let add_path = |(send, receive): (bool, bool)| {
            BgpCapability::AddPath(AddPathCapability::new(vec![AddPathAddressFamily::new(
                AddressType::Ipv4Unicast,
                send,
                receive,
            )]))
        };
        build_peer_up_with_caps(add_path(local), add_path(remote), adj_rib_out)
    }

    /// Builds a Peer Up where each OPEN advertises the given capability.
    fn build_peer_up_with_caps(
        local: BgpCapability,
        remote: BgpCapability,
        adj_rib_out: bool,
    ) -> (v3::PeerUpNotificationMessage, PeerKey) {
        let mk = |asn: u32, id: Ipv4Addr, capability: BgpCapability| {
            BgpOpenMessage::new(
                asn as u16,
                180,
                id,
                vec![BgpOpenMessageParameter::Capabilities(Box::new([
                    capability,
                ]))],
            )
        };
        let peer_header = PeerHeader::new(
            BmpPeerType::GlobalInstancePeer {
                ipv6: false,
                post_policy: false,
                asn2: false,
                adj_rib_out,
            },
            None,
            Some(IpAddr::V4(Ipv4Addr::new(172, 20, 0, 12))),
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            None,
        );
        let peer_up = v3::PeerUpNotificationMessage::build(
            peer_header,
            Some(IpAddr::V4(Ipv4Addr::new(172, 20, 0, 11))),
            Some(179),
            Some(51652),
            BgpMessage::Open(mk(65001, Ipv4Addr::new(1, 1, 1, 1), local)),
            BgpMessage::Open(mk(65002, Ipv4Addr::new(2, 2, 2, 2), remote)),
            vec![],
        )
        .expect("valid peer up");

        let key = PeerKey::from_peer_header(peer_up.peer_header());
        (peer_up, key)
    }

    /// v4 Peer Up messages share `handle_peer_up` with v3, so the directional
    /// negotiation must hold for them too.
    #[test]
    fn v4_peer_up_uses_the_same_directional_negotiation() {
        assert!(
            !negotiated_add_path_v4((false, true), (false, true), false),
            "ADD-PATH must be off for a v4 peer that advertised send=false"
        );
        assert!(
            negotiated_add_path_v4((false, true), (true, false), false),
            "ADD-PATH must be on when the v4 peer sends and we receive"
        );
    }

    /// Exactly the FRR case: both routers advertise "I can receive additional
    /// paths, I cannot send them". Neither side ever puts a Path Identifier on
    /// the wire, so the parser must NOT expect one.
    #[test]
    fn both_receive_only_means_add_path_is_not_in_use() {
        // adj-rib-in: the UPDATE came *from* the remote peer, which advertised
        // send=false, so there are no Path Identifiers to parse.
        assert!(
            !negotiated_add_path((false, true), (false, true), false),
            "ADD-PATH must be off for adj-rib-in when the remote peer cannot send"
        );
        // adj-rib-out: we send to the peer; we advertised send=false.
        assert!(
            !negotiated_add_path((false, true), (false, true), true),
            "ADD-PATH must be off for adj-rib-out when we cannot send"
        );
    }

    #[test]
    fn add_path_in_use_only_when_sender_can_send_and_receiver_can_receive() {
        // adj-rib-in: remote sends, we receive -> in use
        assert!(negotiated_add_path((false, true), (true, false), false));
        // adj-rib-in: remote sends but we did not ask to receive -> not in use
        assert!(!negotiated_add_path((false, false), (true, false), false));
        // adj-rib-out: we send, remote receives -> in use
        assert!(negotiated_add_path((true, false), (false, true), true));
        // adj-rib-out: we cannot send -> not in use
        assert!(!negotiated_add_path((false, true), (false, true), true));
    }

    fn multiple_labels(labels: &[(AddressType, u8)]) -> BgpCapability {
        BgpCapability::MultipleLabels(
            labels
                .iter()
                .map(|(address_type, count)| MultipleLabel::new(*address_type, *count))
                .collect(),
        )
    }

    /// Multiple labels are used for the address types in both OPENs, even if
    /// the counts are different.
    #[test]
    fn test_multiple_labels_negotiation() {
        let local = multiple_labels(&[
            (AddressType::Ipv4NlriMplsLabels, 3),
            (AddressType::Ipv4MplsLabeledVpn, 3),
            (AddressType::Ipv6NlriMplsLabels, 3),
        ]);
        let remote = multiple_labels(&[
            (AddressType::Ipv4NlriMplsLabels, 16),
            // MUST be ignored
            (AddressType::Ipv4MplsLabeledVpn, 1),
            (AddressType::Ipv6MplsLabeledVpn, 16),
        ]);
        let expected = HashMap::from([(AddressType::Ipv4NlriMplsLabels, u8::MAX)]);
        for adj_rib_out in [false, true] {
            let (peer_up, key) =
                build_peer_up_with_caps(local.clone(), remote.clone(), adj_rib_out);
            for msg in [
                BmpMessage::V3(v3::BmpMessageValue::PeerUpNotification(peer_up.clone())),
                BmpMessage::V4(v4::BmpMessageValue::PeerUpNotification(peer_up)),
            ] {
                let mut ctx = BmpParsingContext::default();
                ctx.update(&msg);
                assert_eq!(
                    ctx.get_peer(&key).map(|c| {
                        (
                            c.adj_rib_in().multiple_labels().clone(),
                            c.adj_rib_out().multiple_labels().clone(),
                        )
                    }),
                    Some((expected.clone(), expected.clone()))
                );
            }
        }
    }

    /// Routes are reported with all their labels, including when there are more
    /// than what the OPENs allow.
    #[test]
    fn test_route_monitoring_multiple_labels() -> Result<(), BmpMessageWritingError> {
        let (peer_up, _) = build_peer_up_with_caps(
            multiple_labels(&[(AddressType::Ipv4NlriMplsLabels, 2)]),
            multiple_labels(&[(AddressType::Ipv4NlriMplsLabels, 3)]),
            false,
        );
        let peer_header = peer_up.peer_header().clone();
        let peer_up = BmpMessage::V3(v3::BmpMessageValue::PeerUpNotification(peer_up));
        for count in 1..=4u8 {
            // the last label has the bottom of the stack bit
            let labels = (1..=count)
                .map(|i| MplsLabel::new([0, i, u8::from(i == count)]))
                .collect::<Vec<_>>();
            let nlri = Ipv4NlriMplsLabelsAddress::from(
                None,
                labels,
                Ipv4Net::from_str("10.0.0.0/8").unwrap(),
            )
            .unwrap();
            let as_path = PathAttribute::from(
                false,
                true,
                false,
                false,
                PathAttributeValue::AsPath(AsPath::as4_path_segments([])),
            )
            .unwrap();
            let mp_reach = PathAttribute::from(
                true,
                false,
                false,
                false,
                PathAttributeValue::MpReach(MpReach::Ipv4NlriMplsLabels {
                    next_hop: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)),
                    next_hop_local: None,
                    nlri: Box::new([nlri]),
                }),
            )
            .unwrap();
            let update = BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![as_path, mp_reach],
                vec![],
            ));
            let route_monitoring = BmpMessage::V3(v3::BmpMessageValue::RouteMonitoring(
                v3::RouteMonitoringMessage::build(peer_header.clone(), update).unwrap(),
            ));

            let mut codec = BmpCodec::default();
            let mut buf = BytesMut::new();
            codec.encode(peer_up.clone(), &mut buf)?;
            codec.encode(route_monitoring.clone(), &mut buf)?;
            assert_eq!(codec.decode(&mut buf), Ok(Some(peer_up.clone())));
            assert_eq!(
                codec.decode(&mut buf),
                Ok(Some(route_monitoring)),
                "{count} labels"
            );
        }
        Ok(())
    }

    /// Routes of both directions are sent for the same peer after one Peer Up,
    /// and only one of them has Path Identifiers.
    #[test]
    fn test_route_monitoring_add_path_direction() -> Result<(), BmpMessageWritingError> {
        const RECEIVE: (bool, bool) = (false, true);
        const SEND: (bool, bool) = (true, false);
        const BOTH: (bool, bool) = (true, true);
        // (local, remote, Path Identifier in Adj-RIB-In, in Adj-RIB-Out)
        for (local, remote, path_id_in, path_id_out) in [
            (RECEIVE, BOTH, Some(1), None),
            (SEND, BOTH, None, Some(1)),
            (BOTH, BOTH, Some(1), Some(1)),
        ] {
            let (peer_up, _) = build_peer_up(local, remote, false);
            let route_monitoring = |adj_rib_out, path_id| {
                let peer_header = PeerHeader::new(
                    BmpPeerType::GlobalInstancePeer {
                        ipv6: false,
                        post_policy: false,
                        asn2: false,
                        adj_rib_out,
                    },
                    None,
                    peer_up.peer_header().address(),
                    peer_up.peer_header().peer_as(),
                    peer_up.peer_header().bgp_id(),
                    None,
                );
                let withdrawn = Ipv4UnicastAddress::new(
                    path_id,
                    Ipv4Unicast::from_net(Ipv4Net::from_str("111.1.1.1/32").unwrap()).unwrap(),
                );
                let update =
                    BgpMessage::Update(BgpUpdateMessage::new(vec![withdrawn], vec![], vec![]));
                BmpMessage::V3(v3::BmpMessageValue::RouteMonitoring(
                    v3::RouteMonitoringMessage::build(peer_header, update).unwrap(),
                ))
            };
            let messages = [
                BmpMessage::V3(v3::BmpMessageValue::PeerUpNotification(peer_up.clone())),
                route_monitoring(false, path_id_in),
                route_monitoring(true, path_id_out),
                route_monitoring(false, path_id_in),
            ];
            let mut codec = BmpCodec::default();
            let mut buf = BytesMut::new();
            for msg in &messages {
                codec.encode(msg.clone(), &mut buf)?;
            }
            for msg in messages {
                assert_eq!(
                    codec.decode(&mut buf),
                    Ok(Some(msg)),
                    "local {local:?}, remote {remote:?}"
                );
            }
        }
        Ok(())
    }

    /// Peer Up and Route Monitoring of a Loc-RIB with the (send, receive) flags
    /// of ADD-PATH, which are in the Route Monitoring if `stateless` is set.
    fn loc_rib_messages(
        add_path: Option<(bool, bool)>,
        stateless: bool,
        path_id: Option<u32>,
    ) -> [BmpMessage; 2] {
        let capability = add_path.map(|(send, receive)| {
            BgpCapability::AddPath(AddPathCapability::new([AddPathAddressFamily::new(
                AddressType::Ipv4Unicast,
                send,
                receive,
            )]))
        });
        let peer_header = PeerHeader::new(
            BmpPeerType::LocRibInstancePeer { filtered: false },
            None,
            None,
            65001,
            Ipv4Addr::new(1, 1, 1, 1),
            None,
        );
        let mut capabilities = vec![BgpCapability::FourOctetAs(FourOctetAsCapability::new(
            65001,
        ))];
        if !stateless {
            capabilities.extend(capability.clone());
        }
        let open = BgpMessage::Open(BgpOpenMessage::new(
            65001,
            0,
            Ipv4Addr::new(1, 1, 1, 1),
            vec![BgpOpenMessageParameter::Capabilities(
                capabilities.into_boxed_slice(),
            )],
        ));
        let peer_up = v3::PeerUpNotificationMessage::build(
            peer_header.clone(),
            None,
            None,
            None,
            open.clone(),
            open,
            vec![],
        )
        .expect("valid peer up");
        let withdrawn = Ipv4UnicastAddress::new(
            path_id,
            Ipv4Unicast::from_net(Ipv4Net::from_str("10.1.0.0/24").unwrap()).unwrap(),
        );
        let update = BgpMessage::Update(BgpUpdateMessage::new(vec![withdrawn], vec![], vec![]));
        if stateless {
            let tlvs = capability
                .map(|capability| {
                    v4::RouteMonitoringTlv::build(
                        0,
                        v4::RouteMonitoringTlvValue::StatelessParsing(capability),
                    )
                    .unwrap()
                })
                .into_iter()
                .collect::<Vec<_>>();
            [
                BmpMessage::V4(v4::BmpMessageValue::PeerUpNotification(peer_up)),
                BmpMessage::V4(v4::BmpMessageValue::RouteMonitoring(
                    v4::RouteMonitoringMessage::build(peer_header, update, tlvs).unwrap(),
                )),
            ]
        } else {
            [
                BmpMessage::V3(v3::BmpMessageValue::PeerUpNotification(peer_up)),
                BmpMessage::V3(v3::BmpMessageValue::RouteMonitoring(
                    v3::RouteMonitoringMessage::build(peer_header, update).unwrap(),
                )),
            ]
        }
    }

    /// RFC 9069: the presence of the capability is enough for Loc-RIB, in the
    /// Peer Up or in the Route Monitoring message.
    #[test]
    fn test_loc_rib_add_path() -> Result<(), BmpMessageWritingError> {
        for stateless in [false, true] {
            for (add_path, path_id) in [
                (Some((true, false)), Some(1)),
                (Some((false, true)), Some(1)),
                (Some((true, true)), Some(1)),
                (None, None),
            ] {
                let messages = loc_rib_messages(add_path, stateless, path_id);
                let mut codec = BmpCodec::default();
                let mut buf = BytesMut::new();
                for msg in &messages {
                    codec.encode(msg.clone(), &mut buf)?;
                }
                for msg in messages {
                    assert_eq!(
                        codec.decode(&mut buf),
                        Ok(Some(msg)),
                        "{add_path:?}, stateless {stateless}"
                    );
                }
            }
        }
        Ok(())
    }
}
