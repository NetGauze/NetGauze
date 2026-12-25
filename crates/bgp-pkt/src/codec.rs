// Copyright (C) 2023-present The NetGauze Authors.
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

use crate::BgpMessage;
use crate::capabilities::{AddPathAddressFamily, BgpCapability};
use crate::wire::deserializer::{
    BgpMessageParsingError, BgpParsingContext, BgpParsingIgnoredErrors,
};
use crate::wire::serializer::BgpMessageWritingError;
use bytes::{BufMut, BytesMut};
use netgauze_iana::address_family::AddressType;
use netgauze_parse_utils::WritablePdu;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::traits::ParseFromWithOneInput;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio_util::codec::{Decoder, Encoder};
use tracing::{Level, debug, enabled, trace};

pub trait BgpCodecInitializer<Peer> {
    fn new(peer: &Peer) -> Self;
}

#[derive(Debug, Clone, Default)]
pub struct BgpCodec {
    asn4_sent: Option<bool>,
    asn4_received: Option<bool>,
    /// Labels we announced we can receive, `None` until we send an open message
    multiple_labels_sent: Option<HashMap<AddressType, u8>>,
    /// Labels the peer announced it can receive, `None` until it sends an open
    /// message
    multiple_labels_received: Option<HashMap<AddressType, u8>>,
    /// ADD-PATH we announced, `None` until we send an open message
    add_path_sent: Option<HashMap<AddressType, AddPathAddressFamily>>,
    /// ADD-PATH the peer announced, `None` until it sends an open message
    add_path_received: Option<HashMap<AddressType, AddPathAddressFamily>>,
    ctx: BgpParsingContext,
}

impl BgpCodec {
    pub fn new(asn4: bool) -> Self {
        Self {
            asn4_sent: Some(asn4),
            asn4_received: Some(asn4),
            multiple_labels_sent: None,
            multiple_labels_received: None,
            add_path_sent: None,
            add_path_received: None,
            ctx: BgpParsingContext::new(
                true,
                HashMap::new(),
                HashMap::new(),
                false,
                false,
                false,
                false,
            ),
        }
    }

    pub fn new_from_ctx(asn4: bool, ctx: BgpParsingContext) -> Self {
        Self {
            asn4_sent: Some(asn4),
            asn4_received: Some(asn4),
            multiple_labels_sent: None,
            multiple_labels_received: None,
            add_path_sent: None,
            add_path_received: None,
            ctx,
        }
    }

    /// Set how many labels the peer can bind to a prefix from the open
    /// messages seen so far.
    ///
    /// [RFC8277](https://datatracker.ietf.org/doc/html/rfc8277): the peer can
    /// use multiple labels for an address type only if both open messages have
    /// it, and it's limited by the count that we sent. When the codec is used
    /// to observe only the messages of the peer, then what was sent to it is
    /// not known, and the peer is trusted to not exceed it.
    fn negotiate_multiple_labels(&mut self) {
        let Some(received) = &self.multiple_labels_received else {
            return;
        };
        *self.ctx.multiple_labels_mut() = match &self.multiple_labels_sent {
            Some(sent) => sent
                .iter()
                .filter(|(address_type, _)| received.contains_key(address_type))
                .map(|(address_type, count)| (*address_type, *count))
                .collect(),
            None => received
                .keys()
                .map(|address_type| (*address_type, u8::MAX))
                .collect(),
        };
    }

    /// Set the address types for which the peer includes a Path Identifier from
    /// the open messages seen so far.
    ///
    /// [RFC7911](https://datatracker.ietf.org/doc/html/rfc7911): the peer must
    /// be able to send multiple paths, and we must be able to receive them.
    /// When the codec is used to observe only the messages of the peer, then
    /// what was sent to it is not known, and the peer is assumed to send them
    /// if it's able to.
    fn negotiate_add_path(&mut self) {
        let Some(received) = &self.add_path_received else {
            return;
        };
        *self.ctx.add_path_mut() = received
            .iter()
            .map(|(address_type, peer)| {
                let can_receive = self.add_path_sent.as_ref().is_none_or(|sent| {
                    sent.get(address_type)
                        .is_some_and(AddPathAddressFamily::receive)
                });
                (*address_type, peer.send() && can_receive)
            })
            .collect();
    }
}

impl<Peer> BgpCodecInitializer<Peer> for BgpCodec {
    fn new(_peer: &Peer) -> Self {
        BgpCodec::default()
    }
}

#[derive(Debug, PartialEq, thiserror::Error, Serialize, Deserialize)]
pub enum BgpCodecDecoderError {
    #[error("IO error while reading BGP stream: {0}")]
    IoError(Box<str>),

    #[error("incomplete BGP message, awaiting more data{}",
            match .0 { Some(n) => format!(" ({n} more byte(s) needed)"), None => "".into() })]
    Incomplete(Option<usize>),

    #[error("{0}")]
    BgpMessageParsingError(BgpMessageParsingError),
}

impl From<std::io::Error> for BgpCodecDecoderError {
    fn from(error: std::io::Error) -> Self {
        Self::IoError(error.to_string().into_boxed_str())
    }
}

impl Decoder for BgpCodec {
    type Item = (BgpMessage, BgpParsingIgnoredErrors);
    type Error = BgpCodecDecoderError;

    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if buf.len() >= 19 {
            // Length is the 2 octets following the 16-octet marker
            let length = u16::from_be_bytes([buf[16], buf[17]]) as usize;
            if buf.len() < length {
                Ok(None)
            } else {
                if enabled!(Level::TRACE) {
                    trace!(buffer=?buf, length=buf.len(), "decoding buffered message")
                }
                // ASN4 capability is used only when both peers agree on
                // enabling ASN4
                let asn4 = self.asn4_received.unwrap_or(false) && self.asn4_sent.unwrap_or(false);
                self.ctx.set_asn4(asn4);
                let frame = buf.split_to(length);
                let mut reader = SliceReader::new(&frame[..]);
                let ret = BgpMessage::parse(&mut reader, &mut self.ctx);
                let decoding_result = match ret {
                    Ok(msg) => {
                        if let BgpMessage::Open(ref open) = msg {
                            let asn4 = open
                                .capabilities()
                                .into_iter()
                                .any(|cap| matches!(cap, BgpCapability::FourOctetAs(_)));
                            debug!(asn4 = asn4, "setting ASN4 received");
                            self.asn4_received = Some(asn4);
                            self.multiple_labels_received = Some(open.multiple_labels());
                            self.negotiate_multiple_labels();
                            self.add_path_received = Some(open.add_path());
                            self.negotiate_add_path();
                        }
                        Ok(Some((msg, self.ctx.reset_parsing_errors())))
                    }
                    Err(error) => Err(BgpCodecDecoderError::BgpMessageParsingError(error)),
                };
                if enabled!(Level::TRACE) {
                    trace!(result=?decoding_result, "decoding buffer result");
                }
                decoding_result
            }
        } else {
            Ok(None)
        }
    }
}

impl Encoder<BgpMessage> for BgpCodec {
    type Error = BgpMessageWritingError;

    fn encode(&mut self, msg: BgpMessage, dst: &mut BytesMut) -> Result<(), Self::Error> {
        if enabled!(Level::TRACE) {
            trace!(message=?msg, "encoding message")
        }
        if let BgpMessage::Open(ref open) = msg {
            let asn4 = open
                .capabilities()
                .into_iter()
                .any(|cap| matches!(cap, BgpCapability::FourOctetAs(_)));
            debug!(asn4 = asn4, "setting ASN4 sent");
            self.asn4_sent = Some(asn4);
            self.multiple_labels_sent = Some(open.multiple_labels());
            self.negotiate_multiple_labels();
            self.add_path_sent = Some(open.add_path());
            self.negotiate_add_path();
        }
        msg.write(&mut dst.writer())
    }
}
