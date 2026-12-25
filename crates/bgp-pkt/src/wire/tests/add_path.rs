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

use crate::BgpMessage;
use crate::capabilities::{
    AddPathAddressFamily, AddPathCapability, BgpCapability, FourOctetAsCapability,
};
use crate::codec::BgpCodec;
use crate::nlri::Ipv4UnicastAddress;
use crate::open::{BgpOpenMessage, BgpOpenMessageParameter};
use bytes::BytesMut;
use netgauze_iana::address_family::AddressType;
use std::net::Ipv4Addr;
use tokio_util::codec::{Decoder, Encoder};

/// Withdraw of 10.1.0.0/24 with the Path Identifier 3, captured from FRR
const WITHDRAW_WITH_PATH_ID: [u8; 31] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x1f, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x03, 0x18, 0x0a, 0x01, 0x00, 0x00, 0x00,
];
/// The same withdraw without a Path Identifier
const WITHDRAW: [u8; 27] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x1b, 0x02, 0x00, 0x04, 0x18, 0x0a, 0x01, 0x00, 0x00, 0x00,
];

/// Open message with the (send, receive) flags of ADD-PATH for IPv4 unicast
fn open(add_path: Option<(bool, bool)>) -> BgpMessage {
    let mut capabilities = vec![BgpCapability::FourOctetAs(FourOctetAsCapability::new(
        65001,
    ))];
    if let Some((send, receive)) = add_path {
        capabilities.push(BgpCapability::AddPath(AddPathCapability::new([
            AddPathAddressFamily::new(AddressType::Ipv4Unicast, send, receive),
        ])));
    }
    BgpMessage::Open(BgpOpenMessage::new(
        65001,
        180,
        Ipv4Addr::new(10, 0, 0, 1),
        vec![BgpOpenMessageParameter::Capabilities(
            capabilities.into_boxed_slice(),
        )],
    ))
}

fn receive(codec: &mut BgpCodec, msg: BgpMessage) {
    let mut buf = BytesMut::new();
    BgpCodec::new(true).encode(msg, &mut buf).unwrap();
    assert!(matches!(codec.decode(&mut buf), Ok(Some(_))));
    assert!(buf.is_empty());
}

/// Check that the codec expects a Path Identifier only if `path_id` is set
fn check_withdraw(codec: &mut BgpCodec, path_id: bool, case: &str) {
    let (wire, path_id) = if path_id {
        (&WITHDRAW_WITH_PATH_ID[..], Some(3))
    } else {
        (&WITHDRAW[..], None)
    };
    let expected = Ipv4UnicastAddress::new(
        path_id,
        crate::nlri::Ipv4Unicast::from_net("10.1.0.0/24".parse().unwrap()).unwrap(),
    );
    let withdrawn = match codec.decode(&mut BytesMut::from(wire)) {
        Ok(Some((BgpMessage::Update(update), _))) => Some(update.withdraw_routes().to_vec()),
        _ => None,
    };
    assert_eq!(withdrawn, Some(vec![expected]), "{case}");
}

/// RFC 7911: a Path Identifier is used if its sender can send multiple paths,
/// and the receiver can receive them.
#[test]
fn test_negotiation() {
    const SEND: Option<(bool, bool)> = Some((true, false));
    const RECEIVE: Option<(bool, bool)> = Some((false, true));
    const BOTH: Option<(bool, bool)> = Some((true, true));
    // (what we send, what the peer sends, Path Identifier in what we receive)
    let cases = [
        (RECEIVE, SEND, true),
        (BOTH, SEND, true),
        (RECEIVE, BOTH, true),
        (BOTH, BOTH, true),
        // the peer can't send
        (BOTH, RECEIVE, false),
        (RECEIVE, RECEIVE, false),
        (SEND, RECEIVE, false),
        (RECEIVE, None, false),
        // we can't receive
        (SEND, BOTH, false),
        (SEND, SEND, false),
        (None, SEND, false),
        (None, None, false),
    ];
    for (sent, received, path_id) in cases {
        let case = format!("sent {sent:?}, received {received:?}");
        // the open messages could be exchanged in any order
        let mut codec = BgpCodec::new(true);
        codec.encode(open(sent), &mut BytesMut::new()).unwrap();
        receive(&mut codec, open(received));
        check_withdraw(&mut codec, path_id, &case);

        let mut codec = BgpCodec::new(true);
        receive(&mut codec, open(received));
        codec.encode(open(sent), &mut BytesMut::new()).unwrap();
        check_withdraw(&mut codec, path_id, &case);
    }
}

/// Only the messages of the peer are observed, such as in a packet capture
#[test]
fn test_one_direction() {
    for (received, path_id) in [
        (Some((true, false)), true),
        (Some((true, true)), true),
        (Some((false, true)), false),
        (None, false),
    ] {
        let mut codec = BgpCodec::new(true);
        receive(&mut codec, open(received));
        check_withdraw(&mut codec, path_id, &format!("received {received:?}"));
    }
}
