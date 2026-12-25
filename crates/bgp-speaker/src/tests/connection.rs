// Copyright (C) 2024-present The NetGauze Authors.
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

use crate::connection::{
    Connection, ConnectionConfigBuilder, ConnectionState, ConnectionType, handle_update_message,
};
use futures::StreamExt;
use netgauze_bgp_pkt::notification::{
    BgpNotificationMessage, HoldTimerExpiredError, MessageHeaderError,
};
use tokio_test::io::Mock;
use tokio_util::codec::Framed;

use crate::connection::ConnectionConfig;
use crate::events::{ConnectionEvent, UpdateTreatment};
use crate::fsm::FsmStateError;
use crate::tests::*;
use netgauze_bgp_pkt::capabilities::{BgpCapability, FourOctetAsCapability, MultipleLabel};
use netgauze_bgp_pkt::nlri::{Ipv4NlriMplsLabelsAddress, MplsLabel};
use netgauze_bgp_pkt::open::{BgpOpenMessage, BgpOpenMessageParameter};
use netgauze_bgp_pkt::path_attribute::{MpReach, PathAttribute, PathAttributeValue};
use netgauze_bgp_pkt::update::BgpUpdateMessage;
use netgauze_bgp_pkt::wire::deserializer::BgpParsingContext;
use netgauze_iana::address_family::AddressType;
use netgauze_parse_utils::reader::SliceReader;
use netgauze_parse_utils::traits::ParseFromWithOneInput;
use std::collections::HashMap;

async fn get_connection(
    io: Mock,
    policy: &mut EchoCapabilitiesPolicy<SocketAddr, Mock, BgpCodec>,
    config: ConnectionConfig,
) -> Result<Connection<SocketAddr, Mock, BgpCodec>, FsmStateError<SocketAddr>> {
    let framed = Framed::new(io, BgpCodec::new(true));
    // fix jitter value for more deterministic testing
    let jitter = 0.95;
    let mut connection = Connection::new(
        &PROPERTIES,
        PEER_ADDR,
        ConnectionType::Active,
        config,
        framed,
        jitter,
    );
    connection
        .handle_event(
            policy,
            ConnectionEvent::TcpConnectionRequestAcked(PEER_ADDR),
        )
        .await?;
    Ok(connection)
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_connected_delay_open_timer_expires() -> io::Result<()> {
    let mut policy =
        EchoCapabilitiesPolicy::new(MY_AS, false, MY_BGP_ID, HOLD_TIME, Vec::new(), Vec::new());
    let open_delay_duration = Duration::from_secs(1);
    let io = BgpIoMockBuilder::new()
        .wait(open_delay_duration)
        .write(BgpMessage::Open(BgpOpenMessage::new(
            MY_AS as u16,
            HOLD_TIME,
            MY_BGP_ID,
            vec![],
        )))
        .build();
    let config = ConnectionConfigBuilder::new()
        .open_delay_timer_duration(open_delay_duration.as_secs() as u16)
        .build();
    let mut connection = get_connection(io, &mut policy, config).await.unwrap();
    assert_eq!(connection.state(), ConnectionState::Connected);
    let event = tokio::time::timeout(open_delay_duration, connection.next()).await?;
    assert_eq!(event, Some(ConnectionEvent::DelayOpenTimerExpires));
    let event = event.unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert!(matches!(event, Ok(ConnectionEvent::DelayOpenTimerExpires)));
    assert_eq!(connection.state(), ConnectionState::OpenSent);
    assert!(connection.stats().last_sent().is_some());
    assert!(connection.stats().last_received().is_none());
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_connected_open_with_delay_open_timer() -> io::Result<()> {
    let mut policy =
        EchoCapabilitiesPolicy::new(MY_AS, false, MY_BGP_ID, HOLD_TIME, Vec::new(), Vec::new());
    let open_delay_duration = Duration::from_secs(1);
    let io = BgpIoMockBuilder::new()
        .read(BgpMessage::Open(BgpOpenMessage::new(
            PEER_AS as u16,
            HOLD_TIME,
            PEER_BGP_ID,
            vec![],
        )))
        .write(BgpMessage::Open(BgpOpenMessage::new(
            MY_AS as u16,
            HOLD_TIME,
            MY_BGP_ID,
            vec![],
        )))
        .write(BgpMessage::KeepAlive)
        .build();

    let config = ConnectionConfigBuilder::new()
        .open_delay_timer_duration(open_delay_duration.as_secs() as u16)
        .build();
    let mut connection = get_connection(io, &mut policy, config).await.unwrap();

    assert_eq!(connection.state(), ConnectionState::Connected);
    assert_eq!(connection.stats().open_sent(), 0);
    assert_eq!(connection.stats().open_received(), 0);
    assert!(connection.stats().last_sent().is_none());
    assert!(connection.stats().last_received().is_none());

    let event = connection.next().await.unwrap();
    assert!(matches!(
        event,
        ConnectionEvent::BGPOpenWithDelayOpenTimer(_)
    ));
    assert_eq!(connection.stats().open_received(), 1);
    assert_eq!(connection.stats().open_sent(), 0);
    assert!(connection.stats().last_received().is_some());
    assert!(connection.stats().last_sent().is_none());

    let handle_event = connection.handle_event(&mut policy, event).await.unwrap();
    assert!(matches!(
        handle_event,
        ConnectionEvent::BGPOpenWithDelayOpenTimer(_)
    ));
    assert_eq!(connection.state(), ConnectionState::OpenConfirm);
    assert_eq!(connection.stats().open_received(), 1);
    assert_eq!(connection.stats().open_sent(), 1);
    assert_eq!(connection.stats().keepalive_sent(), 1);
    assert!(connection.stats().last_sent().is_some());
    assert!(connection.stats().last_received().is_some());
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_connected_bgp_header_err() -> io::Result<()> {
    let mut policy =
        EchoCapabilitiesPolicy::new(MY_AS, false, MY_BGP_ID, HOLD_TIME, Vec::new(), Vec::new());
    let open_delay_duration = Duration::from_secs(1);
    let io = BgpIoMockBuilder::new()
        .read_u8(&[
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x00, 0x13, 0xff,
        ])
        .write(BgpMessage::Notification(
            BgpNotificationMessage::MessageHeaderError(MessageHeaderError::BadMessageType {
                value: vec![0xff].into(),
            }),
        ))
        .build();
    let config = ConnectionConfigBuilder::new()
        .open_delay_timer_duration(open_delay_duration.as_secs() as u16)
        .build();

    let mut connection = get_connection(io, &mut policy, config).await.unwrap();

    let event = connection.next().await.expect("Expected an event");
    assert!(matches!(event, ConnectionEvent::BGPHeaderErr(_)));
    connection.handle_event(&mut policy, event).await.unwrap();
    assert_eq!(connection.state(), ConnectionState::Terminate);
    assert_eq!(connection.stats().open_received(), 0);
    assert_eq!(connection.stats().notification_sent(), 1);
    assert!(connection.stats().last_sent().is_some());
    assert!(connection.stats().last_received().is_none());
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_connected_open_sent() -> io::Result<()> {
    let mut policy =
        EchoCapabilitiesPolicy::new(MY_AS, false, MY_BGP_ID, HOLD_TIME, Vec::new(), Vec::new());
    let io = BgpIoMockBuilder::new()
        .write(BgpMessage::Open(BgpOpenMessage::new(
            MY_AS as u16,
            HOLD_TIME,
            MY_BGP_ID,
            vec![],
        )))
        .build();

    let config = ConnectionConfigBuilder::new()
        .open_delay_timer_duration(0)
        .build();
    let connection = get_connection(io, &mut policy, config).await.unwrap();
    assert_eq!(connection.state(), ConnectionState::OpenSent);
    assert_eq!(connection.stats().open_sent(), 1);
    assert!(connection.stats().last_sent().is_some());
    assert!(connection.stats().last_received().is_none());
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_open_sent_hold_timer_expires() -> io::Result<()> {
    let mut policy =
        EchoCapabilitiesPolicy::new(MY_AS, false, MY_BGP_ID, HOLD_TIME, Vec::new(), Vec::new());
    let hold_time_seconds = 1;
    let io = BgpIoMockBuilder::new()
        .write(BgpMessage::Open(BgpOpenMessage::new(
            MY_AS as u16,
            HOLD_TIME,
            MY_BGP_ID,
            vec![],
        )))
        .wait(Duration::from_secs(hold_time_seconds * 2))
        .write(BgpMessage::Notification(
            BgpNotificationMessage::HoldTimerExpiredError(HoldTimerExpiredError::Unspecific {
                sub_code: 0,
                value: vec![].into(),
            }),
        ))
        .build();

    let config = ConnectionConfigBuilder::new()
        .open_delay_timer_duration(0)
        .hold_timer_duration(hold_time_seconds as u16)
        .hold_timer_duration_large_value(hold_time_seconds as u16)
        .build();
    let mut connection = get_connection(io, &mut policy, config).await.unwrap();
    assert_eq!(connection.state(), ConnectionState::OpenSent);
    let event =
        tokio::time::timeout(Duration::from_secs(hold_time_seconds), connection.next()).await;
    assert_eq!(event, Ok(Some(ConnectionEvent::HoldTimerExpires)));
    let event = event.unwrap().unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert_eq!(event, Ok(ConnectionEvent::HoldTimerExpires));
    assert_eq!(connection.state(), ConnectionState::Terminate);
    assert_eq!(connection.stats().open_sent(), 1);
    assert_eq!(connection.stats().notification_sent(), 1);
    assert!(connection.stats().last_sent().is_some());
    assert!(connection.stats().last_received().is_none());
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_open_sent_bgp_open() -> io::Result<()> {
    let peer_hold_time = 120;
    let our_hold_time = 240;
    let mut policy = EchoCapabilitiesPolicy::new(
        MY_AS,
        false,
        MY_BGP_ID,
        our_hold_time,
        Vec::new(),
        Vec::new(),
    );
    let peer_open = BgpOpenMessage::new(PEER_AS as u16, peer_hold_time, PEER_BGP_ID, vec![]);
    let io = BgpIoMockBuilder::new()
        .write(BgpMessage::Open(BgpOpenMessage::new(
            MY_AS as u16,
            our_hold_time,
            MY_BGP_ID,
            vec![],
        )))
        .read(BgpMessage::Open(peer_open.clone()))
        .write(BgpMessage::KeepAlive)
        .build();

    let config = ConnectionConfigBuilder::new()
        .open_delay_timer_duration(0)
        .hold_timer_duration(our_hold_time)
        .build();
    let mut connection = get_connection(io, &mut policy, config).await.unwrap();
    assert_eq!(connection.state(), ConnectionState::OpenSent);
    let event = connection.next().await;
    assert_eq!(event, Some(ConnectionEvent::BGPOpen(peer_open.clone())));
    let event = event.unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert_eq!(event, Ok(ConnectionEvent::BGPOpen(peer_open.clone())));
    assert_eq!(connection.state(), ConnectionState::OpenConfirm);
    assert_eq!(
        connection.hold_timer_duration(),
        Duration::from_secs(peer_hold_time as u64)
    );
    assert_eq!(
        connection.keepalive_timer_duration(),
        Duration::from_secs((peer_hold_time / 3) as u64)
    );
    assert!(connection.keepalive_timer().is_some());
    assert_eq!(connection.stats().open_sent(), 1);
    assert_eq!(connection.stats().open_received(), 1);
    assert_eq!(connection.stats().keepalive_sent(), 1);
    assert!(connection.stats().last_sent().is_some());
    assert!(connection.stats().last_received().is_some());
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_open_sent_tcp_connection_fails() -> io::Result<()> {
    let mut policy =
        EchoCapabilitiesPolicy::new(MY_AS, false, MY_BGP_ID, HOLD_TIME, Vec::new(), Vec::new());
    let hold_time_seconds = 1;
    let io = BgpIoMockBuilder::new()
        .write(BgpMessage::Open(BgpOpenMessage::new(
            MY_AS as u16,
            HOLD_TIME,
            MY_BGP_ID,
            vec![],
        )))
        .build();

    let config = ConnectionConfigBuilder::new()
        .open_delay_timer_duration(0)
        .hold_timer_duration(hold_time_seconds as u16)
        .hold_timer_duration_large_value(hold_time_seconds as u16)
        .build();
    let mut connection = get_connection(io, &mut policy, config).await.unwrap();
    assert_eq!(connection.state(), ConnectionState::OpenSent);
    let event =
        tokio::time::timeout(Duration::from_secs(hold_time_seconds), connection.next()).await;
    assert_eq!(event, Ok(Some(ConnectionEvent::TcpConnectionFails)));
    let event = event.unwrap().unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert_eq!(event, Ok(ConnectionEvent::TcpConnectionFails));
    assert_eq!(connection.state(), ConnectionState::Terminate);
    assert_eq!(connection.stats().open_sent(), 1);
    assert!(connection.stats().last_sent().is_some());
    assert!(connection.stats().last_received().is_none());
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_open_confirm_hold_timer_expires() -> io::Result<()> {
    let hold_time_seconds = 3;
    let mut policy = EchoCapabilitiesPolicy::new(
        MY_AS,
        false,
        MY_BGP_ID,
        hold_time_seconds as u16,
        Vec::new(),
        Vec::new(),
    );
    let peer_open = BgpOpenMessage::new(
        PEER_AS as u16,
        hold_time_seconds as u16,
        PEER_BGP_ID,
        vec![],
    );
    let io = BgpIoMockBuilder::new()
        .write(BgpMessage::Open(BgpOpenMessage::new(
            MY_AS as u16,
            hold_time_seconds as u16,
            MY_BGP_ID,
            vec![],
        )))
        .read(BgpMessage::Open(peer_open.clone()))
        .write(BgpMessage::KeepAlive)
        .write(BgpMessage::KeepAlive)
        .write(BgpMessage::KeepAlive)
        .write(BgpMessage::KeepAlive)
        .write(BgpMessage::Notification(
            BgpNotificationMessage::HoldTimerExpiredError(HoldTimerExpiredError::Unspecific {
                sub_code: 0,
                value: vec![].into(),
            }),
        ))
        .wait(Duration::from_secs(hold_time_seconds))
        .build();

    let config = ConnectionConfigBuilder::new()
        .open_delay_timer_duration(0)
        .hold_timer_duration(hold_time_seconds as u16)
        .hold_timer_duration_large_value(hold_time_seconds as u16)
        .build();
    let mut connection = get_connection(io, &mut policy, config).await.unwrap();
    assert_eq!(connection.state(), ConnectionState::OpenSent);

    // Receive and handle open message
    let event =
        tokio::time::timeout(Duration::from_secs(hold_time_seconds), connection.next()).await;
    assert_eq!(event, Ok(Some(ConnectionEvent::BGPOpen(peer_open.clone()))));
    let event = event.unwrap().unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert_eq!(event, Ok(ConnectionEvent::BGPOpen(peer_open.clone())));
    assert_eq!(connection.state(), ConnectionState::OpenConfirm);

    // Receive and handle first KeepAliveTimerExpires
    let event =
        tokio::time::timeout(Duration::from_secs(hold_time_seconds), connection.next()).await;
    assert_eq!(event, Ok(Some(ConnectionEvent::KeepAliveTimerExpires)));
    let event = event.unwrap().unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert_eq!(event, Ok(ConnectionEvent::KeepAliveTimerExpires));

    // Receive and handle Second KeepAliveTimerExpires
    let event =
        tokio::time::timeout(Duration::from_secs(hold_time_seconds), connection.next()).await;
    assert_eq!(event, Ok(Some(ConnectionEvent::KeepAliveTimerExpires)));
    let event = event.unwrap().unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert_eq!(event, Ok(ConnectionEvent::KeepAliveTimerExpires));

    // Receive and handle third KeepAliveTimerExpires
    let event =
        tokio::time::timeout(Duration::from_secs(hold_time_seconds), connection.next()).await;
    assert_eq!(event, Ok(Some(ConnectionEvent::KeepAliveTimerExpires)));
    let event = event.unwrap().unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert_eq!(event, Ok(ConnectionEvent::KeepAliveTimerExpires));

    // Receive and handle HoldTimer expire after multiple Keep Alive messages
    // sent without response
    let event =
        tokio::time::timeout(Duration::from_secs(hold_time_seconds), connection.next()).await;
    assert_eq!(event, Ok(Some(ConnectionEvent::HoldTimerExpires)));

    let event = event.unwrap().unwrap();
    let event = connection.handle_event(&mut policy, event).await;
    assert_eq!(event, Ok(ConnectionEvent::HoldTimerExpires));

    assert_eq!(connection.state(), ConnectionState::Terminate);
    assert_eq!(connection.stats().open_sent(), 1);
    assert_eq!(connection.stats().keepalive_sent(), 4);
    assert_eq!(connection.stats().keepalive_received(), 0);
    assert_eq!(connection.stats().notification_sent(), 1);
    assert!(connection.stats().last_sent().is_some());
    assert!(connection.stats().last_received().is_some());
    Ok(())
}

/// Context recording the errors in the updates instead of failing
fn tolerant_ctx(multiple_labels: HashMap<AddressType, u8>) -> BgpParsingContext {
    BgpParsingContext::new(
        true,
        multiple_labels,
        HashMap::new(),
        false,
        false,
        false,
        false,
    )
}

/// RFC 7606: how an update with malformed attributes is treated depends on the
/// error, and on whether there are any routes that could be withdrawn.
#[test]
fn test_malformed_update_treatment() {
    const ATTRIBUTES: [u8; 20] = [
        0x40, 0x01, 0x01, 0x00, // origin
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0x00, 0x64, // AS path
        0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x01, // next hop
    ];
    const NLRI: [u8; 4] = [0x18, 0x0a, 0x00, 0x01];
    let truncated_community: &[u8] = &[0xc0, 0x08, 0x03, 0x00, 0x01, 0x00];
    let aggregator_overrun: &[u8] = &[0xc0, 0x07, 0xff, 0x00];
    let bad_aggregator_length: &[u8] = &[0xc0, 0x07, 0x01, 0x00];
    let cases = [
        (&[][..], &NLRI[..], UpdateTreatment::Normal),
        (
            bad_aggregator_length,
            &NLRI,
            UpdateTreatment::AttributeDiscard,
        ),
        (
            bad_aggregator_length,
            &[],
            UpdateTreatment::AttributeDiscard,
        ),
        (truncated_community, &NLRI, UpdateTreatment::TreatAsWithdraw),
        (truncated_community, &[], UpdateTreatment::SessionReset),
        (aggregator_overrun, &NLRI, UpdateTreatment::TreatAsWithdraw),
        (aggregator_overrun, &[], UpdateTreatment::SessionReset),
    ];
    for (malformed, nlri, expected) in cases {
        let attributes = [&ATTRIBUTES[..], malformed].concat();
        // no withdrawn routes
        let mut wire = vec![0x00, 0x00, 0x00, attributes.len() as u8];
        wire.extend(attributes);
        wire.extend(nlri);
        let mut ctx = tolerant_ctx(HashMap::new());
        let update = BgpUpdateMessage::parse(&mut SliceReader::new(&wire), &mut ctx).unwrap();
        let event = handle_update_message::<SocketAddr>(update.clone(), ctx.reset_parsing_errors());
        assert_eq!(
            event,
            Some(ConnectionEvent::UpdateMsg(update, expected)),
            "{malformed:02x?} {nlri:02x?}"
        );
    }
}

/// Update binding 10.0.0.0/8 to labels 100, 200, and 300
const THREE_LABELS_UPDATE: [u8; 40] = [
    0x00, 0x00, 0x00, 0x24, // no withdrawn routes, length of the attributes
    0x80, 0x0e, 0x14, 0x00, 0x01, 0x04, 0x04, 0x0a, 0x0a, 0x0a, 0x0a, 0x00, // MP_REACH
    0x50, 0x00, 0x06, 0x40, 0x00, 0x0c, 0x80, 0x00, 0x12, 0xc1, 0x0a, // NLRI
    0x40, 0x01, 0x01, 0x00, // origin
    0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0x00, 0x64, // AS path
];

/// RFC 8277: more labels than what we announced is "treat-as-withdraw", and the
/// prefixes to withdraw are in the update.
#[test]
fn test_label_stack_limit_exceeded_treatment() {
    const LABEL_100: [u8; 3] = [0x00, 0x06, 0x40];
    const LABEL_200: [u8; 3] = [0x00, 0x0c, 0x80];
    const LABEL_300_BOTTOM: [u8; 3] = [0x00, 0x12, 0xc1];
    let mp_reach = PathAttribute::from(
        true,
        false,
        false,
        false,
        PathAttributeValue::MpReach(MpReach::Ipv4NlriMplsLabels {
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)),
            next_hop_local: None,
            nlri: Box::new([Ipv4NlriMplsLabelsAddress::from(
                None,
                vec![
                    MplsLabel::new(LABEL_100),
                    MplsLabel::new(LABEL_200),
                    MplsLabel::new(LABEL_300_BOTTOM),
                ],
                "10.0.0.0/8".parse().unwrap(),
            )
            .unwrap()]),
        }),
    )
    .unwrap();
    for (limit, expected) in [
        (3, UpdateTreatment::Normal),
        (2, UpdateTreatment::TreatAsWithdraw),
    ] {
        let mut ctx = tolerant_ctx(HashMap::from([(AddressType::Ipv4NlriMplsLabels, limit)]));
        let update =
            BgpUpdateMessage::parse(&mut SliceReader::new(&THREE_LABELS_UPDATE), &mut ctx).unwrap();
        assert_eq!(update.path_attributes().first(), Some(&mp_reach));
        let event = handle_update_message::<SocketAddr>(update.clone(), ctx.reset_parsing_errors());
        assert_eq!(event, Some(ConnectionEvent::UpdateMsg(update, expected)));
    }
}

/// RFC 8277: the limit is the count in the open message that we sent, whatever
/// the peer announced.
#[tokio::test]
async fn test_label_stack_limit_from_open_messages() {
    let capabilities = |count| {
        vec![
            BgpCapability::FourOctetAs(FourOctetAsCapability::new(PEER_AS)),
            BgpCapability::MultipleLabels(Box::new([MultipleLabel::new(
                AddressType::Ipv4NlriMplsLabels,
                count,
            )])),
        ]
    };
    let open = |my_as: u32, bgp_id, count| {
        BgpOpenMessage::new(
            my_as as u16,
            HOLD_TIME,
            bgp_id,
            vec![BgpOpenMessageParameter::Capabilities(
                capabilities(count).into_boxed_slice(),
            )],
        )
    };
    let mut wire = vec![0xff; 16];
    wire.extend([0x00, 19 + THREE_LABELS_UPDATE.len() as u8, 0x02]);
    wire.extend(THREE_LABELS_UPDATE);
    let mut ctx = tolerant_ctx(HashMap::from([(AddressType::Ipv4NlriMplsLabels, 3)]));
    let update =
        BgpUpdateMessage::parse(&mut SliceReader::new(&THREE_LABELS_UPDATE), &mut ctx).unwrap();

    // (count we send, count the peer sends, treatment of the update)
    for (sent, received, expected) in [
        (3, 2, UpdateTreatment::Normal),
        (2, 16, UpdateTreatment::TreatAsWithdraw),
    ] {
        let mut policy = EchoCapabilitiesPolicy::new(
            MY_AS,
            false,
            MY_BGP_ID,
            HOLD_TIME,
            capabilities(sent),
            Vec::new(),
        );
        let io = BgpIoMockBuilder::new()
            .write(BgpMessage::Open(open(MY_AS, MY_BGP_ID, sent)))
            .read(BgpMessage::Open(open(PEER_AS, PEER_BGP_ID, received)))
            .write(BgpMessage::KeepAlive)
            .read(BgpMessage::KeepAlive)
            .read_u8(&wire)
            .build();
        let config = ConnectionConfigBuilder::new()
            .open_delay_timer_duration(0)
            .build();
        let mut connection = get_connection(io, &mut policy, config).await.unwrap();
        while connection.state() != ConnectionState::Established {
            let event = connection.next().await.unwrap();
            connection.handle_event(&mut policy, event).await.unwrap();
        }
        assert_eq!(
            connection.next().await,
            Some(ConnectionEvent::UpdateMsg(update.clone(), expected)),
            "sent {sent}, received {received}"
        );
    }
}

/// RFC 7606: a mandatory attribute that is missing or malformed is
/// "treat-as-withdraw", and doesn't terminate the session.
#[test]
fn test_mandatory_attributes_treatment() {
    const ORIGIN: &[u8] = &[0x40, 0x01, 0x01, 0x00];
    const AS_PATH: &[u8] = &[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0x00, 0x64];
    const NEXT_HOP: &[u8] = &[0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x01];
    const BAD_ORIGIN: &[u8] = &[0x40, 0x01, 0x02, 0x00, 0x00];
    const BAD_AS_PATH: &[u8] = &[0x40, 0x02, 0x03, 0x09, 0x00, 0x00];
    const BAD_NEXT_HOP: &[u8] = &[0x40, 0x03, 0x03, 0x0a, 0x00, 0x00];
    // Undefined AFI
    const BAD_MP_REACH: &[u8] = &[0x80, 0x0e, 0x05, 0xff, 0xf0, 0x01, 0x00, 0x00];
    const MP_REACH: &[u8] = &[
        0x80, 0x0e, 0x0d, 0x00, 0x01, 0x01, 0x04, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x18, 0x0a, 0x00,
        0x02,
    ];
    const MP_UNREACH: &[u8] = &[0x80, 0x0f, 0x07, 0x00, 0x01, 0x01, 0x18, 0x0a, 0x00, 0x02];
    const NLRI: &[u8] = &[0x18, 0x0a, 0x00, 0x01];
    // (path attributes, NLRI, treatment)
    type Case = (&'static [&'static [u8]], &'static [u8], UpdateTreatment);
    let cases: [Case; 18] = [
        (&[ORIGIN, AS_PATH, NEXT_HOP], NLRI, UpdateTreatment::Normal),
        (&[AS_PATH, NEXT_HOP], NLRI, UpdateTreatment::TreatAsWithdraw),
        (&[ORIGIN, NEXT_HOP], NLRI, UpdateTreatment::TreatAsWithdraw),
        (&[ORIGIN, AS_PATH], NLRI, UpdateTreatment::TreatAsWithdraw),
        (&[], NLRI, UpdateTreatment::TreatAsWithdraw),
        (
            &[BAD_ORIGIN, AS_PATH, NEXT_HOP],
            NLRI,
            UpdateTreatment::TreatAsWithdraw,
        ),
        (
            &[ORIGIN, BAD_AS_PATH, NEXT_HOP],
            NLRI,
            UpdateTreatment::TreatAsWithdraw,
        ),
        (
            &[ORIGIN, AS_PATH, BAD_NEXT_HOP],
            NLRI,
            UpdateTreatment::TreatAsWithdraw,
        ),
        // a stronger treatment is not replaced
        (
            &[BAD_MP_REACH, AS_PATH],
            NLRI,
            UpdateTreatment::SessionReset,
        ),
        // next hop is not needed with BGP-MP
        (&[MP_REACH, ORIGIN, AS_PATH], &[], UpdateTreatment::Normal),
        (&[MP_REACH, AS_PATH], &[], UpdateTreatment::TreatAsWithdraw),
        (&[MP_REACH, ORIGIN], &[], UpdateTreatment::TreatAsWithdraw),
        // but it is for the prefixes in the NLRI field of the same message
        (
            &[MP_REACH, ORIGIN, AS_PATH],
            NLRI,
            UpdateTreatment::TreatAsWithdraw,
        ),
        (
            &[MP_UNREACH, ORIGIN, AS_PATH],
            NLRI,
            UpdateTreatment::TreatAsWithdraw,
        ),
        (
            &[MP_REACH, ORIGIN, AS_PATH, NEXT_HOP],
            NLRI,
            UpdateTreatment::Normal,
        ),
        (
            &[MP_UNREACH, ORIGIN, AS_PATH, NEXT_HOP],
            NLRI,
            UpdateTreatment::Normal,
        ),
        // nothing is mandatory without reachable NLRI
        (&[MP_UNREACH], &[], UpdateTreatment::Normal),
        // End-of-RIB
        (&[], &[], UpdateTreatment::Normal),
    ];
    for (attributes, nlri, expected) in cases {
        let attributes = attributes.concat();
        // no withdrawn routes
        let mut wire = vec![0x00, 0x00, 0x00, attributes.len() as u8];
        wire.extend(attributes);
        wire.extend(nlri);
        let mut ctx = tolerant_ctx(HashMap::new());
        let update = BgpUpdateMessage::parse(&mut SliceReader::new(&wire), &mut ctx).unwrap();
        let event = handle_update_message::<SocketAddr>(update.clone(), ctx.reset_parsing_errors());
        assert_eq!(
            event,
            Some(ConnectionEvent::UpdateMsg(update, expected)),
            "{wire:02x?}"
        );
    }
}
