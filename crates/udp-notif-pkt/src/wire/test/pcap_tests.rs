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

use crate::codec::UdpPacketCodec;
use crate::decoded::UdpNotifPacketDecoded;
use crate::raw::MediaType;
use bytes::{Buf, BytesMut};
use netgauze_pcap_reader::{PcapIter, TransportProtocol};
use pcap_parser::LegacyPcapReader;
use rstest::*;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use tokio_util::codec::Decoder;

#[rstest]
fn test_pmacct_udp_notif(#[files("../../assets/pcaps/pmacct-tests/*/*.pcap")] path: PathBuf) {
    let overwrite = std::env::var("OVERWRITE")
        .to_owned()
        .unwrap_or_default()
        .eq_ignore_ascii_case("true");
    test_udp_notif_pcap(overwrite, path);
}

#[rstest]
fn test_pcap_udp_notif(#[files("../../assets/pcaps/udp-notif/*/*.pcap")] path: PathBuf) {
    let overwrite = std::env::var("OVERWRITE")
        .to_owned()
        .unwrap_or_default()
        .eq_ignore_ascii_case("true");
    test_udp_notif_pcap(overwrite, path);
}

// Rust is not smart enough to detect this method is used in rstest
#[allow(dead_code)]
fn test_udp_notif_pcap(overwrite: bool, pcap_path: PathBuf) {
    let err_msg = format!("Couldn't extract parent directory name from path: {pcap_path:?}");
    let parent = pcap_path.parent().expect(&err_msg);
    let err_msg = format!("Couldn't extract filename from path: {pcap_path:?}");
    let filename = pcap_path
        .file_name()
        .expect(&err_msg)
        .to_str()
        .expect("Couldn't convert filename to string");
    let mut json_path = PathBuf::from(parent);
    json_path.push(format!(
        "{}-udp-notif.json",
        filename.split(".pcap").next().unwrap()
    ));
    let mut decoded_json_path = PathBuf::from(parent);
    decoded_json_path.push(format!(
        "{}-udp-notif-decoded.json",
        filename.split(".pcap").next().unwrap()
    ));
    let pcap_file = File::open(pcap_path.as_path()).unwrap();
    let (mut json_file, mut decoded_json_file, mut lines, mut decoded_lines) = if overwrite {
        let err_msg = format!("Couldn't create json file: {json_path:?}.\nDetailed Error");
        let json_file = Some(File::create(json_path.clone()).expect(&err_msg));
        let err_msg = format!("Couldn't create json file: {decoded_json_path:?}.\nDetailed Error");
        let decoded_json_file = Some(File::create(decoded_json_path.clone()).expect(&err_msg));
        (json_file, decoded_json_file, None, None)
    } else {
        let err_msg = format!(
            "Couldn't open json file: {json_path:?} for pcap trace: {:?}.\
            \nTry running with `OVERWRITE=true` to create new output.\
            \nDetailed Error",
            pcap_path.as_path(),
        );
        let reader = BufReader::new(File::open(json_path.clone()).expect(&err_msg));
        let lines = reader.lines();

        let err_msg = format!(
            "Couldn't open json file: {decoded_json_path:?} for pcap trace: {:?}.\
            \nTry running with `OVERWRITE=true` to create new output.\
            \nDetailed Error",
            pcap_path.as_path(),
        );
        let reader = BufReader::new(File::open(decoded_json_path.clone()).expect(&err_msg));
        let decoded_lines = reader.lines();
        (None, None, Some(lines), Some(decoded_lines))
    };
    let pcap_reader =
        LegacyPcapReader::new(165536, pcap_file).expect("Couldn't create pcap reader");
    let iter = PcapIter::new(Box::new(pcap_reader));
    let mut lineno = 1;
    let mut peers = HashMap::new();
    for (src_ip, src_port, dst_ip, dst_port, protocol, value) in iter {
        // The filter for 161 is included because n7-sa1_yang-push.pcap have
        // some snmp traffic
        if protocol != TransportProtocol::UDP
            || ![10003, 10100, 57499].contains(&dst_port)
            || src_port == 161
        {
            continue;
        }
        let key = (src_ip, src_port, dst_ip, dst_port);
        let (codec, buf) = peers
            .entry(key)
            .or_insert((UdpPacketCodec::default(), BytesMut::new()));
        buf.clear();
        buf.extend_from_slice(&value);
        while buf.has_remaining() {
            let (serialized, decoded) = match codec.decode(buf) {
                Ok(Some(msg)) => {
                    let mut udp_notif_value = serde_json::to_value(&msg)
                        .expect("Couldn't serialize UDP-Notif message to json");
                    // Convert when possible inner payload into human-readable
                    // format
                    let decoded = UdpNotifPacketDecoded::try_from(&msg)
                        .map_err(|err| format!("Couldn't decode UDP-Notif message: {err}"));
                    match msg.media_type() {
                        MediaType::YangDataJson => {
                            match serde_json::from_slice(&msg.payload()) {
                                Ok(payload) => {
                                    if let Value::Object(val) = &mut udp_notif_value {
                                        val.insert("payload".to_string(), payload);
                                    }
                                }
                                Err(err) => {
                                    let pkt_hexdump = value
                                        .iter()
                                        .map(|byte| format!("{byte:02x}"))
                                        .collect::<Vec<String>>()
                                        .join(" ");
                                    let payload_hexdump = msg
                                        .payload()
                                        .iter()
                                        .map(|byte| format!("{byte:02x}"))
                                        .collect::<Vec<String>>()
                                        .join(" ");
                                    if let Value::Object(val) = &mut udp_notif_value {
                                        val.insert(
                                            "payload".to_string(),
                                            Value::String(payload_hexdump),
                                        );
                                        val.insert(
                                            "error".to_string(),
                                            Value::String(err.to_string()),
                                        );
                                        val.insert("dump".to_string(), Value::String(pkt_hexdump));
                                    }
                                }
                            };
                        }
                        MediaType::YangDataXml => {
                            let payload = msg.payload();
                            let payload = std::str::from_utf8(&payload)
                                .expect("Couldn't deserialize XML payload into an UTF-8 string");
                            if let Value::Object(val) = &mut udp_notif_value {
                                val.insert(
                                    "payload".to_string(),
                                    Value::String(payload.to_string()),
                                );
                            }
                        }
                        MediaType::YangDataCbor => {
                            let payload: Value =
                                ciborium::de::from_reader(std::io::Cursor::new(msg.payload()))
                                    .expect("Couldn't deserialize CBOR payload into a CBOR object");
                            if let Value::Object(val) = &mut udp_notif_value {
                                val.insert("payload".to_string(), payload);
                            }
                        }
                        _ => {}
                    }
                    (udp_notif_value, decoded)
                }
                Ok(None) => {
                    // packet is fragmented, need to read the next PDU first
                    // before attempting to deserialize it
                    break;
                }
                Err(err) => {
                    let hexdump = value
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<Vec<String>>()
                        .join(" ");
                    let ret = serde_json::json!(
                        {
                            "error": err,
                            "dump": hexdump,
                        }
                    );
                    (
                        ret,
                        Err(format!("Packet was not valid UDP-Notif massage: {err}")),
                    )
                }
            };
            if let Some(file) = json_file.as_mut() {
                file.write_all(serde_json::to_string(&serialized).unwrap().as_bytes())
                    .expect("Couldn't write json message");
                file.write_all(b"\n").expect("Couldn't write json message");
            }
            if let Some(file) = decoded_json_file.as_mut() {
                file.write_all(serde_json::to_string(&decoded).unwrap().as_bytes())
                    .expect("Couldn't write json message");
                file.write_all(b"\n")
                    .expect("Couldn't write json message for the decoded packet");
            }
            if let Some(lines) = lines.as_mut() {
                let err_msg = format!(
                    "PCAP PDU is not found in expected output file.\
                    \nPCAP PDU {serialized}.\
                    \nExpected output file: {json_path:?}",
                );
                let expected = lines.next().expect(&err_msg).expect("Error reading");
                lineno += 1;

                // Compare JSON values to succeed even when key order in string
                // values differs
                let expected_json: Value =
                    serde_json::from_str(&expected).expect("Failed to parse expected JSON");

                assert_eq!(expected_json, serialized);
            }

            if let Some(lines) = decoded_lines.as_mut() {
                let err_msg = format!(
                    "PCAP PDU is not found in expected output file.\
                    \nPCAP PDU {decoded:?}.\
                    \nExpected output file: {decoded_json_path:?}",
                );
                let expected = lines.next().expect(&err_msg).expect("Error reading");
                lineno += 1;

                let expected_json: Result<UdpNotifPacketDecoded, String> =
                    serde_json::from_str(&expected).expect("Failed to parse expected JSON");

                assert_eq!(expected_json, decoded);
            }
        }
    }
    if let Some(lines) = lines.as_mut() {
        let path = json_path.display();
        assert!(
            lines.next().is_none(),
            "Unconsumed expected output starting from line {lineno} at file '{path}'"
        );
    }
}
