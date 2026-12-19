#![doc = include_str!("../README.md")]

use ironsql_connector::mars::{SmpSession, SmpState};
use ironsql_connector::{ClientConnector, Config, Credentials, EncryptionMode, Step};
use ironsql_core::{Decode, ReadCursor, WriteBuf, encode_vec};
use ironsql_pdu::TdsVersion;
use ironsql_pdu::login7::Login7;
use ironsql_pdu::packet::PacketHeader;
use ironsql_pdu::prelogin::PreLogin;
use ironsql_pdu::smp::{SmpHeader, SmpKind};
use ironsql_pdu::token::TokenDecoder;
use ironsql_pdu::types::{Collation, TypeInfo, decode_value, decode_value_no_textptr, encode_value};

/// Upper bound of decoded items per input, so that an oracle never runs away on a decoder that fails to progress.
const MAX_ITEMS: usize = 10_000;

/// Decodes the input as every standalone structure.
pub fn pdu_decode(data: &[u8]) {
    let mut cursor = ReadCursor::new(data);
    while !cursor.is_empty() && PacketHeader::decode(&mut cursor).is_ok() {}

    let _ = PreLogin::decode(&mut ReadCursor::new(data));
    let _ = Login7::decode(&mut ReadCursor::new(data));
    let _ = TypeInfo::decode(&mut ReadCursor::new(data));
    let _ = Collation::decode(&mut ReadCursor::new(data));
    let _ = SmpHeader::decode(&mut ReadCursor::new(data));
}

/// Drives a MARS session: each operation byte is followed by its input. Operations: receive an SMP header
/// (forced onto the session), send DATA, consume a received packet, close.
pub fn smp_session(data: &[u8]) {
    let (mut session, syn) = SmpSession::open(7);
    assert_eq!(syn.kind, SmpKind::Syn);

    let mut cursor = ReadCursor::new(data);
    for _ in 0..MAX_ITEMS {
        let Ok(op) = cursor.read_u8() else {
            return;
        };
        match op % 4 {
            0 => {
                let Ok(mut header) = SmpHeader::decode(&mut cursor) else {
                    return;
                };
                header.session = session.id();
                if session.receive(&header).is_err() {
                    // The connection is closed on protocol errors.
                    return;
                }
            }
            1 => {
                let can_send = session.can_send();
                let sent = session.data(usize::from(op));
                assert_eq!(
                    sent.is_ok(),
                    can_send,
                    "DATA must be sent exactly when the window allows it"
                );
                if let Ok(header) = sent {
                    assert_eq!(header.data_len(), usize::from(op));
                }
            }
            2 => {
                if let Some(ack) = session.consumed() {
                    assert_eq!(ack.kind, SmpKind::Ack);
                }
            }
            _ => {
                let was_closed = matches!(session.state(), SmpState::FinSent | SmpState::Closed);
                assert_eq!(session.close().is_none(), was_closed, "FIN must be sent once");
            }
        }
    }
}

/// The TDS versions a token stream can be decoded with.
const VERSIONS: [TdsVersion; 6] = [
    TdsVersion::V7_0,
    TdsVersion::V7_1,
    TdsVersion::V7_2,
    TdsVersion::V7_3B,
    TdsVersion::V7_4,
    TdsVersion::V8_0,
];

/// Decodes a token stream. The first byte selects the TDS version (low bits) and the data classification
/// version (bit 7).
pub fn token_stream(data: &[u8]) {
    let Some((&selector, stream)) = data.split_first() else {
        return;
    };
    let mut decoder = TokenDecoder::new(VERSIONS[usize::from(selector & 0x0F) % VERSIONS.len()]);
    decoder.set_data_classification_version(if selector & 0x80 != 0 { 2 } else { 1 });

    let mut cursor = ReadCursor::new(stream);
    for _ in 0..MAX_ITEMS {
        if cursor.is_empty() {
            return;
        }
        let before = cursor.pos();
        match decoder.decode(&mut cursor) {
            Ok(_) => assert!(cursor.pos() > before, "a decoded token must consume input"),
            Err(e) => {
                if e.is_incomplete() {
                    // The decoder state is unchanged: retrying from the same position with the whole input gives
                    // the same answer.
                    let mut retry = ReadCursor::new(&stream[before..]);
                    let again = decoder.decode(&mut retry);
                    assert!(
                        again.as_ref().is_err_and(|e| e.is_incomplete()),
                        "an incomplete token must stay incomplete: {again:?}"
                    );
                }
                return;
            }
        }
    }
}

/// Decodes a TYPE_INFO followed by values of that type, with and without text pointers.
pub fn type_value(data: &[u8]) {
    let mut cursor = ReadCursor::new(data);
    let Ok(info) = TypeInfo::decode(&mut cursor) else {
        return;
    };
    let values = &data[cursor.pos()..];

    for text_ptr in [true, false] {
        let mut cursor = ReadCursor::new(values);
        for _ in 0..MAX_ITEMS {
            if cursor.is_empty() {
                break;
            }
            let before = cursor.pos();
            let value = if text_ptr {
                decode_value(&mut cursor, &info)
            } else {
                decode_value_no_textptr(&mut cursor, &info)
            };
            // Values of the NULL type are empty.
            if value.is_err() || cursor.pos() == before {
                break;
            }
        }
    }
}

/// Checks that re-encoding a decoded message is stable: `encode(decode(encode(decode(x)))) == encode(decode(x))`.
pub fn round_trip(data: &[u8]) {
    fn stable<T: for<'de> Decode<'de> + ironsql_core::Encode>(data: &[u8]) {
        let Ok(first) = T::decode(&mut ReadCursor::new(data)) else {
            return;
        };
        let Ok(encoded) = encode_vec(&first) else {
            return;
        };
        let second = T::decode(&mut ReadCursor::new(&encoded));
        let second = second.unwrap_or_else(|e| panic!("re-encoded {} does not decode: {e}", first.name()));
        let again = encode_vec(&second).unwrap_or_else(|e| panic!("{} encodes once only: {e}", first.name()));
        assert_eq!(encoded, again, "{} re-encoding is not stable", first.name());
    }
    stable::<PreLogin>(data);
    stable::<Login7>(data);

    // Typed values.
    let mut cursor = ReadCursor::new(data);
    let Ok(info) = TypeInfo::decode(&mut cursor) else {
        return;
    };
    let Ok(value) = decode_value(&mut cursor, &info) else {
        return;
    };
    let mut encoded = WriteBuf::new();
    if encode_value(&mut encoded, &info, &value, true).is_err() {
        return;
    }
    let decoded = decode_value(&mut ReadCursor::new(encoded.as_slice()), &info)
        .unwrap_or_else(|e| panic!("re-encoded {:?} value does not decode: {e}", info.ty));
    let mut again = WriteBuf::new();
    encode_value(&mut again, &info, &decoded, true)
        .unwrap_or_else(|e| panic!("{:?} value encodes once only: {e}", info.ty));
    assert_eq!(
        encoded.as_slice(),
        again.as_slice(),
        "{:?} value re-encoding is not stable",
        info.ty
    );
}

/// Feeds server messages to the client connection state machine. The input is a sequence of messages, each
/// prefixed with its length (u16, little endian); the first byte selects the authentication method (`% 3`: SQL
/// Server login, access token, federated authentication) and the encryption mode (`/ 3 % 4`: not supported, off,
/// on, strict).
pub fn connector(data: &[u8]) {
    let Some((&selector, mut messages)) = data.split_first() else {
        return;
    };
    let credentials = match selector % 3 {
        0 => Credentials::SqlServer {
            username: String::from("user"),
            password: String::from("password"),
        },
        1 => Credentials::AccessToken(String::from("token")),
        _ => Credentials::FederatedAuthentication {
            workflow: ironsql_pdu::login7::AdalWorkflow::Other,
        },
    };
    let encryption = match selector / 3 % 4 {
        0 => EncryptionMode::NotSupported,
        1 => EncryptionMode::Off,
        2 => EncryptionMode::On,
        _ => EncryptionMode::Strict,
    };
    let config = Config {
        credentials,
        encryption,
        ..Config::default()
    };
    let mut connector = ClientConnector::new(config, "localhost", 1433);

    let mut input = None;
    for _ in 0..64 {
        let step = match connector.step(input.take()) {
            Ok(step) => step,
            Err(_) => return,
        };
        match step {
            Step::Send(_) => {}
            Step::Receive => {
                let Some((message, rest)) = next_message(messages) else {
                    return;
                };
                messages = rest;
                input = Some(message);
            }
            Step::TlsHandshake { .. } => {
                if connector.tls_established(None).is_err() {
                    return;
                }
            }
            Step::FedAuthTokenRequired(_) => {
                if connector.provide_fed_auth_token("token").is_err() {
                    return;
                }
            }
            Step::Connected(_) => {
                assert!(connector.is_connected());
                return;
            }
        }
    }
}

fn next_message(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = data.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_le_bytes(*len)).min(rest.len());
    Some(rest.split_at(len))
}
