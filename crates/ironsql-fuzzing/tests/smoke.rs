//! Runs the fuzzing oracles on the stable toolchain: the seed corpus and generated messages, then mutations of
//! them. Set `IRONSQL_FUZZ_ITERATIONS` to run longer and `IRONSQL_FUZZ_SEED` to explore other mutations.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use ironsql_core::{WriteBuf, encode_vec};
use ironsql_pdu::login7::Login7;
use ironsql_pdu::prelogin::PreLogin;
use ironsql_pdu::types::{Decimal, Guid, SqlValue, encode_type_info_and_value};

const DEFAULT_ITERATIONS: usize = 3_000;

/// A small deterministic generator (xorshift64*), so failures reproduce.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// Values that commonly break length and count handling.
const INTERESTING: [u64; 10] = [
    0,
    1,
    0x7F,
    0x80,
    0xFF,
    0xFFFF,
    0xFFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFE,
    0x8000,
    0x7FFF_FFFF,
];

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], data: &mut Vec<u8>) {
    for _ in 0..=rng.below(4) {
        match rng.below(8) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = rng.byte();
            }
            2 if !data.is_empty() => {
                // Overwrite an integer field (1, 2, 4 or 8 bytes) with an interesting value.
                let width = 1 << rng.below(4);
                let i = rng.below(data.len());
                let value = INTERESTING[rng.below(INTERESTING.len())].to_le_bytes();
                for (offset, byte) in value.iter().take(width).enumerate() {
                    if let Some(slot) = data.get_mut(i + offset) {
                        *slot = *byte;
                    }
                }
            }
            3 => {
                let i = rng.below(data.len() + 1);
                let extra: Vec<u8> = (0..=rng.below(16)).map(|_| rng.byte()).collect();
                data.splice(i..i, extra);
            }
            4 if !data.is_empty() => {
                let start = rng.below(data.len());
                let end = (start + 1 + rng.below(32)).min(data.len());
                data.drain(start..end);
            }
            5 => data.truncate(rng.below(data.len() + 1)),
            6 if !data.is_empty() => {
                // Duplicate a chunk.
                let start = rng.below(data.len());
                let end = (start + 1 + rng.below(64)).min(data.len());
                let chunk = data[start..end].to_vec();
                let at = rng.below(data.len() + 1);
                data.splice(at..at, chunk);
            }
            _ => {
                // Splice in part of another seed.
                let other = &seeds[rng.below(seeds.len())];
                if !other.is_empty() {
                    let start = rng.below(other.len());
                    let end = (start + 1 + rng.below(256)).min(other.len());
                    let at = rng.below(data.len() + 1);
                    data.splice(at..at, other[start..end].iter().copied());
                }
            }
        }
    }
}

fn corpus(target: &str) -> Vec<Vec<u8>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let mut seeds: Vec<Vec<u8>> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(|entry| std::fs::read(entry.ok()?.path()).ok())
                .collect()
        })
        .unwrap_or_default();
    seeds.sort();
    seeds
}

fn run(name: &str, oracle: fn(&[u8]), mut seeds: Vec<Vec<u8>>) {
    seeds.push(Vec::new());
    let iterations = std::env::var("IRONSQL_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_ITERATIONS);
    let check = |input: &[u8]| {
        if catch_unwind(AssertUnwindSafe(|| oracle(input))).is_err() {
            let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
            panic!("{name} failed on input ({} bytes): {hex}", input.len());
        }
    };

    for seed in &seeds {
        check(seed);
    }
    let seed = std::env::var("IRONSQL_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x9E37_79B9_7F4A_7C15_u64);
    let mut rng = Rng(seed ^ u64::try_from(name.len()).unwrap() | 1);
    for _ in 0..iterations {
        let mut input = seeds[rng.below(seeds.len())].clone();
        mutate(&mut rng, &seeds, &mut input);
        check(&input);
    }
}

fn values() -> Vec<SqlValue> {
    vec![
        SqlValue::Null,
        SqlValue::Bit(true),
        SqlValue::TinyInt(7),
        SqlValue::SmallInt(-300),
        SqlValue::Int(123_456),
        SqlValue::BigInt(-9_000_000_000),
        SqlValue::Real(1.5),
        SqlValue::Float(-2.25),
        SqlValue::Decimal(Decimal::new(-12_345, 2)),
        SqlValue::String(String::from("h\u{e9}llo")),
        SqlValue::String("x".repeat(5000)),
        SqlValue::Binary(vec![1, 2, 3]),
        SqlValue::Binary(vec![0xAB; 9000]),
        SqlValue::Guid(Guid([7; 16])),
        SqlValue::Xml(String::from("<a/>")),
        SqlValue::Json(String::from("{}")),
        SqlValue::Variant(Box::new(SqlValue::Int(1))),
    ]
}

/// TYPE_INFO followed by a value, for every parameter type.
fn typed_values() -> Vec<Vec<u8>> {
    values()
        .iter()
        .filter_map(|value| {
            let mut buf = WriteBuf::new();
            encode_type_info_and_value(&mut buf, value).ok()?;
            Some(buf.into_inner())
        })
        .collect()
}

fn client_messages() -> Vec<Vec<u8>> {
    let login = Login7 {
        username: String::from("user"),
        password: String::from("password"),
        database: String::from("tempdb"),
        ..Login7::default()
    };
    vec![encode_vec(&PreLogin::default()).unwrap(), encode_vec(&login).unwrap()]
}

/// The recorded seeds are valid: the oracles see whole messages, not inputs rejected up front.
#[test]
fn seeds_decode() {
    use ironsql_core::ReadCursor;
    use ironsql_pdu::TdsVersion;
    use ironsql_pdu::token::TokenDecoder;

    let streams = corpus("token_stream");
    assert!(streams.len() > 10, "the token stream corpus is missing");
    for stream in &streams {
        let mut decoder = TokenDecoder::new(TdsVersion::V7_4);
        let mut cursor = ReadCursor::new(&stream[1..]);
        let mut tokens = 0;
        while !cursor.is_empty() {
            decoder
                .decode(&mut cursor)
                .unwrap_or_else(|e| panic!("seed token {tokens} at {}: {e}", cursor.pos()));
            tokens += 1;
        }
        assert!(tokens > 0);
    }

    let login = &corpus("connector")[0];
    let mut connected = false;
    let config = ironsql_connector::Config {
        credentials: ironsql_connector::Credentials::SqlServer {
            username: String::from("user"),
            password: String::from("password"),
        },
        encryption: ironsql_connector::EncryptionMode::NotSupported,
        ..ironsql_connector::Config::default()
    };
    let mut connector = ironsql_connector::ClientConnector::new(config, "localhost", 1433);
    let mut messages = &login[1..];
    let mut input = None;
    for _ in 0..16 {
        match connector.step(input.take()).unwrap() {
            ironsql_connector::Step::Receive => {
                let len = usize::from(u16::from_le_bytes([messages[0], messages[1]]));
                input = Some(&messages[2..2 + len]);
                messages = &messages[2 + len..];
            }
            ironsql_connector::Step::TlsHandshake { .. } => connector.tls_established(None).unwrap(),
            ironsql_connector::Step::Connected(_) => {
                connected = true;
                break;
            }
            _ => {}
        }
    }
    assert!(connected, "the login seed does not complete a login");
}

#[test]
fn pdu_decode() {
    let mut seeds = corpus("pdu_decode");
    seeds.extend(client_messages());
    seeds.extend(typed_values());
    run("pdu_decode", ironsql_fuzzing::pdu_decode, seeds);
}

#[test]
fn token_stream() {
    run("token_stream", ironsql_fuzzing::token_stream, corpus("token_stream"));
}

#[test]
fn type_value() {
    run("type_value", ironsql_fuzzing::type_value, typed_values());
}

#[test]
fn round_trip() {
    let mut seeds = client_messages();
    seeds.extend(corpus("pdu_decode"));
    seeds.extend(typed_values());
    run("round_trip", ironsql_fuzzing::round_trip, seeds);
}

/// SMP operation sequences: SYN-like openings, data in both directions, acknowledgements, closings.
fn smp_scripts() -> Vec<Vec<u8>> {
    let header = |kind: u8, sequence: u32, window: u32| {
        let mut bytes = vec![0x53, kind, 7, 0];
        let length: u32 = if kind == 0x08 { 20 } else { 16 };
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&sequence.to_le_bytes());
        bytes.extend_from_slice(&window.to_le_bytes());
        bytes
    };
    let mut exchange = Vec::new();
    for sequence in 1..=6 {
        exchange.push(1); // send
        exchange.push(0); // receive DATA
        exchange.extend(header(0x08, sequence, sequence + 4));
        exchange.push(2); // consume
    }
    exchange.push(0);
    exchange.extend(header(0x02, 6, 12)); // ACK
    exchange.push(3); // close
    exchange.push(0);
    exchange.extend(header(0x04, 6, 12)); // FIN
    vec![exchange, vec![1, 1, 1, 1, 1, 2, 2, 2, 3, 3]]
}

#[test]
fn smp_session() {
    run("smp_session", ironsql_fuzzing::smp_session, smp_scripts());
}

#[test]
fn connector() {
    run("connector", ironsql_fuzzing::connector, corpus("connector"));
}
