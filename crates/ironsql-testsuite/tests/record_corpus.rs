//! Records the fuzzing seed corpus (`fuzz/corpus`) from a real server.
//!
//! Connects without encryption through a local proxy that captures what the server sends, then splits the capture
//! into messages: the PRELOGIN and login responses seed the `connector` target, every response seeds
//! `token_stream`. Run on demand:
//!
//! ```sh
//! IRONSQL_TEST_SERVER=localhost,14330 cargo test -p ironsql-testsuite --test record_corpus -- --ignored
//! ```

#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(clippy::print_stderr, reason = "progress notices")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ironsql_tokio::pdu::rpc::ProcId;
use ironsql_tokio::pdu::types::DataType;
use ironsql_tokio::{
    Client, Config, Credentials, EncryptionMode, ParamValue, RpcCall, RpcParam, RpcProc, SqlValue, TypeInfo, TypeLength,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// Packet type of tabular results (server responses).
const TABULAR_RESULT: u8 = 0x04;
/// Token stream selector byte of the `token_stream` target for TDS 7.4.
const SELECTOR_TDS74: u8 = 4;

/// Requests whose responses are recorded, by corpus file name.
const BATCHES: &[(&str, &str)] = &[
    (
        "numeric",
        "SELECT CAST(1 AS tinyint) a, CAST(-2 AS smallint) b, -3 c, CAST(4 AS bigint) d, CAST(1 AS bit) e,
            CAST(1.5 AS real) f, CAST(-2.25 AS float) g, CAST(123.456 AS decimal(10, 3)) h,
            CAST(99999999999999999999.5 AS numeric(38, 1)) i, CAST(12.34 AS money) j, CAST(-1.5 AS smallmoney) k,
            CAST(NULL AS int) l, CAST(NULL AS decimal(5, 2)) m",
    ),
    (
        "temporal",
        "SELECT CAST('2024-02-29' AS date) a, CAST('12:34:56.1234567' AS time(7)) b,
            CAST('2024-02-29T12:34:56.123' AS datetime) c, CAST('2024-02-29T12:34:56.1234567' AS datetime2(7)) d,
            CAST('2024-02-29T12:34:56.1234567+05:30' AS datetimeoffset(7)) e,
            CAST('2024-02-29T12:34:00' AS smalldatetime) f, CAST('01:02:03' AS time(0)) g,
            CAST(NULL AS datetime2) h",
    ),
    (
        "strings",
        "SELECT CAST('abc' AS char(5)) a, CAST('abc' AS varchar(10)) b, N'h\u{e9}llo' c, CAST(N'x' AS nchar(3)) d,
            REPLICATE(CAST('a' AS varchar(max)), 9000) e, REPLICATE(CAST(N'b' AS nvarchar(max)), 5000) f,
            CAST('' AS varchar(max)) g, CAST(NULL AS nvarchar(max)) h, CAST('abc' AS varchar(10)) COLLATE Latin1_General_100_CI_AS_SC_UTF8 i",
    ),
    (
        "binary",
        "SELECT CAST(0x0102 AS binary(4)) a, CAST(0xDEADBEEF AS varbinary(10)) b,
            CAST(REPLICATE(CAST(0xAB AS varbinary(max)), 10000) AS varbinary(max)) c,
            CAST('6F9619FF-8B86-D011-B42D-00C04FC964FF' AS uniqueidentifier) d, CAST(NULL AS varbinary(max)) e",
    ),
    (
        "legacy_lobs",
        "SELECT CAST('text' AS text) a, CAST(N'ntext' AS ntext) b, CAST(0x0102 AS image) c, CAST(NULL AS text) d",
    ),
    (
        "xml_variant_udt",
        "SELECT CAST('<a b=\"1\"><c/></a>' AS xml) a, CAST(1 AS sql_variant) b, CAST(N'x' AS sql_variant) c,
            CAST(CAST(1.5 AS decimal(5, 2)) AS sql_variant) d, CAST(GETDATE() AS sql_variant) e,
            hierarchyid::Parse('/1/2/') f, geography::Point(47.65, -122.34, 4326) g",
    ),
    (
        "many_rows",
        "SELECT TOP 200 n = ROW_NUMBER() OVER (ORDER BY (SELECT NULL)), s = CAST(name AS nvarchar(100))
            FROM sys.all_objects",
    ),
    (
        "multiple_results",
        "SELECT 1 AS a; SELECT N'two' AS b, 2.5 AS c; SELECT * FROM (VALUES (1), (2)) t(n) WHERE n > 5",
    ),
    ("error", "SELECT 1 / 0"),
    ("info", "PRINT N'message'; RAISERROR(N'warning %d', 10, 1, 42)"),
    ("syntax_error", "SELECT FROM WHERE"),
    (
        "env_changes",
        "USE tempdb; SET LANGUAGE French; SET LANGUAGE us_english; BEGIN TRANSACTION; COMMIT",
    ),
    (
        "browse",
        "SET NO_BROWSETABLE ON; CREATE TABLE #browse (id int PRIMARY KEY, v nvarchar(10), ts rowversion);
            INSERT INTO #browse (id, v) VALUES (1, N'a'); SELECT v, id, ts FROM #browse FOR BROWSE;
            SET NO_BROWSETABLE OFF",
    ),
    (
        "computed_identity",
        "CREATE TABLE #c (id int IDENTITY, a int, b AS a * 2); INSERT INTO #c (a) VALUES (1), (2);
            SELECT * FROM #c ORDER BY id; UPDATE #c SET a = 3; DELETE FROM #c",
    ),
];

#[tokio::test]
#[ignore = "records the fuzzing corpus; run on demand"]
async fn record_fuzz_corpus() {
    let Ok(server) = std::env::var("IRONSQL_TEST_SERVER") else {
        eprintln!("IRONSQL_TEST_SERVER is not set: skipping");
        return;
    };
    let mut target = Config::new();
    target.set_server(&server).unwrap();
    let target = format!("{}:{}", target.host, target.port.unwrap_or(1433));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let proxy = {
        let captured = Arc::clone(&captured);
        tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect(target).await.unwrap();
            relay(client, server, captured).await;
        })
    };

    let mut config = Config::new();
    config.set_server(&format!("127.0.0.1,{port}")).unwrap();
    config.credentials = Credentials::SqlServer {
        username: std::env::var("IRONSQL_TEST_USERNAME").unwrap_or_else(|_| String::from("sa")),
        password: std::env::var("IRONSQL_TEST_PASSWORD").unwrap_or_else(|_| String::from("IronSql!Passw0rd")),
    };
    config.encryption = EncryptionMode::NotSupported;
    let mut client = Client::connect(config).await.unwrap();
    for (_, sql) in BATCHES {
        // Errors are part of the corpus.
        let _ = client.execute(sql, &[]).await;
    }
    // Output parameters (RETURNVALUE) and a return status.
    let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    call.params.push(RpcParam::new("", "SET @o = @i * 2; SELECT @o AS v"));
    call.params.push(RpcParam::new("", "@i int, @o nvarchar(20) OUTPUT"));
    call.params.push(RpcParam::new("@i", 21i32));
    call.params.push(RpcParam::output(
        "@o",
        ParamValue::Typed {
            type_info: TypeInfo {
                collation: Some(Default::default()),
                ..TypeInfo::new(DataType::NVarChar, TypeLength::UShort(40))
            },
            value: SqlValue::Null,
        },
    ));
    client.rpc(call).await.unwrap().into_procedure_output().await.unwrap();
    client.close().await.unwrap();
    proxy.await.unwrap();

    let messages = split_messages(&captured.lock().unwrap());
    // PRELOGIN response, login response, one response per batch, then the RPC response.
    assert_eq!(
        messages.len(),
        BATCHES.len() + 3,
        "unexpected number of server messages"
    );

    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let mut login = vec![0u8];
    for message in &messages[..2] {
        login.extend_from_slice(&u16::try_from(message.len()).unwrap().to_le_bytes());
        login.extend_from_slice(message);
    }
    write(&corpus.join("connector"), "sql_login", &login);
    write(&corpus.join("pdu_decode"), "prelogin_response", &messages[0]);

    let token_stream = |message: &[u8]| [&[SELECTOR_TDS74][..], message].concat();
    write(
        &corpus.join("token_stream"),
        "login_response",
        &token_stream(&messages[1]),
    );
    let names = BATCHES.iter().map(|(name, _)| *name).chain(["rpc_output"]);
    for (name, message) in names.zip(&messages[2..]) {
        write(&corpus.join("token_stream"), name, &token_stream(message));
    }
}

/// Copies both directions, capturing what the server sends.
async fn relay(mut client: TcpStream, mut server: TcpStream, captured: Arc<Mutex<Vec<u8>>>) {
    let (mut client_read, mut client_write) = client.split();
    let (mut server_read, mut server_write) = server.split();
    let upstream = async {
        let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
        let _ = server_write.shutdown().await;
    };
    let downstream = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match server_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            captured.lock().unwrap().extend_from_slice(&buf[..n]);
            if client_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = client_write.shutdown().await;
    };
    tokio::join!(upstream, downstream);
}

/// Reassembles the tabular result messages (payloads up to the end-of-message packet).
fn split_messages(mut data: &[u8]) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    let mut current = Vec::new();
    while data.len() >= 8 {
        let ty = data[0];
        let eom = data[1] & 0x01 != 0;
        let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
        assert!(len >= 8 && len <= data.len(), "truncated capture");
        if ty == TABULAR_RESULT {
            current.extend_from_slice(&data[8..len]);
            if eom {
                messages.push(core::mem::take(&mut current));
            }
        }
        data = &data[len..];
    }
    messages
}

fn write(dir: &Path, name: &str, data: &[u8]) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(name), data).unwrap();
    eprintln!("{}: {} bytes", dir.join(name).display(), data.len());
}
