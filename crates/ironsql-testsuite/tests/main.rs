//! Integration tests against a SQL Server instance (see the crate README).

#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(clippy::print_stderr, reason = "skip notices")]

use std::path::PathBuf;
use std::str::FromStr as _;
use std::time::Duration;

use ironsql_tokio::pdu::rpc::ProcId;
use ironsql_tokio::pdu::types::DataType;
use ironsql_tokio::{
    BulkOptions, Client, Config, Credentials, Date, DateTime2, Decimal, EncryptionMode, Error, Guid, IsolationLevel,
    NegotiatedEncryption, ParamValue, Pool, PoolOptions, QueryItem, RpcCall, RpcParam, RpcProc, SortOrder, SqlValue,
    SspiBackend, SspiCredentials, SspiPackage, TableValuedParameter, Time, TvpColumn, TypeInfo, TypeLength,
};

const DEFAULT_PASSWORD: &str = "IronSql!Passw0rd";

fn server() -> Option<String> {
    std::env::var("IRONSQL_TEST_SERVER").ok()
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn ca_path() -> Option<PathBuf> {
    let path = match env("IRONSQL_TEST_CA") {
        Some(v) if v.eq_ignore_ascii_case("none") => return None,
        Some(v) => PathBuf::from(v),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testsuite/certs/ca.crt"),
    };
    path.exists().then_some(path)
}

fn username() -> String {
    env("IRONSQL_TEST_USERNAME").unwrap_or_else(|| String::from("sa"))
}

fn password() -> String {
    env("IRONSQL_TEST_PASSWORD").unwrap_or_else(|| DEFAULT_PASSWORD.to_owned())
}

/// The Windows authentication package selected by `IRONSQL_TEST_AUTH`, or `None` for a SQL Server login.
fn sspi_package() -> Option<SspiPackage> {
    match env("IRONSQL_TEST_AUTH")?.to_ascii_lowercase().as_str() {
        "sql" => None,
        "ntlm" => Some(SspiPackage::Ntlm),
        "kerberos" => Some(SspiPackage::Kerberos),
        "negotiate" => Some(SspiPackage::Negotiate),
        other => panic!("unknown IRONSQL_TEST_AUTH `{other}`"),
    }
}

fn sspi_backend() -> SspiBackend {
    env("IRONSQL_TEST_SSPI_LIBRARY").map_or(SspiBackend::Auto, |v| v.parse().unwrap())
}

fn credentials() -> Credentials {
    match sspi_package() {
        None => Credentials::SqlServer {
            username: username(),
            password: password(),
        },
        Some(package) => Credentials::Sspi(SspiCredentials {
            package,
            backend: sspi_backend(),
            username: username(),
            password: password(),
            domain: None,
            kdc_url: env("IRONSQL_TEST_KDC"),
            kdc_proxy_certificate: env("IRONSQL_TEST_KDC_CA"),
            spn: env("IRONSQL_TEST_SPN"),
            channel_binding: false,
        }),
    }
}

/// The credentials as connection string keys.
fn credentials_connection_string() -> String {
    let quote = |v: String| format!("\"{}\"", v.replace('"', "\"\""));
    let mut out = format!("User ID={};Password={}", quote(username()), quote(password()));
    if let Some(package) = sspi_package() {
        out.push_str(&format!(";Authentication={package:?}"));
        if let Some(spn) = env("IRONSQL_TEST_SPN") {
            out.push_str(&format!(";Server SPN={spn}"));
        }
        if let Some(kdc) = env("IRONSQL_TEST_KDC") {
            out.push_str(&format!(";KDC={kdc}"));
        }
        if let Some(library) = env("IRONSQL_TEST_SSPI_LIBRARY") {
            out.push_str(&format!(";SSPI Library={library}"));
        }
    }
    out
}

/// A KDC proxy (MS-KKDCP) over plain HTTP that forwards to the realm's KDC over TCP; returns its URL and the
/// number of requests it served.
async fn kdc_proxy(kdc: String) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use picky_krb::messages::KdcProxyMessage;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/KdcProxy", listener.local_addr().unwrap());
    let served = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&served);
    tokio::spawn(async move {
        loop {
            let (mut http, _) = listener.accept().await.unwrap();
            let kdc = kdc.clone();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                let (head_len, body_len) = loop {
                    let n = http.read(&mut buf).await.unwrap();
                    assert_ne!(n, 0, "request cut short");
                    request.extend_from_slice(&buf[..n]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                        assert!(head.starts_with("post /kdcproxy "), "{head}");
                        assert!(head.contains("content-type: application/kerberos"), "{head}");
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .unwrap()
                            .trim()
                            .parse::<usize>()
                            .unwrap();
                        break (end + 4, len);
                    }
                };
                while request.len() < head_len + body_len {
                    let n = http.read(&mut buf).await.unwrap();
                    request.extend_from_slice(&buf[..n]);
                }
                let message = KdcProxyMessage::from_raw(&request[head_len..]).unwrap();
                assert!(message.target_domain.0.is_some(), "the realm is named");

                // The Kerberos message keeps its TCP length prefix, and so does the reply.
                let mut tcp = tokio::net::TcpStream::connect(&kdc).await.unwrap();
                tcp.write_all(&message.kerb_message.0.0).await.unwrap();
                let mut len = [0u8; 4];
                tcp.read_exact(&mut len).await.unwrap();
                let mut reply = len.to_vec();
                reply.resize(4 + usize::try_from(u32::from_be_bytes(len)).unwrap(), 0);
                tcp.read_exact(&mut reply[4..]).await.unwrap();

                let body = KdcProxyMessage::from_raw_kerb_message(&reply)
                    .unwrap()
                    .to_vec()
                    .unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                http.write_all(head.as_bytes()).await.unwrap();
                http.write_all(&body).await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (url, served)
}

#[tokio::test]
async fn kerberos_through_kdc_proxy() {
    if sspi_package() != Some(SspiPackage::Kerberos) {
        eprintln!("IRONSQL_TEST_AUTH is not kerberos: skipping");
        return;
    }
    let Some(mut config) = config(EncryptionMode::On) else {
        return;
    };
    let user = username();
    let Some((_, realm)) = user.split_once('@') else {
        eprintln!("IRONSQL_TEST_USERNAME is not a UPN: skipping");
        return;
    };
    let kdc = env("IRONSQL_TEST_KDC_FORWARD").unwrap_or_else(|| format!("{realm}:88"));
    let (url, served) = kdc_proxy(kdc).await;
    if let Credentials::Sspi(sspi) = &mut config.credentials {
        // The proxy is a sspi-rs feature; the system library uses the machine's Kerberos settings.
        sspi.backend = SspiBackend::Portable;
        sspi.kdc_url = Some(url);
    }
    let mut client = Client::connect(config).await.unwrap();
    let scheme: String = scalar(
        &mut client,
        "SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID",
    )
    .await;
    assert_eq!(scheme, "KERBEROS");
    // AS-REQ (twice with pre-authentication) and TGS-REQ.
    let served = served.load(std::sync::atomic::Ordering::SeqCst);
    assert!(served >= 2, "{served} KDC proxy requests");
    eprintln!("Kerberos through the KDC proxy: {served} requests");
}

fn config(encryption: EncryptionMode) -> Option<Config> {
    let Some(server) = server() else {
        eprintln!("IRONSQL_TEST_SERVER is not set: skipping");
        return None;
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();

    let mut config = Config::new();
    config.set_server(&server).unwrap();
    config.credentials = credentials();
    config.encryption = encryption;
    config.trust_server_certificate = true;
    config.application_name = String::from("ironsql-testsuite");
    Some(config)
}

async fn connect() -> Option<Client> {
    let config = config(EncryptionMode::On)?;
    Some(Client::connect(config).await.unwrap())
}

async fn connect_mars(encryption: EncryptionMode) -> Option<Client> {
    let mut config = config(encryption)?;
    config.mars = true;
    Some(Client::connect(config).await.unwrap())
}

macro_rules! client_or_skip {
    () => {
        match connect().await {
            Some(client) => client,
            None => return,
        }
    };
}

#[tokio::test]
async fn encryption_modes() {
    for (mode, expected) in [
        (EncryptionMode::On, NegotiatedEncryption::Full),
        (EncryptionMode::Off, NegotiatedEncryption::LoginOnly),
        (EncryptionMode::NotSupported, NegotiatedEncryption::None),
    ] {
        let Some(config) = config(mode) else { return };
        let mut client = Client::connect(config).await.unwrap();
        assert_eq!(client.connection_info().encryption, expected, "{mode:?}");
        assert_eq!(client.is_encrypted(), expected == NegotiatedEncryption::Full);

        let row = client
            .query(
                "SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID",
                &[],
            )
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        let encrypted: &str = row.get(0).unwrap();
        assert_eq!(encrypted == "TRUE", expected == NegotiatedEncryption::Full, "{mode:?}");
    }
}

#[tokio::test]
async fn strict_encryption() {
    // SQL Server 2022 Linux containers do not accept TDS 8.0; the 2025 image and SQL Server 2022 on Windows do.
    if env("IRONSQL_TEST_STRICT").is_none_or(|v| v == "0") {
        eprintln!("IRONSQL_TEST_STRICT is not set: skipping");
        return;
    }
    let Some(mut config) = config(EncryptionMode::Strict) else {
        return;
    };
    let ca = ca_path();
    if let Some(ca) = &ca {
        config.trust_server_certificate = false;
        config.server_certificate = Some(ca.to_string_lossy().into_owned());
        config.host_name_in_certificate = Some(String::from("localhost"));
    }

    let mut client = Client::connect(config.clone()).await.unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::Strict);
    let row = client
        .query(
            "SELECT protocol_version, encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID",
            &[],
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<&str>(1).unwrap(), "TRUE");

    if ca.is_none() {
        eprintln!("no CA certificate: skipping certificate validation");
        return;
    }
    // The certificate does not match another name.
    config.host_name_in_certificate = Some(String::from("not-the-server.example.com"));
    assert!(Client::connect(config).await.is_err());
}

#[tokio::test]
async fn certificate_validation_on_tds7() {
    let Some(ca) = ca_path() else {
        eprintln!("no CA certificate: skipping");
        return;
    };
    let Some(mut config) = config(EncryptionMode::On) else {
        return;
    };
    config.trust_server_certificate = false;
    config.server_certificate = Some(ca.to_string_lossy().into_owned());
    config.host_name_in_certificate = Some(String::from("localhost"));
    Client::connect(config.clone()).await.unwrap();

    // Without the CA, the certificate is not trusted.
    config.server_certificate = None;
    assert!(Client::connect(config).await.is_err());
}

#[tokio::test]
async fn login_failure() {
    let Some(mut config) = config(EncryptionMode::On) else {
        return;
    };
    config.credentials = Credentials::SqlServer {
        username: String::from("sa"),
        password: String::from("wrong password"),
    };
    let error = Client::connect(config).await.unwrap_err();
    assert_eq!(error.code(), Some(18456), "{error}");
}

#[tokio::test]
async fn connection_string() {
    let Some(server) = server() else { return };
    let credentials = credentials_connection_string();
    let mut client = Client::connect_str(&format!(
        "Server=tcp:{server};Database=tempdb;{credentials};Encrypt=Optional;TrustServerCertificate=true;Packet Size=8000;Application Name=cs-test"
    ))
    .await
    .unwrap();
    assert_eq!(client.database(), Some("tempdb"));
    assert_eq!(client.connection_info().packet_size, 8000);
    let row = client
        .query("SELECT APP_NAME()", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<&str>(0).unwrap(), "cs-test");
}

#[tokio::test]
async fn server_info_and_features() {
    let client = client_or_skip!();
    let info = client.connection_info();
    assert!(info.login_ack.major >= 16);
    assert!(info.tds_version().is_7_4_or_later());
    assert!(info.utf8_enabled());
}

#[tokio::test]
async fn literal_types() {
    let mut client = client_or_skip!();
    let row = client
        .query(
            "SELECT
                CAST(1 AS tinyint), CAST(-2 AS smallint), CAST(3 AS int), CAST(-4 AS bigint), CAST(1 AS bit),
                CAST(1.5 AS real), CAST(-2.25 AS float), CAST('123.4500' AS decimal(10,4)),
                CAST('-98765432109876543210.0123456789' AS decimal(38,10)), CAST(12.3456 AS money),
                CAST(-1.5 AS smallmoney), CAST('6F9619FF-8B86-D011-B42D-00C04FC964FF' AS uniqueidentifier),
                N'héllo wörld', 'ascii', CAST('2024-02-29' AS date), CAST('13:14:15.1234567' AS time(7)),
                CAST('2024-02-29T13:14:15.1234567' AS datetime2(7)),
                CAST('2024-02-29T13:14:15.123+02:00' AS datetimeoffset(3)),
                CAST('2024-02-29T13:14:15.997' AS datetime), CAST('2024-02-29T13:14:00' AS smalldatetime),
                CAST(0x0102FF AS varbinary(10)), CAST('<a>b</a>' AS xml), CAST(42 AS sql_variant),
                CAST(NULL AS int), CAST(NULL AS nvarchar(10)), N'', 0x",
            &[],
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();

    assert_eq!(row.get::<u8>(0).unwrap(), 1);
    assert_eq!(row.get::<i16>(1).unwrap(), -2);
    assert_eq!(row.get::<i32>(2).unwrap(), 3);
    assert_eq!(row.get::<i64>(3).unwrap(), -4);
    assert!(row.get::<bool>(4).unwrap());
    assert!((row.get::<f32>(5).unwrap() - 1.5).abs() < f32::EPSILON);
    assert!((row.get::<f64>(6).unwrap() + 2.25).abs() < f64::EPSILON);
    assert_eq!(row.get::<Decimal>(7).unwrap().to_string(), "123.4500");
    assert_eq!(
        row.get::<Decimal>(8).unwrap().to_string(),
        "-98765432109876543210.0123456789"
    );
    assert_eq!(row.get::<Decimal>(9).unwrap().to_string(), "12.3456");
    assert_eq!(row.get::<Decimal>(10).unwrap().to_string(), "-1.5000");
    assert_eq!(
        row.get::<Guid>(11).unwrap(),
        Guid::from_str("6F9619FF-8B86-D011-B42D-00C04FC964FF").unwrap()
    );
    assert_eq!(row.get::<&str>(12).unwrap(), "héllo wörld");
    assert_eq!(row.get::<&str>(13).unwrap(), "ascii");
    assert_eq!(row.get::<Date>(14).unwrap(), Date::from_ymd(2024, 2, 29).unwrap());
    assert_eq!(row.get::<Time>(15).unwrap().to_string(), "13:14:15.1234567");
    assert_eq!(
        row.get::<DateTime2>(16).unwrap().to_string(),
        "2024-02-29 13:14:15.1234567"
    );
    assert_eq!(row.value(17).unwrap().to_string(), "2024-02-29 13:14:15.123 +02:00");
    assert_eq!(
        row.get::<DateTime2>(18).unwrap().to_string(),
        "2024-02-29 13:14:15.9966667"
    );
    assert_eq!(row.get::<DateTime2>(19).unwrap().to_string(), "2024-02-29 13:14:00");
    assert_eq!(row.get::<&[u8]>(20).unwrap(), &[1, 2, 0xFF]);
    assert_eq!(row.get::<&str>(21).unwrap(), "<a>b</a>");
    assert_eq!(row.get::<i32>(22).unwrap(), 42);
    assert_eq!(row.get::<Option<i32>>(23).unwrap(), None);
    assert_eq!(row.get::<Option<&str>>(24).unwrap(), None);
    assert_eq!(row.get::<&str>(25).unwrap(), "");
    assert_eq!(row.get::<&[u8]>(26).unwrap(), &[] as &[u8]);
}

#[tokio::test]
async fn parameters_roundtrip() {
    let mut client = client_or_skip!();
    let long_text = "x".repeat(10_000);
    let long_binary = vec![0xABu8; 20_000];
    let guid = Guid::from_str("6F9619FF-8B86-D011-B42D-00C04FC964FF").unwrap();
    let decimal = Decimal::from_str("-12345.6789").unwrap();
    let date = Date::from_ymd(1999, 12, 31).unwrap();
    let datetime = DateTime2::new(date, Time::from_hms_nano(23, 59, 59, 999_999_900).unwrap());
    let none: Option<i32> = None;

    let row = client
        .query(
            "SELECT @P1, @P2, @P3, @P4, @P5, @P6, @P7, @P8, @P9, @P10, @P11, @P12, @P13, @P14",
            &[
                &true,
                &255u8,
                &-32768i16,
                &i32::MIN,
                &i64::MAX,
                &0.5f32,
                &1e300f64,
                &"unicode ✓",
                &long_text,
                &long_binary,
                &guid,
                &decimal,
                &datetime,
                &none,
            ],
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();

    assert!(row.get::<bool>(0).unwrap());
    assert_eq!(row.get::<u8>(1).unwrap(), 255);
    assert_eq!(row.get::<i16>(2).unwrap(), -32768);
    assert_eq!(row.get::<i32>(3).unwrap(), i32::MIN);
    assert_eq!(row.get::<i64>(4).unwrap(), i64::MAX);
    assert!((row.get::<f32>(5).unwrap() - 0.5).abs() < f32::EPSILON);
    assert!((row.get::<f64>(6).unwrap() - 1e300).abs() < 1e285);
    assert_eq!(row.get::<&str>(7).unwrap(), "unicode ✓");
    assert_eq!(row.get::<&str>(8).unwrap(), long_text);
    assert_eq!(row.get::<&[u8]>(9).unwrap(), long_binary.as_slice());
    assert_eq!(row.get::<Guid>(10).unwrap(), guid);
    assert_eq!(row.get::<Decimal>(11).unwrap().to_string(), "-12345.6789");
    assert_eq!(row.get::<DateTime2>(12).unwrap(), datetime);
    assert_eq!(row.get::<Option<i32>>(13).unwrap(), None);
}

#[tokio::test]
async fn multiple_result_sets_and_counts() {
    let mut client = client_or_skip!();
    let results = client
        .simple_query("SELECT 1 AS a UNION ALL SELECT 2; SELECT 'x' AS b; SELECT TOP 0 1 AS c")
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].len(), 2);
    assert_eq!(results[0][1].get::<i32>("a").unwrap(), 2);
    assert_eq!(results[1][0].get::<&str>("B").unwrap(), "x");
    assert!(results[2].is_empty());

    let result = client
        .execute(
            "CREATE TABLE #t (id int); INSERT INTO #t VALUES (1), (2), (3); UPDATE #t SET id = id + 1 WHERE id > 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(result.rows_affected, vec![3, 2]);
}

#[tokio::test]
async fn large_result_streaming() {
    let mut client = client_or_skip!();
    let mut stream = client
        .simple_query(
            "SELECT TOP 50000 a.object_id, a.name, REPLICATE(N'z', 100) AS pad
             FROM sys.all_objects a CROSS JOIN sys.all_objects b",
        )
        .await
        .unwrap();
    let mut count = 0;
    while let Some(row) = stream.next_row().await.unwrap() {
        assert_eq!(row.get::<&str>("pad").unwrap().len(), 100);
        count += 1;
    }
    assert_eq!(count, 50_000);
}

#[tokio::test]
async fn partially_read_response_is_discarded() {
    let mut client = client_or_skip!();
    let mut stream = client
        .simple_query("SELECT TOP 10000 a.name FROM sys.all_objects a CROSS JOIN sys.all_objects b")
        .await
        .unwrap();
    stream.next_row().await.unwrap().unwrap();
    drop(stream);

    let row = client
        .query("SELECT 42", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 42);
}

#[tokio::test]
async fn server_errors_and_messages() {
    let mut client = client_or_skip!();
    let error = client.execute("SELECT 1 +", &[]).await.unwrap_err();
    assert_eq!(error.code(), Some(102), "{error}");

    let error = client.execute("SELECT 1/0", &[]).await.unwrap_err();
    assert_eq!(error.code(), Some(8134), "{error}");

    let result = client.execute("PRINT 'hello from the server'", &[]).await.unwrap();
    assert_eq!(result.messages.len(), 1);
    assert_eq!(result.messages[0].message, "hello from the server");

    // The connection is still usable.
    let row = client
        .query("SELECT 1", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 1);
}

#[tokio::test]
async fn stored_procedure_with_output_parameters() {
    let mut client = client_or_skip!();
    client
        .execute(
            "CREATE PROCEDURE #double @a int, @b int OUTPUT, @s nvarchar(20) OUTPUT AS
             BEGIN SELECT @a AS input; SET @b = @a * 2; SET @s = N'done'; RETURN 7; END",
            &[],
        )
        .await
        .unwrap();

    let mut call = RpcCall::new(RpcProc::Name("#double".into()));
    call.params.push(RpcParam::new("@a", 21));
    call.params
        .push(RpcParam::output("@b", ParamValue::Value(SqlValue::Int(0))));
    call.params.push(RpcParam::output(
        "@s",
        ParamValue::Typed {
            type_info: TypeInfo {
                collation: Some(Default::default()),
                ..TypeInfo::new(DataType::NVarChar, TypeLength::UShort(40))
            },
            value: SqlValue::Null,
        },
    ));

    let output = client.rpc(call).await.unwrap().into_procedure_output().await.unwrap();
    assert_eq!(output.return_status, Some(7));
    assert_eq!(output.results.len(), 1);
    assert_eq!(output.results[0][0].get::<i32>("input").unwrap(), 21);
    assert_eq!(output.output_param("b").unwrap().value, SqlValue::Int(42));
    assert_eq!(
        output.output_param("@s").unwrap().value,
        SqlValue::String(String::from("done"))
    );
}

#[tokio::test]
async fn transactions() {
    let mut client = client_or_skip!();
    client.execute("CREATE TABLE #tx (id int)", &[]).await.unwrap();

    client.begin_transaction(IsolationLevel::Unchanged).await.unwrap();
    assert!(client.in_transaction());
    client.execute("INSERT INTO #tx VALUES (1)", &[]).await.unwrap();
    client.rollback().await.unwrap();
    assert!(!client.in_transaction());

    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.execute("INSERT INTO #tx VALUES (2)", &[]).await.unwrap();
    client.save_transaction("sp1").await.unwrap();
    client.execute("INSERT INTO #tx VALUES (3)", &[]).await.unwrap();
    client.rollback_to("sp1").await.unwrap();
    assert!(client.in_transaction());
    client.commit().await.unwrap();
    assert!(!client.in_transaction());

    let rows = client
        .query("SELECT id FROM #tx ORDER BY id", &[])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    let ids: Vec<i32> = rows.iter().map(|r| r.get(0).unwrap()).collect();
    assert_eq!(ids, vec![2]);

    // Transactions started with T-SQL are tracked too.
    client.execute("BEGIN TRANSACTION", &[]).await.unwrap();
    assert!(client.in_transaction());
    client.execute("COMMIT", &[]).await.unwrap();
    assert!(!client.in_transaction());
}

#[tokio::test]
async fn bulk_insert() {
    let mut client = client_or_skip!();
    client
        .execute(
            "CREATE TABLE #bulk (id int IDENTITY PRIMARY KEY, n bigint NOT NULL, s nvarchar(50) NULL,
             d decimal(18,2) NULL, t datetime2 NULL, big nvarchar(max) NULL, flag bit NOT NULL)",
            &[],
        )
        .await
        .unwrap();

    let mut bulk = client.bulk_insert("#bulk").await.unwrap();
    assert_eq!(bulk.columns().len(), 6);
    let big = "b".repeat(9000);
    for i in 0..5000i64 {
        bulk.send(&[
            SqlValue::BigInt(i),
            if i % 2 == 0 {
                SqlValue::String(format!("row {i}"))
            } else {
                SqlValue::Null
            },
            SqlValue::Decimal(Decimal::new(i128::from(i) * 100 + 25, 2)),
            SqlValue::Null,
            if i == 0 {
                SqlValue::String(big.clone())
            } else {
                SqlValue::Null
            },
            SqlValue::Bit(i % 3 == 0),
        ])
        .await
        .unwrap();
    }
    assert_eq!(bulk.finalize().await.unwrap(), 5000);

    let row = client
        .query(
            "SELECT COUNT(*), SUM(n), COUNT(s), SUM(d), MAX(LEN(big)), SUM(CAST(flag AS int)) FROM #bulk",
            &[],
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 5000);
    assert_eq!(row.get::<i64>(1).unwrap(), 4999 * 5000 / 2);
    assert_eq!(row.get::<i32>(2).unwrap(), 2500);
    assert_eq!(row.get::<Decimal>(3).unwrap().to_string(), "12498750.00");
    assert_eq!(row.get::<i64>(4).unwrap(), 9000);
    assert_eq!(row.get::<i32>(5).unwrap(), 1667);
}

#[tokio::test]
async fn table_valued_parameter() {
    let Some(mut config) = config(EncryptionMode::On) else {
        return;
    };
    config.database = Some(String::from("tempdb"));
    let mut client = Client::connect(config).await.unwrap();

    let type_name = format!("IdList_{}", std::process::id());
    client
        .execute(
            &format!("CREATE TYPE dbo.{type_name} AS TABLE (id int NOT NULL, label nvarchar(20) NULL)"),
            &[],
        )
        .await
        .unwrap();

    let mut tvp = TableValuedParameter::new(
        type_name.clone(),
        vec![
            TvpColumn {
                type_info: TypeInfo::new(DataType::IntN, TypeLength::Byte(4)),
                nullable: false,
                default: false,
            },
            TvpColumn {
                type_info: TypeInfo {
                    collation: Some(Default::default()),
                    ..TypeInfo::new(DataType::NVarChar, TypeLength::UShort(40))
                },
                nullable: true,
                default: false,
            },
        ],
    );
    tvp.schema = String::from("dbo");
    tvp.rows = (1..=10)
        .map(|i| vec![SqlValue::Int(i), SqlValue::String(format!("#{i}"))])
        .collect();

    let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    call.params
        .push(RpcParam::new("", "SELECT SUM(id), MAX(label) FROM @list"));
    call.params
        .push(RpcParam::new("", format!("@list dbo.{type_name} READONLY")));
    call.params.push(RpcParam {
        name: String::from("@list"),
        status: Default::default(),
        value: ParamValue::Table(tvp),
    });

    let rows = client.rpc(call).await.unwrap().into_first_result().await;
    client
        .execute(&format!("DROP TYPE dbo.{type_name}"), &[])
        .await
        .unwrap();
    let rows = rows.unwrap();
    assert_eq!(rows[0].get::<i32>(0).unwrap(), 55);
    assert_eq!(rows[0].get::<&str>(1).unwrap(), "#9");
}

#[tokio::test]
async fn command_timeout_and_cancel() {
    let mut client = client_or_skip!();
    client.set_command_timeout(Some(Duration::from_secs(1)));
    let error = client
        .simple_query("WAITFOR DELAY '00:00:10'; SELECT 1")
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Timeout), "{error}");

    client.set_command_timeout(None);
    let row = client
        .query("SELECT 2", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 2);

    // Explicit cancellation of a running query.
    let mut stream = client
        .simple_query("SELECT TOP 100000 a.name FROM sys.all_objects a CROSS JOIN sys.all_objects b")
        .await
        .unwrap();
    stream.next_row().await.unwrap().unwrap();
    stream.cancel().await.unwrap();
    let row = client
        .query("SELECT 3", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 3);
}

#[tokio::test]
async fn reset_connection() {
    let mut client = client_or_skip!();
    client.execute("SET CONTEXT_INFO 0x0102", &[]).await.unwrap();
    client.reset_connection();
    let row = client
        .query("SELECT CONTEXT_INFO()", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<Option<&[u8]>>(0).unwrap(), None);
}

#[tokio::test]
async fn database_change_is_tracked() {
    let mut client = client_or_skip!();
    client.execute("USE tempdb", &[]).await.unwrap();
    assert_eq!(client.database(), Some("tempdb"));
    let mut stream = client.simple_query("USE master; SELECT DB_NAME()").await.unwrap();
    let mut name = None;
    while let Some(item) = stream.try_next().await.unwrap() {
        if let QueryItem::Row(row) = item {
            name = Some(row.get::<String>(0).unwrap());
        }
    }
    assert_eq!(name.as_deref(), Some("master"));
    assert_eq!(client.database(), Some("master"));
}

#[tokio::test]
async fn json_and_vector_types() {
    let mut client = client_or_skip!();
    if client.connection_info().login_ack.major < 17 {
        eprintln!("json and vector need SQL Server 2025: skipping");
        return;
    }
    let row = client
        .query(
            "SELECT CAST(N'{\"a\":1}' AS json), CAST('[1, 2.5, -3]' AS vector(3)), @P1",
            &[&ironsql_tokio::Vector {
                element_type: ironsql_tokio::pdu::types::VectorElementType::Float32,
                values: vec![0.25, 4.0],
            }],
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<&str>(0).unwrap(), "{\"a\":1}");
    assert_eq!(
        row.get::<ironsql_tokio::Vector>(1).unwrap().values,
        vec![1.0, 2.5, -3.0]
    );
    assert_eq!(row.get::<ironsql_tokio::Vector>(2).unwrap().values, vec![0.25, 4.0]);
}

#[tokio::test]
async fn integrated_authentication() {
    let Some(package) = sspi_package() else {
        eprintln!("IRONSQL_TEST_AUTH does not select Windows authentication: skipping");
        return;
    };
    // Both libraries in one process: the library is chosen for each connection.
    let mut backends = vec![SspiBackend::Portable];
    if SspiBackend::system_available() {
        backends.push(SspiBackend::System);
    }
    for (backend, encryption, channel_binding) in backends.into_iter().flat_map(|backend| {
        [
            (backend, EncryptionMode::On, false),
            (backend, EncryptionMode::On, true),
            (backend, EncryptionMode::Off, false),
        ]
    }) {
        let Some(mut config) = config(encryption) else { return };
        if let Credentials::Sspi(sspi) = &mut config.credentials {
            sspi.backend = backend;
            sspi.channel_binding = channel_binding;
        }
        let mut client = Client::connect(config).await.unwrap();
        let row = client
            .query(
                "SELECT auth_scheme, SUSER_SNAME() FROM sys.dm_exec_connections WHERE session_id = @@SPID",
                &[],
            )
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        let scheme: &str = row.get(0).unwrap();
        match package {
            SspiPackage::Ntlm => assert_eq!(scheme, "NTLM"),
            SspiPackage::Kerberos => assert_eq!(scheme, "KERBEROS"),
            SspiPackage::Negotiate => assert!(matches!(scheme, "NTLM" | "KERBEROS"), "{scheme}"),
        }
        eprintln!(
            "{backend:?} {encryption:?} channel_binding={channel_binding}: {scheme} as {}",
            row.get::<&str>(1).unwrap()
        );
    }
}

#[tokio::test]
async fn bulk_insert_options() {
    let mut client = client_or_skip!();
    client
        .execute(
            "CREATE TABLE #opts (id int IDENTITY PRIMARY KEY, a nvarchar(10) NULL DEFAULT N'dflt',
                b int NOT NULL CHECK (b >= 0), c int NULL)",
            &[],
        )
        .await
        .unwrap();

    // Identity values kept, NULLs kept over defaults, hints accepted.
    let options = BulkOptions {
        keep_identity: true,
        keep_nulls: true,
        table_lock: true,
        check_constraints: true,
        fire_triggers: true,
        order: vec![(String::from("id"), SortOrder::Ascending)],
        rows_per_batch: Some(2),
        kilobytes_per_batch: Some(64),
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("#opts", &options).await.unwrap();
    assert_eq!(bulk.columns().len(), 4);
    bulk.send(&[SqlValue::Int(10), SqlValue::Null, SqlValue::Int(1), SqlValue::Int(7)])
        .await
        .unwrap();
    bulk.send(&[SqlValue::Int(20), SqlValue::from("x"), SqlValue::Int(2), SqlValue::Null])
        .await
        .unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 2);

    // A subset of columns in another order; without KEEP_NULLS the default applies.
    let options = BulkOptions {
        columns: Some(vec![String::from("B"), String::from("a")]),
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("#opts", &options).await.unwrap();
    bulk.send(&[SqlValue::Int(3), SqlValue::Null]).await.unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 1);

    let rows = client
        .query("SELECT id, a, b, c FROM #opts ORDER BY b", &[])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    let values: Vec<(i32, Option<String>, i32, Option<i32>)> = rows
        .iter()
        .map(|r| {
            (
                r.get(0).unwrap(),
                r.get(1).unwrap(),
                r.get(2).unwrap(),
                r.get(3).unwrap(),
            )
        })
        .collect();
    assert_eq!(values[0], (10, None, 1, Some(7)));
    assert_eq!(values[1], (20, Some(String::from("x")), 2, None));
    assert_eq!(values[2].1.as_deref(), Some("dflt"));
    assert!(values[2].0 > 20, "generated identity {}", values[2].0);

    // CHECK_CONSTRAINTS rejects rows breaking a constraint.
    let options = BulkOptions {
        columns: Some(vec![String::from("b")]),
        check_constraints: true,
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("#opts", &options).await.unwrap();
    bulk.send(&[SqlValue::Int(-1)]).await.unwrap();
    assert!(bulk.finalize().await.is_err());

    // Unknown and generated columns are refused before anything is sent.
    let options = BulkOptions {
        columns: Some(vec![String::from("missing")]),
        ..BulkOptions::default()
    };
    assert!(matches!(
        client.bulk_insert_with("#opts", &options).await,
        Err(Error::Usage(_))
    ));
    let options = BulkOptions {
        columns: Some(vec![String::from("id")]),
        ..BulkOptions::default()
    };
    assert!(matches!(
        client.bulk_insert_with("#opts", &options).await,
        Err(Error::Usage(_))
    ));
    client.execute("SELECT 1", &[]).await.unwrap();
}

#[tokio::test]
async fn prepared_statements() {
    let mut client = client_or_skip!();
    let statement = client.prepare("SELECT @P1 + 1 AS v");
    assert!(!client.is_prepared(&statement));

    let value = |rows: Vec<ironsql_tokio::Row>| rows[0].get::<i32>(0).unwrap();
    let rows = client
        .query_prepared(&statement, &[&1i32])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    assert_eq!(value(rows), 2);
    assert!(client.is_prepared(&statement));

    // Executed by handle; the handle never shows up as an output parameter.
    let output = client
        .query_prepared(&statement, &[&41i32])
        .await
        .unwrap()
        .into_procedure_output()
        .await
        .unwrap();
    assert!(output.output.is_empty(), "{:?}", output.output);
    assert_eq!(output.results[0][0].get::<i32>(0).unwrap(), 42);

    // Another parameter type prepares again.
    let rows = client
        .query_prepared(&statement, &[&Decimal::new(15, 1)])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    assert_eq!(rows[0].get::<Decimal>(0).unwrap().to_string(), "2.5");

    // A response dropped before its end still records the handle.
    let other = client.prepare("SELECT n FROM (VALUES (1), (2), (3)) t(n) WHERE n >= @P1");
    drop(client.query_prepared(&other, &[&1i32]).await.unwrap());
    client.execute("SELECT 1", &[]).await.unwrap();
    assert!(client.is_prepared(&other));
    let rows = client
        .query_prepared(&other, &[&2i32])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);

    // A runtime error keeps the statement usable.
    let divide = client.prepare("SELECT 10 / @P1");
    assert!(
        client
            .query_prepared(&divide, &[&0i32])
            .await
            .unwrap()
            .into_first_result()
            .await
            .is_err()
    );
    let rows = client
        .query_prepared(&divide, &[&5i32])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    assert_eq!(value(rows), 2);

    // DML through execute_prepared.
    client.execute("CREATE TABLE #p (n int)", &[]).await.unwrap();
    let insert = client.prepare("INSERT INTO #p VALUES (@P1), (@P1 + 1)");
    for n in [1i32, 10] {
        let result = client.execute_prepared(&insert, &[&n]).await.unwrap();
        assert_eq!(result.total(), 2);
    }

    // A reset releases the plans on the server; the statement is prepared again.
    client.reset_connection();
    assert!(!client.is_prepared(&statement));
    let rows = client
        .query_prepared(&statement, &[&1i32])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    assert_eq!(value(rows), 2);

    // Unprepared explicitly, then used on another connection.
    client.unprepare(&statement).await.unwrap();
    assert!(!client.is_prepared(&statement));
    let mut second = client_or_skip!();
    let rows = second
        .query_prepared(&statement, &[&9i32])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    assert_eq!(value(rows), 10);
    assert!(second.is_prepared(&statement));
    assert!(!client.is_prepared(&statement));
}

async fn scalar<T: for<'a> ironsql_tokio::FromSql<'a>>(client: &mut Client, sql: &str) -> T {
    let row = client.query(sql, &[]).await.unwrap().into_row().await.unwrap().unwrap();
    row.get::<T>(0).unwrap()
}

#[tokio::test]
async fn mars_sessions() {
    let mut modes = vec![EncryptionMode::On, EncryptionMode::Off];
    if env("IRONSQL_TEST_STRICT").is_some() {
        modes.push(EncryptionMode::Strict);
    }
    for encryption in modes {
        let Some(mut first) = connect_mars(encryption).await else {
            return;
        };
        assert!(first.is_mars());
        assert_eq!(
            first.is_encrypted(),
            encryption != EncryptionMode::Off,
            "{encryption:?}"
        );
        let mut second = first.new_session().unwrap();

        // One server process: temporary tables are shared.
        let spid: i16 = scalar(&mut first, "SELECT @@SPID").await;
        assert_eq!(scalar::<i16>(&mut second, "SELECT @@SPID").await, spid);
        first.execute("CREATE TABLE #mars (n int)", &[]).await.unwrap();

        // A large result is read in part on the first session while the second runs its own requests: the
        // server keeps the first one suspended (flow control) until it is read again.
        let mut stream = first
            .query(
                "SELECT TOP 20000 a.object_id, REPLICATE(N'x', 100) AS pad
                 FROM sys.all_objects a CROSS JOIN sys.all_objects b",
                &[],
            )
            .await
            .unwrap();
        let mut rows = 0;
        while rows < 10 {
            if let QueryItem::Row(_) = stream.try_next().await.unwrap().unwrap() {
                rows += 1;
            }
        }
        for n in 0..5 {
            if encryption == EncryptionMode::Strict {
                // SQL Server 2022 RTM rejects RPC requests over TDS 8.0 (so does ODBC Driver 18 there).
                second
                    .execute(&format!("INSERT INTO #mars VALUES ({n})"), &[])
                    .await
                    .unwrap();
            } else {
                second.execute("INSERT INTO #mars VALUES (@P1)", &[&n]).await.unwrap();
            }
        }
        assert_eq!(scalar::<i32>(&mut second, "SELECT COUNT(*) FROM #mars").await, 5);
        while let Some(item) = stream.try_next().await.unwrap() {
            if let QueryItem::Row(_) = item {
                rows += 1;
            }
        }
        assert_eq!(rows, 20000);

        // The transaction is shared by the sessions.
        first.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
        assert!(second.in_transaction());
        second.execute("INSERT INTO #mars VALUES (100)", &[]).await.unwrap();
        first.rollback().await.unwrap();
        assert!(!second.in_transaction());
        assert_eq!(scalar::<i32>(&mut second, "SELECT COUNT(*) FROM #mars").await, 5);

        // A request larger than the send window (bulk load over many packets).
        let mut bulk = second.bulk_insert("#mars").await.unwrap();
        for n in 0..20_000 {
            bulk.send(&[SqlValue::Int(n)]).await.unwrap();
        }
        assert_eq!(bulk.finalize().await.unwrap(), 20_000);
        assert_eq!(scalar::<i32>(&mut first, "SELECT COUNT(*) FROM #mars").await, 20_005);

        // Sessions on concurrent tasks.
        let tasks: Vec<_> = (0..8)
            .map(|i| {
                let mut session = first.new_session().unwrap();
                tokio::spawn(async move {
                    for j in 0..20 {
                        let value: i32 = scalar(&mut session, &format!("SELECT {i} * 1000 + {j}")).await;
                        assert_eq!(value, i * 1000 + j);
                    }
                    session.close().await.unwrap();
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }

        // Cancelling a request in one session leaves the others alone.
        second.set_command_timeout(Some(Duration::from_millis(500)));
        let error = second
            .simple_query("WAITFOR DELAY '00:00:10'; SELECT 1")
            .await
            .unwrap()
            .into_results()
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Timeout), "{error}");
        second.set_command_timeout(None);
        assert_eq!(scalar::<i32>(&mut second, "SELECT 7").await, 7);
        assert_eq!(scalar::<i32>(&mut first, "SELECT 8").await, 8);

        // Closing a session keeps the connection; so does dropping the first one.
        second.close().await.unwrap();
        let mut third = first.new_session().unwrap();
        drop(first);
        assert_eq!(scalar::<i16>(&mut third, "SELECT @@SPID").await, spid);
    }

    // Without MARS there is a single session.
    let client = client_or_skip!();
    assert!(!client.is_mars());
    assert!(matches!(client.new_session(), Err(Error::Usage(_))));
}

#[tokio::test]
async fn connection_pool() {
    let Some(config) = config(EncryptionMode::On) else {
        return;
    };
    let options = PoolOptions {
        max_size: 3,
        checkout_timeout: Duration::from_millis(500),
        ..PoolOptions::default()
    };
    let pool = Pool::new(config, options);

    // Session state does not leak to the next user of a connection.
    let mut first = pool.get().await.unwrap();
    let spid: i16 = scalar(&mut first, "SELECT @@SPID").await;
    first
        .simple_query("CREATE TABLE #pooled (n int); SET CONTEXT_INFO 0x01; BEGIN TRANSACTION")
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    assert_eq!(scalar::<i32>(&mut first, "SELECT @@TRANCOUNT").await, 1);
    drop(first);
    assert_eq!(pool.status().idle, 1);

    let mut second = pool.get().await.unwrap();
    assert_eq!(
        scalar::<i16>(&mut second, "SELECT @@SPID").await,
        spid,
        "the connection is reused"
    );
    assert_eq!(scalar::<i32>(&mut second, "SELECT @@TRANCOUNT").await, 0);
    assert_eq!(
        scalar::<i32>(
            &mut second,
            "SELECT CASE WHEN OBJECT_ID('tempdb..#pooled') IS NULL THEN 1 ELSE 0 END"
        )
        .await,
        1
    );
    assert_eq!(
        scalar::<i32>(&mut second, "SELECT CASE WHEN CONTEXT_INFO() IS NULL THEN 1 ELSE 0 END").await,
        1
    );
    // Transactions still work after the reset.
    second.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    assert_eq!(scalar::<i32>(&mut second, "SELECT @@TRANCOUNT").await, 1);
    second.commit().await.unwrap();

    // A response left unread is cancelled before the connection is handed out again.
    {
        let mut stream = second
            .simple_query("SELECT TOP (50000) a.object_id FROM sys.all_objects a CROSS JOIN sys.all_objects b")
            .await
            .unwrap();
        assert!(stream.next_row().await.unwrap().is_some());
    }
    drop(second);
    let mut third = pool.get().await.unwrap();
    assert_eq!(scalar::<i32>(&mut third, "SELECT 42").await, 42);

    // At most max_size connections: the next caller waits, then times out.
    let mut held = vec![third, pool.get().await.unwrap(), pool.get().await.unwrap()];
    assert_eq!(pool.status().open, 3);
    assert!(matches!(pool.get().await, Err(Error::Timeout)));
    let waiter = tokio::spawn({
        let pool = pool.clone();
        async move { scalar::<i32>(&mut pool.get().await.unwrap(), "SELECT 7").await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    held.pop();
    assert_eq!(waiter.await.unwrap(), 7);
    drop(held);

    // Many tasks share the connections.
    let tasks = (0..16)
        .map(|n| {
            let pool = pool.clone();
            tokio::spawn(async move {
                for _ in 0..5 {
                    let mut client = pool.get().await.unwrap();
                    let value: i32 = scalar(&mut client, &format!("SELECT {n}")).await;
                    assert_eq!(value, n);
                }
            })
        })
        .collect::<Vec<_>>();
    for task in tasks {
        task.await.unwrap();
    }
    assert!(pool.status().open <= 3);

    // A connection the server closed is not handed out.
    let mut victim = pool.get().await.unwrap();
    let victim_spid: i16 = scalar(&mut victim, "SELECT @@SPID").await;
    drop(victim);
    let mut killer = connect().await.unwrap();
    killer
        .simple_query(&format!("KILL {victim_spid}"))
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    for _ in 0..3 {
        let mut client = pool.get().await.unwrap();
        assert_ne!(scalar::<i16>(&mut client, "SELECT @@SPID").await, victim_spid);
    }

    // Detached and discarded connections leave the pool.
    pool.clear();
    let client = pool.get().await.unwrap();
    assert_eq!(pool.status().open, 1);
    let mut detached = client.detach();
    assert_eq!(pool.status().open, 0);
    assert_eq!(scalar::<i32>(&mut detached, "SELECT 1").await, 1);
    pool.get().await.unwrap().discard();
    assert_eq!(pool.status().open, 0);
}

#[tokio::test]
async fn connection_resiliency() {
    let (Some(mut client), Some(mut admin)) = (connect().await, connect().await) else {
        return;
    };
    assert!(client.is_recoverable(), "the server acknowledged session recovery");
    client
        .simple_query("USE tempdb; SET ANSI_NULLS OFF")
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    let spid: i16 = scalar(&mut client, "SELECT @@SPID").await;
    // SPIDs are reused: the login time tells sessions apart.
    const LOGIN_TIME: &str =
        "SELECT CONVERT(varchar(30), login_time, 126) FROM sys.dm_exec_sessions WHERE session_id = @@SPID";
    let login_time: String = scalar(&mut client, LOGIN_TIME).await;
    assert!(client.is_recoverable());

    // The session dies while idle, as in a failover: the next request runs on a new connection with the same
    // database and SET options.
    admin
        .simple_query(&format!("KILL {spid}"))
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let row = client
        .query("SELECT DB_NAME(), CAST(SESSIONPROPERTY('ANSI_NULLS') AS int)", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<&str>(0).unwrap(), "tempdb");
    assert_eq!(row.get::<i32>(1).unwrap(), 0, "ANSI_NULLS OFF was restored");
    assert_eq!(client.reconnections(), 1);
    assert_ne!(
        scalar::<String>(&mut client, LOGIN_TIME).await,
        login_time,
        "a new session"
    );

    // An open transaction is lost with the connection: no recovery.
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    let spid: i16 = scalar(&mut client, "SELECT @@SPID").await;
    admin
        .simple_query(&format!("KILL {spid}"))
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(client.simple_query("SELECT 1").await.is_err());
    assert_eq!(client.reconnections(), 1);
}
