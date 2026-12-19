//! Self-tests: the client against the in-process `ironsql-server`, with no SQL Server needed.
//!
//! The server does not run SQL: each test's handler decides what a query returns, which also lets the tests inject
//! delays, errors and dropped connections.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironsql_server::pdu::rpc::{ParamStatus, RpcParam};
use ironsql_server::pdu::token::{ColumnFlags, EnvChange, ReturnValue, ReturnValueStatus, RoutingInfo};
use ironsql_server::pdu::types::param_type_info;
use ironsql_server::{
    BulkLoad, Handler, LoginCredentials, LoginDecision, LoginRequest, Procedure, Query, QuerySource, Reply, Server,
    ServerConfig, ServerEncryption, ServerHandle, ServerTlsConfig, Session, message_with,
};
use ironsql_tokio::connector::ConnectorError;
use ironsql_tokio::{
    Client, Config, Credentials, Date, DateTime2, DateTimeOffset, Decimal, EncryptionMode, Error, Guid, IsolationLevel,
    NegotiatedEncryption, Pool, PoolOptions, ProcId, RpcCall, RpcProc, SqlValue, Time,
};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

const PASSWORD: &str = "Self-Test-Passw0rd";

type QueryFn = dyn Fn(&mut Session, &Query) -> Vec<Reply> + Send + Sync;
type ProcedureFn = dyn Fn(&mut Session, &Procedure) -> Vec<Reply> + Send + Sync;
type LoginFn = dyn Fn(&LoginRequest) -> LoginDecision + Send + Sync;

/// A handler made of closures.
struct Mock {
    query: Box<QueryFn>,
    procedure: Option<Box<ProcedureFn>>,
    login: Option<Box<LoginFn>>,
    bulk: Option<Arc<Mutex<Vec<BulkLoad>>>>,
}

impl Mock {
    fn new(query: impl Fn(&mut Session, &Query) -> Vec<Reply> + Send + Sync + 'static) -> Self {
        Self {
            query: Box::new(query),
            procedure: None,
            login: None,
            bulk: None,
        }
    }

    fn login(mut self, login: impl Fn(&LoginRequest) -> LoginDecision + Send + Sync + 'static) -> Self {
        self.login = Some(Box::new(login));
        self
    }
}

impl Handler for Mock {
    fn login(&self, request: &LoginRequest) -> LoginDecision {
        if let Some(login) = &self.login {
            return login(request);
        }
        match &request.credentials {
            LoginCredentials::SqlServer { password, .. } if password == PASSWORD => LoginDecision::Accept,
            _ => LoginDecision::Reject(message_with(18456, 14, "Login failed for user.")),
        }
    }

    async fn query(&self, session: &mut Session, query: Query) -> Vec<Reply> {
        (self.query)(session, &query)
    }

    async fn procedure(&self, session: &mut Session, call: Procedure) -> Vec<Reply> {
        match &self.procedure {
            Some(procedure) => procedure(session, &call),
            None => vec![Reply::error(
                2812,
                format!("Could not find stored procedure '{}'.", call.name),
            )],
        }
    }

    async fn bulk_load(&self, _session: &mut Session, load: BulkLoad) -> Vec<Reply> {
        let count = load.rows.len() as u64;
        if let Some(bulk) = &self.bulk {
            bulk.lock().unwrap().push(load);
        }
        vec![Reply::Count(count)]
    }
}

/// A CA and a server certificate for `localhost` and 127.0.0.1 it signed.
struct Pki {
    ca_der: Vec<u8>,
    tls: ServerTlsConfig,
}

fn pki() -> Pki {
    let validity = (UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap());
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let ca = CertificateBuilder::new()
        .validity(validity.0.clone(), validity.1.clone())
        .self_signed(DirectoryName::new_common_name("ironsql self-test CA"), &ca_key)
        .ca(true)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let names = GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap())
        .with_name(GeneralName::new_ip_address(vec![127, 0, 0, 1]));
    let leaf = CertificateBuilder::new()
        .validity(validity.0, validity.1)
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .issuer_cert(&ca, &ca_key)
        .subject_alt_name(names)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    let ca_der = ca.to_der().unwrap();
    let tls = ServerTlsConfig::new(vec![leaf.to_der().unwrap(), ca_der.clone()], key.to_pkcs8().unwrap()).unwrap();
    Pki { ca_der, tls }
}

async fn start_with(handler: Mock, configure: impl FnOnce(&mut ServerConfig)) -> ServerHandle {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let mut config = ServerConfig {
        tls: Some(pki().tls),
        ..ServerConfig::default()
    };
    configure(&mut config);
    Server::bind("127.0.0.1:0", config, handler)
        .await
        .unwrap()
        .spawn()
        .unwrap()
}

async fn start(handler: Mock) -> ServerHandle {
    start_with(handler, |_| {}).await
}

fn config(server: &ServerHandle, encryption: EncryptionMode) -> Config {
    let mut config = Config::new();
    config.set_server(&server.server()).unwrap();
    config.credentials = Credentials::SqlServer {
        username: String::from("app"),
        password: String::from(PASSWORD),
    };
    config.encryption = encryption;
    config.trust_server_certificate = true;
    config
}

async fn connect(server: &ServerHandle) -> Client {
    Client::connect(config(server, EncryptionMode::On)).await.unwrap()
}

async fn scalar_i32(client: &mut Client, sql: &str) -> i32 {
    let row = client.query(sql, &[]).await.unwrap().into_row().await.unwrap().unwrap();
    row.get(0).unwrap()
}

/// Answers `SELECT n` with n, and `SPID` with the session id.
fn numbers() -> Mock {
    Mock::new(|session, query| match query.sql.as_str() {
        "SPID" => vec![Reply::scalar("spid", i32::from(session.id()))],
        "RESETS" => vec![Reply::scalar("resets", session.resets().cast_signed())],
        "TRANCOUNT" => vec![Reply::scalar("trancount", i32::from(session.transaction().is_some()))],
        sql => match sql.strip_prefix("SELECT ").and_then(|n| n.parse::<i32>().ok()) {
            Some(n) => vec![Reply::scalar("", n)],
            None => vec![Reply::error(102, format!("Incorrect syntax near '{sql}'."))],
        },
    })
}

#[tokio::test]
async fn encryption_modes() {
    let server = start(numbers()).await;
    for (mode, expected) in [
        (EncryptionMode::NotSupported, NegotiatedEncryption::None),
        (EncryptionMode::Off, NegotiatedEncryption::LoginOnly),
        (EncryptionMode::On, NegotiatedEncryption::Full),
        (EncryptionMode::Strict, NegotiatedEncryption::Strict),
    ] {
        let mut client = Client::connect(config(&server, mode)).await.unwrap();
        assert_eq!(client.connection_info().encryption, expected, "{mode:?}");
        assert_eq!(
            client.is_encrypted(),
            expected != NegotiatedEncryption::None && expected != NegotiatedEncryption::LoginOnly
        );
        assert_eq!(scalar_i32(&mut client, "SELECT 7").await, 7);
    }

    // A server that requires encryption turns away a client that cannot encrypt, and the other way around.
    let required = start_with(numbers(), |c| c.acceptor.encryption = ServerEncryption::Required).await;
    assert!(
        Client::connect(config(&required, EncryptionMode::NotSupported))
            .await
            .is_err()
    );
    let mut client = Client::connect(config(&required, EncryptionMode::Off)).await.unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::Full);
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);

    let plain = start_with(numbers(), |c| c.tls = None).await;
    assert!(Client::connect(config(&plain, EncryptionMode::On)).await.is_err());
    assert!(Client::connect(config(&plain, EncryptionMode::Strict)).await.is_err());
    let mut client = Client::connect(config(&plain, EncryptionMode::Off)).await.unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::None);
    assert_eq!(scalar_i32(&mut client, "SELECT 2").await, 2);
}

#[tokio::test]
async fn certificate_validation() {
    let pki = pki();
    let tls = pki.tls.clone();
    let server = start_with(numbers(), move |c| c.tls = Some(tls)).await;
    let ca_path = std::env::temp_dir().join(format!("ironsql-self-test-ca-{}.der", std::process::id()));
    std::fs::write(&ca_path, &pki.ca_der).unwrap();

    for mode in [EncryptionMode::On, EncryptionMode::Strict] {
        let mut trusted = config(&server, mode);
        trusted.trust_server_certificate = false;
        trusted.server_certificate = Some(ca_path.to_string_lossy().into_owned());
        let mut client = Client::connect(trusted.clone()).await.unwrap();
        assert_eq!(scalar_i32(&mut client, "SELECT 3").await, 3);

        // The certificate is for localhost and 127.0.0.1 only.
        let mut wrong_name = trusted.clone();
        wrong_name.host_name_in_certificate = Some(String::from("db.example.com"));
        assert!(Client::connect(wrong_name).await.is_err(), "{mode:?}");

        // Without the CA, the certificate is not trusted.
        let mut untrusted = trusted;
        untrusted.server_certificate = None;
        assert!(Client::connect(untrusted).await.is_err(), "{mode:?}");
    }
    std::fs::remove_file(ca_path).unwrap();
}

#[tokio::test]
async fn login() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let handler = numbers().login(move |request| {
        log.lock().unwrap().push((
            request.login.username.clone(),
            request.login.app_name.clone(),
            request.login.database.clone(),
        ));
        match &request.credentials {
            LoginCredentials::SqlServer { password, .. } if password == PASSWORD => LoginDecision::Accept,
            _ => LoginDecision::Reject(message_with(18456, 14, "Login failed for user 'app'.")),
        }
    });
    let server = start(handler).await;

    let mut config = config(&server, EncryptionMode::On);
    config.application_name = String::from("self-test");
    config.database = Some(String::from("inventory"));
    config.packet_size = 8192;
    let client = Client::connect(config.clone()).await.unwrap();
    assert_eq!(client.connection_info().database.as_deref(), Some("inventory"));
    assert_eq!(client.connection_info().packet_size, 8192);
    assert_eq!(client.connection_info().login_ack.prog_name, "Microsoft SQL Server");
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        &(
            String::from("app"),
            String::from("self-test"),
            String::from("inventory")
        )
    );

    config.credentials = Credentials::SqlServer {
        username: String::from("app"),
        password: String::from("wrong"),
    };
    match Client::connect(config).await {
        Err(Error::Connector(ConnectorError::Login(message))) => assert_eq!(message.number, 18456),
        other => panic!("expected a login failure, got {other:?}"),
    }
}

#[tokio::test]
async fn data_types_round_trip() {
    // The server returns the parameters it received as a row, with the types they were sent with.
    let server = start(Mock::new(|_, query| {
        let columns = query
            .params
            .iter()
            .map(|p| (p.name.as_str(), p.value.type_info().unwrap()))
            .collect();
        let row = query.params.iter().map(|p| p.value.value().unwrap().clone()).collect();
        vec![Reply::typed_rows(columns, vec![row])]
    }))
    .await;
    let mut client = connect(&server).await;

    let date = Date::from_ymd(2024, 2, 29).unwrap();
    let time = Time::from_hms_nano(23, 59, 58, 123_456_700).unwrap();
    let values = vec![
        SqlValue::Bit(true),
        SqlValue::TinyInt(255),
        SqlValue::SmallInt(-32768),
        SqlValue::Int(i32::MIN),
        SqlValue::BigInt(i64::MAX),
        SqlValue::Real(1.5),
        SqlValue::Float(-2.25e300),
        SqlValue::Decimal(Decimal::new(-123_456_789_012_345, 4)),
        SqlValue::Guid(Guid([7; 16])),
        SqlValue::String(String::from("h\u{e9}llo \u{1F600} w\u{f6}rld")),
        SqlValue::String("x".repeat(100_000)),
        SqlValue::Binary(vec![0, 1, 2, 255]),
        SqlValue::Binary(vec![0xAB; 50_000]),
        SqlValue::Date(date),
        SqlValue::Time(time),
        SqlValue::DateTime2(DateTime2::new(date, time)),
        SqlValue::DateTimeOffset(DateTimeOffset {
            utc: DateTime2::new(date, time),
            offset_minutes: -300,
        }),
        SqlValue::Null,
    ];
    let params = values
        .iter()
        .map(|v| v as &dyn ironsql_tokio::ToSql)
        .collect::<Vec<_>>();
    let sql = (1..=values.len())
        .map(|i| format!("@P{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let row = client
        .query(&format!("SELECT {sql}"), &params)
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    // Decimals come back with the precision of the column (38).
    let SqlValue::Decimal(decimal) = &row.values()[7] else {
        panic!("expected a decimal, got {:?}", row.values()[7]);
    };
    assert_eq!((decimal.value, decimal.scale), (-123_456_789_012_345, 4));
    let mut expected = values.clone();
    expected[7] = SqlValue::Decimal(*decimal);
    assert_eq!(row.values(), expected.as_slice());
    assert_eq!(row.get::<&str>("@P10").unwrap(), "h\u{e9}llo \u{1F600} w\u{f6}rld");
}

#[tokio::test]
async fn large_results_and_small_packets() {
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "ROWS" => vec![Reply::rows(
            &["id", "name", "payload"],
            (0..20_000)
                .map(|i| {
                    vec![
                        SqlValue::Int(i),
                        SqlValue::String(format!("row {i}")),
                        if i % 3 == 0 {
                            SqlValue::Null
                        } else {
                            SqlValue::Binary(vec![u8::try_from(i % 251).unwrap(); 40])
                        },
                    ]
                })
                .collect(),
        )],
        "BLOB" => vec![Reply::scalar("blob", vec![0x5A_u8; 3 * 1024 * 1024])],
        _ => vec![Reply::error(102, "unknown")],
    }))
    .await;

    for packet_size in [512, 4096, 32_767] {
        let mut config = config(&server, EncryptionMode::On);
        config.packet_size = packet_size;
        let mut client = Client::connect(config).await.unwrap();
        assert_eq!(client.connection_info().packet_size, packet_size);

        let rows = client
            .query("ROWS", &[])
            .await
            .unwrap()
            .into_first_result()
            .await
            .unwrap();
        assert_eq!(rows.len(), 20_000);
        for (i, row) in rows.iter().enumerate() {
            let i = i32::try_from(i).unwrap();
            assert_eq!(row.get::<i32>("id").unwrap(), i);
            assert_eq!(row.get::<&str>("name").unwrap(), format!("row {i}"));
            assert_eq!(row.get::<Option<&[u8]>>("payload").unwrap().is_none(), i % 3 == 0);
        }

        let blob = client
            .query("BLOB", &[])
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob.get::<&[u8]>(0).unwrap().len(), 3 * 1024 * 1024);
    }
}

#[tokio::test]
async fn messages_errors_and_result_sets() {
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "MIXED" => vec![
            Reply::scalar("a", 1),
            Reply::info(50000, "half way"),
            Reply::Count(3),
            Reply::rows(&["b", "c"], vec![vec![SqlValue::Int(2), SqlValue::from("two")]]),
        ],
        "FAIL" => vec![
            Reply::scalar("a", 1),
            Reply::error(547, "The INSERT statement conflicted."),
        ],
        "FATAL" => vec![Reply::Error(message_with(2511, 20, "Table error."))],
        _ => vec![Reply::scalar("ok", 1)],
    }))
    .await;
    let mut client = connect(&server).await;

    let mut stream = client.query("MIXED", &[]).await.unwrap();
    let mut seen = Vec::new();
    while let Some(item) = stream.try_next().await.unwrap() {
        seen.push(match item {
            ironsql_tokio::QueryItem::Metadata(columns) => format!("metadata {}", columns.len()),
            ironsql_tokio::QueryItem::Row(row) => format!("row {:?}", row.values()),
            ironsql_tokio::QueryItem::Done(done) => format!("done {:?}", done.rows),
            ironsql_tokio::QueryItem::Message(message) => format!("message {}", message.message),
            other => format!("{other:?}"),
        });
    }
    assert_eq!(
        seen,
        [
            "metadata 1",
            "row [Int(1)]",
            "done Some(1)",
            "message half way",
            "done Some(3)",
            "metadata 2",
            "row [Int(2), String(\"two\")]",
            "done Some(1)",
        ]
    );

    match client.query("FAIL", &[]).await.unwrap().into_results().await {
        Err(Error::Server(message)) => assert_eq!(message.number, 547),
        other => panic!("expected a server error, got {other:?}"),
    }
    // The connection is still usable after a statement error.
    assert_eq!(scalar_i32(&mut client, "OK").await, 1);
    assert!(!client.is_broken());

    // A fatal error closes the connection.
    assert!(client.query("FATAL", &[]).await.unwrap().into_results().await.is_err());
    let next = match client.query("OK", &[]).await {
        Ok(stream) => stream.into_results().await.map(drop),
        Err(error) => Err(error),
    };
    assert!(next.is_err());
    assert!(client.is_broken());
}

#[tokio::test]
async fn cancel_and_timeout() {
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "SLOW" => vec![
            Reply::rows(&["n"], (0..100).map(|i| vec![SqlValue::Int(i)]).collect()),
            Reply::Delay(Duration::from_secs(30)),
            Reply::scalar("late", 1),
        ],
        "WAIT" => vec![Reply::Delay(Duration::from_secs(30)), Reply::scalar("late", 1)],
        _ => vec![Reply::scalar("ok", 42)],
    }))
    .await;
    let mut client = connect(&server).await;

    // A command timeout sends an attention, and the connection stays usable.
    client.set_command_timeout(Some(Duration::from_millis(200)));
    let started = std::time::Instant::now();
    assert!(matches!(
        client.query("WAIT", &[]).await.unwrap().into_results().await,
        Err(Error::Timeout)
    ));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);

    // Rows already sent are readable; the timeout strikes while the server waits.
    let mut stream = client.query("SLOW", &[]).await.unwrap();
    for i in 0..100 {
        assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i32>(0).unwrap(), i);
    }
    assert!(matches!(stream.next_row().await, Err(Error::Timeout)));
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);
    client.set_command_timeout(None);

    // Explicit cancellation.
    let mut stream = client.query("SLOW", &[]).await.unwrap();
    assert!(stream.next_row().await.unwrap().is_some());
    stream.cancel().await.unwrap();
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);

    // The rest of a dropped stream is read before the next request, or cancelled past the command timeout.
    client.set_command_timeout(Some(Duration::from_millis(200)));
    {
        let mut stream = client.query("SLOW", &[]).await.unwrap();
        assert!(stream.next_row().await.unwrap().is_some());
    }
    let started = std::time::Instant::now();
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);
    assert!(started.elapsed() < Duration::from_secs(5));
    client.set_command_timeout(None);
}

#[tokio::test]
async fn transactions() {
    let server = start(Mock::new(|session, query| match query.sql.as_str() {
        "TRANCOUNT" => vec![Reply::scalar("trancount", i32::from(session.transaction().is_some()))],
        "BEGIN TRAN" => vec![session.begin_transaction(), Reply::Done],
        "COMMIT" => match session.transaction() {
            Some(descriptor) => vec![Reply::EnvChange(EnvChange::CommitTransaction(descriptor)), Reply::Done],
            None => vec![Reply::error(3902, "no transaction")],
        },
        _ => vec![Reply::Done],
    }))
    .await;
    let mut client = connect(&server).await;
    // The server checks that every request carries the current transaction descriptor (error 3989 otherwise).
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);

    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    assert_ne!(client.transaction_descriptor(), 0);
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 1);
    client.commit().await.unwrap();
    assert_eq!(client.transaction_descriptor(), 0);
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);

    client.begin_transaction(IsolationLevel::Snapshot).await.unwrap();
    client.save_transaction("sp1").await.unwrap();
    client.rollback_to("sp1").await.unwrap();
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 1);
    client.rollback().await.unwrap();
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);
    assert!(client.commit().await.is_err());

    // Transactions started in T-SQL are tracked from ENVCHANGE.
    client.execute("BEGIN TRAN", &[]).await.unwrap();
    assert_ne!(client.transaction_descriptor(), 0);
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 1);
    client.execute("COMMIT", &[]).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);
}

#[tokio::test]
async fn prepared_statements() {
    let runs = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&runs);
    let server = start(Mock::new(move |session, query| {
        log.lock().unwrap().push((query.source, session.prepared_count()));
        match query.param("P1") {
            Some(SqlValue::Int(n)) => vec![Reply::scalar("", n * 2)],
            _ => vec![Reply::Done],
        }
    }))
    .await;
    let mut client = connect(&server).await;
    let statement = client.prepare("SELECT @P1 * 2");
    for n in 1..=3 {
        let row = client
            .query_prepared(&statement, &[&n])
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get::<i32>(0).unwrap(), n * 2);
    }
    let handle = match runs.lock().unwrap()[0].0 {
        QuerySource::Prepared { handle } => handle,
        other => panic!("expected a prepared statement, got {other:?}"),
    };
    let all = runs.lock().unwrap().clone();
    assert!(
        all.iter().all(|run| *run == (QuerySource::Prepared { handle }, 1)),
        "one sp_prepexec, then sp_execute with its handle: {all:?}"
    );

    // Different parameter types prepare again, releasing the old handle.
    client
        .query_prepared(&statement, &[&"text"])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    assert!(matches!(runs.lock().unwrap().last(), Some((QuerySource::Prepared { handle: h }, 1)) if *h != handle));

    // A connection reset drops the server's handles: the next run prepares again.
    client.reset_connection();
    client
        .query_prepared(&statement, &[&5])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    assert!(matches!(
        runs.lock().unwrap().last(),
        Some((QuerySource::Prepared { .. }, 1))
    ));

    client.unprepare(&statement).await.unwrap();
}

#[tokio::test]
async fn procedures() {
    let mut handler = numbers();
    handler.procedure = Some(Box::new(|_, call| {
        if call.name != "dbo.add" {
            return vec![Reply::error(
                2812,
                format!("Could not find stored procedure '{}'.", call.name),
            )];
        }
        let arg = |name: &str| match call
            .params
            .iter()
            .find(|p| p.name == name)
            .and_then(|p| p.value.value())
        {
            Some(SqlValue::Int(n)) => *n,
            _ => 0,
        };
        let sum = arg("@a") + arg("@b");
        let output = call
            .params
            .iter()
            .find(|p| p.status.contains(ParamStatus::BY_REF))
            .unwrap();
        vec![
            Reply::rows(&["sum"], vec![vec![SqlValue::Int(sum)]]),
            Reply::info(0, "added"),
            Reply::ReturnStatus(7),
            Reply::Output(Box::new(ReturnValue {
                ordinal: 3,
                name: output.name.clone(),
                status: ReturnValueStatus::OutputParameter,
                user_type: 0,
                flags: ColumnFlags::NULLABLE,
                type_info: param_type_info(&SqlValue::Int(0)),
                value: SqlValue::Int(sum),
            })),
        ]
    }));
    let server = start(handler).await;
    let mut client = connect(&server).await;

    let mut call = RpcCall::new(RpcProc::Name("dbo.add".into()));
    call.params.push(RpcParam::new("@a", 40));
    call.params.push(RpcParam::new("@b", 2));
    call.params.push(RpcParam::output(
        "@sum",
        ironsql_tokio::ParamValue::Value(SqlValue::Int(0)),
    ));
    let output = client.rpc(call).await.unwrap().into_procedure_output().await.unwrap();
    assert_eq!(output.results[0][0].get::<i32>(0).unwrap(), 42);
    assert_eq!(output.return_status, Some(7));
    assert_eq!(output.output_param("@sum").unwrap().value, SqlValue::Int(42));
    assert_eq!(output.messages[0].message, "added");

    let missing = client
        .rpc(RpcCall::new(RpcProc::Name("dbo.missing".into())))
        .await
        .unwrap();
    match missing.into_procedure_output().await {
        Err(Error::Server(message)) => assert_eq!(message.number, 2812),
        other => panic!("expected error 2812, got {other:?}"),
    }

    // Several calls in one request.
    let mut first = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    first.params.push(RpcParam::new("", "SELECT 1"));
    let mut second = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    second.params.push(RpcParam::new("", "SELECT 2"));
    let results = client
        .rpc_batch(vec![first, second])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    let values = results
        .iter()
        .map(|rows| rows[0].get::<i32>(0).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(values, [1, 2]);
}

#[tokio::test]
async fn bulk_insert() {
    let loads = Arc::new(Mutex::new(Vec::new()));
    let mut handler = Mock::new(|_, query| {
        if query.sql.starts_with("SELECT TOP 0 * FROM") {
            vec![Reply::typed_rows(
                vec![
                    ("id", param_type_info(&SqlValue::Int(0))),
                    ("name", param_type_info(&SqlValue::String("x".repeat(50)))),
                ],
                Vec::new(),
            )]
        } else if query.sql.starts_with("INSERT BULK") {
            vec![Reply::Done]
        } else {
            vec![Reply::error(102, "unexpected")]
        }
    });
    handler.bulk = Some(Arc::clone(&loads));
    let server = start(handler).await;
    let mut client = connect(&server).await;

    let mut bulk = client.bulk_insert("dbo.people").await.unwrap();
    for i in 0..5_000 {
        bulk.send(&[SqlValue::Int(i), SqlValue::String(format!("person {i}"))])
            .await
            .unwrap();
    }
    assert_eq!(bulk.finalize().await.unwrap(), 5_000);

    let loads = loads.lock().unwrap();
    assert_eq!(loads.len(), 1);
    assert_eq!(loads[0].columns.len(), 2);
    assert_eq!(loads[0].rows.len(), 5_000);
    assert_eq!(
        loads[0].rows[4_999],
        [SqlValue::Int(4_999), SqlValue::String(String::from("person 4999"))]
    );
}

#[tokio::test]
async fn pool_resets_and_drops_broken_connections() {
    let server = start(Mock::new(|session, query| match query.sql.as_str() {
        "SPID" => vec![Reply::scalar("spid", i32::from(session.id()))],
        "RESETS" => vec![Reply::scalar("resets", session.resets().cast_signed())],
        "DIE" => vec![Reply::scalar("partial", 1), Reply::Close],
        _ => vec![Reply::Done],
    }))
    .await;
    let pool = Pool::new(
        config(&server, EncryptionMode::On),
        PoolOptions {
            max_size: 2,
            ..PoolOptions::default()
        },
    );

    let mut client = pool.get().await.unwrap();
    let spid = scalar_i32(&mut client, "SPID").await;
    assert_eq!(scalar_i32(&mut client, "RESETS").await, 0);
    drop(client);

    // The connection comes back reset.
    let mut client = pool.get().await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SPID").await, spid);
    assert_eq!(scalar_i32(&mut client, "RESETS").await, 1);

    // The server drops the connection in the middle of a response: the pool does not hand it out again.
    assert!(client.query("DIE", &[]).await.unwrap().into_results().await.is_err());
    assert!(client.is_broken());
    drop(client);
    assert_eq!(pool.status().open, 0);
    let mut client = pool.get().await.unwrap();
    assert_ne!(scalar_i32(&mut client, "SPID").await, spid);
}

#[tokio::test]
async fn routing() {
    let target = start(numbers()).await;
    let port = target.local_addr().port();
    let gateway = start(numbers().login(move |_| {
        LoginDecision::Route(RoutingInfo {
            host: String::from("127.0.0.1"),
            port,
            database: None,
        })
    }))
    .await;

    let mut client = Client::connect(config(&gateway, EncryptionMode::On)).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 9").await, 9);
    assert!(client.connection_info().routing.is_none());

    // A server that routes to itself forever is given up on.
    let looping_port = Arc::new(AtomicUsize::new(0));
    let port_of_self = Arc::clone(&looping_port);
    let looping = start(numbers().login(move |_| {
        LoginDecision::Route(RoutingInfo {
            host: String::from("127.0.0.1"),
            port: u16::try_from(port_of_self.load(Ordering::Relaxed)).unwrap(),
            database: None,
        })
    }))
    .await;
    looping_port.store(usize::from(looping.local_addr().port()), Ordering::Relaxed);
    assert!(Client::connect(config(&looping, EncryptionMode::On)).await.is_err());
}

#[tokio::test]
async fn federated_authentication() {
    let tokens = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&tokens);
    let server = start(numbers().login(move |request| match &request.credentials {
        LoginCredentials::AccessToken(token) => {
            log.lock().unwrap().push(token.clone());
            LoginDecision::Accept
        }
        _ => LoginDecision::Reject(message_with(18456, 14, "token required")),
    }))
    .await;

    let mut with_token = config(&server, EncryptionMode::On);
    with_token.credentials = Credentials::AccessToken(String::from("eyJ.token.one"));
    let mut client = Client::connect(with_token).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);

    let mut federated = config(&server, EncryptionMode::On);
    federated.credentials = Credentials::FederatedAuthentication {
        workflow: ironsql_tokio::pdu::login7::AdalWorkflow::Other,
    };
    let requested = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&requested);
    let mut client = Client::connect_with_token_provider(federated, move |info| {
        *seen.lock().unwrap() = Some(info);
        async { Ok(String::from("eyJ.token.two")) }
    })
    .await
    .unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 2").await, 2);
    let info = requested.lock().unwrap().clone().unwrap();
    assert_eq!(info.sts_url.as_deref(), Some("https://login.example.com/tenant"));
    assert_eq!(info.spn.as_deref(), Some("https://database.example.com/"));
    assert_eq!(*tokens.lock().unwrap(), ["eyJ.token.one", "eyJ.token.two"]);
}

#[tokio::test]
async fn mars_falls_back_when_the_server_declines() {
    let server = start(numbers()).await;
    let mut config = config(&server, EncryptionMode::On);
    config.mars = true;
    let mut client = Client::connect(config).await.unwrap();
    assert!(!client.is_mars());
    assert!(client.new_session().is_err());
    assert_eq!(scalar_i32(&mut client, "SELECT 5").await, 5);
}

#[tokio::test]
async fn concurrent_clients() {
    let server = start(numbers()).await;
    let tasks = (0..16)
        .map(|n| {
            let config = config(
                &server,
                if n % 2 == 0 {
                    EncryptionMode::On
                } else {
                    EncryptionMode::Strict
                },
            );
            tokio::spawn(async move {
                let mut client = Client::connect(config).await.unwrap();
                for i in 0..20 {
                    assert_eq!(
                        scalar_i32(&mut client, &format!("SELECT {}", n * 100 + i)).await,
                        n * 100 + i
                    );
                }
            })
        })
        .collect::<Vec<_>>();
    for task in tasks {
        task.await.unwrap();
    }
}

/// Answers `USE <db>`, `SET X <n>` (session state 7), `UNSAFE` (unrecoverable state) and `STATE`
/// (database, state 7, session id, whether the session was recovered).
fn stateful() -> Mock {
    Mock::new(|session, query| {
        let sql = query.sql.as_str();
        if let Some(database) = sql.strip_prefix("USE ") {
            let old = session.database().to_owned();
            return vec![
                Reply::EnvChange(EnvChange::Database {
                    old,
                    new: database.to_owned(),
                }),
                Reply::Done,
            ];
        }
        if let Some(n) = sql.strip_prefix("SET X ").and_then(|n| n.parse::<u8>().ok()) {
            session.set_session_state(7, vec![n]);
            return vec![Reply::Done];
        }
        match sql {
            "UNSAFE" => {
                session.set_recoverable(false);
                vec![Reply::Done]
            }
            "STATE" => vec![Reply::rows(
                &["db", "x", "spid", "recovered"],
                vec![vec![
                    SqlValue::from(session.database()),
                    SqlValue::Int(session.session_state(7).map_or(-1, |v| i32::from(v[0]))),
                    SqlValue::Int(i32::from(session.id())),
                    SqlValue::Bit(session.recovered().is_some()),
                ]],
            )],
            "SELECT @P1" => vec![Reply::scalar("", query.param("P1").cloned().unwrap_or(SqlValue::Null))],
            _ => vec![Reply::Done],
        }
    })
}

async fn state(client: &mut Client) -> (String, i32, i32, bool) {
    let row = client
        .query("STATE", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    (
        row.get::<String>("db").unwrap(),
        row.get("x").unwrap(),
        row.get("spid").unwrap(),
        row.get("recovered").unwrap(),
    )
}

/// Drops the server's connections and lets the client's runtime see them closed.
async fn outage(server: &ServerHandle) {
    server.drop_connections();
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[tokio::test]
async fn reconnects_and_restores_the_session() {
    let server = start(stateful()).await;
    let mut client = connect(&server).await;
    assert!(client.is_recoverable());
    client.execute("USE inventory", &[]).await.unwrap();
    client.execute("SET X 5", &[]).await.unwrap();
    let statement = client.prepare("SELECT @P1");
    client
        .query_prepared(&statement, &[&1])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    let (database, x, spid, recovered) = state(&mut client).await;
    assert_eq!((database.as_str(), x, recovered), ("inventory", 5, false));

    outage(&server).await;
    let (database, x, new_spid, recovered) = state(&mut client).await;
    assert_eq!((database.as_str(), x, recovered), ("inventory", 5, true));
    assert_ne!(new_spid, spid, "a new connection");
    assert_eq!(client.reconnections(), 1);
    assert_eq!(client.database(), Some("inventory"));

    // Prepared statements are prepared again on the new connection.
    outage(&server).await;
    let row = client
        .query_prepared(&statement, &[&2])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 2);
    assert_eq!(client.reconnections(), 2);

    // Changes made on a recovered connection are recovered too.
    client.execute("SET X 6", &[]).await.unwrap();
    outage(&server).await;
    let (database, x, _, _) = state(&mut client).await;
    assert_eq!((database.as_str(), x), ("inventory", 6));
}

#[tokio::test]
async fn reset_returns_to_the_initial_session() {
    let server = start(stateful()).await;
    let mut client = connect(&server).await;
    client.execute("USE inventory", &[]).await.unwrap();
    client.execute("SET X 5", &[]).await.unwrap();
    client.reset_connection();
    // State 7 is not part of the initial session.
    let (database, x, _, _) = state(&mut client).await;
    assert_eq!((database.as_str(), x), ("master", -1));

    // A reset not sent yet when the connection dies: the recovered session is the initial one.
    client.execute("USE inventory", &[]).await.unwrap();
    client.execute("SET X 9", &[]).await.unwrap();
    client.reset_connection();
    outage(&server).await;
    let (database, x, _, recovered) = state(&mut client).await;
    assert_eq!((database.as_str(), x, recovered), ("master", -1, true));
}

#[tokio::test]
async fn does_not_reconnect_when_unsafe() {
    async fn fails_after_outage(server: &ServerHandle, client: &mut Client) {
        outage(server).await;
        let result = match client.query("STATE", &[]).await {
            Ok(stream) => stream.into_results().await.map(drop),
            Err(error) => Err(error),
        };
        assert!(result.is_err());
        assert_eq!(client.reconnections(), 0);
    }

    let server = start(stateful()).await;

    // An open transaction cannot be recovered.
    let mut client = connect(&server).await;
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    assert!(!client.is_recoverable());
    fails_after_outage(&server, &mut client).await;

    // The server marked the session state unrecoverable.
    let mut client = connect(&server).await;
    client.execute("UNSAFE", &[]).await.unwrap();
    assert!(!client.is_recoverable());
    fails_after_outage(&server, &mut client).await;

    // Reconnection turned off.
    let mut config = config(&server, EncryptionMode::On);
    config.connect_retry_count = 0;
    let mut client = Client::connect(config).await.unwrap();
    assert!(!client.is_recoverable());
    fails_after_outage(&server, &mut client).await;

    // A server without session recovery.
    let old = start_with(stateful(), |c| c.acceptor.session_recovery = false).await;
    let mut client = connect(&old).await;
    assert!(!client.is_recoverable());
    fails_after_outage(&old, &mut client).await;
}

#[tokio::test]
async fn retries_the_reconnection() {
    let recoveries = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&recoveries);
    let handler = stateful().login(move |request| {
        let recovering = request.login.features.iter().any(|feature| {
            matches!(feature, ironsql_server::pdu::login7::FeatureExt::SessionRecovery(data) if !data.is_empty())
        });
        // The first recovery login fails, as if the server were still starting.
        if recovering && seen.fetch_add(1, Ordering::Relaxed) == 0 {
            return LoginDecision::Reject(message_with(18456, 14, "Login failed: server starting."));
        }
        LoginDecision::Accept
    });
    let server = start(handler).await;

    let mut config = config(&server, EncryptionMode::On);
    config.connect_retry_count = 2;
    config.connect_retry_interval = Duration::from_millis(300);
    let mut client = Client::connect(config.clone()).await.unwrap();
    client.execute("SET X 3", &[]).await.unwrap();
    outage(&server).await;
    let started = std::time::Instant::now();
    assert_eq!(state(&mut client).await.1, 3);
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(recoveries.load(Ordering::Relaxed), 2);

    // One attempt only: the rejected recovery is the error.
    recoveries.store(0, Ordering::Relaxed);
    config.connect_retry_count = 1;
    let mut client = Client::connect(config).await.unwrap();
    outage(&server).await;
    match client.query("STATE", &[]).await {
        Err(Error::Connector(ConnectorError::Login(message))) => assert_eq!(message.number, 18456),
        other => panic!("expected the recovery login to fail, got {:?}", other.map(|_| ())),
    }
}

#[tokio::test]
async fn multi_subnet_failover_connects() {
    let server = start(numbers()).await;
    let mut config = config(&server, EncryptionMode::On);
    config
        .set_server(&format!("localhost,{}", server.local_addr().port()))
        .unwrap();
    config.multi_subnet_failover = true;
    let mut client = Client::connect(config).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 4").await, 4);
}
