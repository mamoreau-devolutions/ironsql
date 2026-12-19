//! Command-line SQL Server client.

#![expect(clippy::print_stdout, clippy::print_stderr, reason = "command-line tool")]

use std::process::ExitCode;

use ironsql::tokio::{Client, QueryItem, SqlValue};
use tokio::io::{AsyncBufReadExt as _, BufReader};

const USAGE: &str = "usage: ironsql <connection string> [-q <query>]

The connection string can also be given with the IRONSQL_CONNECTION environment variable.
Without -q, batches are read from standard input and run on each line containing only GO.";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut connection = std::env::var("IRONSQL_CONNECTION").ok();
    let mut query = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-q" | "--query" => query = Some(args.next().ok_or(USAGE)?),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => connection = Some(arg),
        }
    }

    let connection = connection.ok_or(USAGE)?;
    let mut client = Client::connect_str(&connection).await?;
    let info = client.connection_info();
    eprintln!(
        "connected to {} {} (TDS {}, encryption: {:?}, packet size: {})",
        info.login_ack.prog_name.trim(),
        info.login_ack.version_string(),
        info.tds_version(),
        info.encryption,
        info.packet_size,
    );

    if let Some(query) = query {
        return run_batch(&mut client, &query).await;
    }

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut batch = String::new();
    while let Some(line) = lines.next_line().await? {
        if line.trim().eq_ignore_ascii_case("go") {
            if let Err(error) = run_batch(&mut client, &batch).await {
                eprintln!("error: {error}");
            }
            batch.clear();
        } else {
            batch.push_str(&line);
            batch.push('\n');
        }
    }
    if !batch.trim().is_empty() {
        run_batch(&mut client, &batch).await?;
    }

    client.close().await?;
    Ok(())
}

async fn run_batch(client: &mut Client, sql: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut stream = client.simple_query(sql).await?;
    while let Some(item) = stream.try_next().await? {
        match item {
            QueryItem::Metadata(columns) => {
                let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
                println!("{}", names.join("\t"));
                println!(
                    "{}",
                    names
                        .iter()
                        .map(|n| "-".repeat(n.len().max(4)))
                        .collect::<Vec<_>>()
                        .join("\t")
                );
            }
            QueryItem::Row(row) => {
                let values: Vec<String> = row
                    .values()
                    .iter()
                    .map(|v| match v {
                        SqlValue::Null => String::from("NULL"),
                        other => other.to_string(),
                    })
                    .collect();
                println!("{}", values.join("\t"));
            }
            QueryItem::Done(done) => {
                if let Some(rows) = done.rows
                    && !done.in_procedure
                {
                    println!("({rows} row(s) affected)\n");
                }
            }
            QueryItem::Message(message) => eprintln!("{}", message.message),
            QueryItem::ReturnStatus(status) => println!("return status: {status}"),
            QueryItem::ReturnValue(value) => println!("{} = {}", value.name, value.value),
            _ => {}
        }
    }
    Ok(())
}
