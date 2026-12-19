#![doc = include_str!("../README.md")]

pub mod browser;
mod bulk;
mod client;
mod dns;
mod error;
mod kdc_proxy;
mod mars;
mod net;
mod params;
mod pool;
mod prepared;
mod row;
mod stream;
mod transport;

pub use bulk::{BulkInsert, BulkOptions, SortOrder, quote_name};
pub use client::Client;
pub use error::{Error, Result};
pub use ironsql_connector::{
    ApplicationIntent, Config, ConnectionResult, Credentials, EncryptionMode, Features, NegotiatedEncryption,
    SspiBackend, SspiCredentials, SspiPackage,
};
pub use ironsql_pdu::rpc::{ParamStatus, ParamValue, ProcId, RpcCall, RpcParam, RpcProc};
pub use ironsql_pdu::tm::IsolationLevel;
pub use ironsql_pdu::token::{ColumnMetadata, FedAuthInfo, ReturnValue, ServerMessage};
pub use ironsql_pdu::tvp::{TableValuedParameter, TvpColumn};
pub use ironsql_pdu::types::{
    Date, DateTime, DateTime2, DateTimeOffset, Decimal, Guid, Money, SmallDateTime, SqlValue, Time, TypeInfo,
    TypeLength, Vector,
};
pub use params::ToSql;
pub use pool::{Pool, PoolOptions, PoolStatus, PooledClient};
pub use prepared::Statement;
pub use row::{ColumnIndex, FromSql, Row};
pub use stream::{DoneInfo, ExecuteResult, ProcedureOutput, QueryItem, QueryStream};
pub use {ironsql_connector as connector, ironsql_pdu as pdu};
