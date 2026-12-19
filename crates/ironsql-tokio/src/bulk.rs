//! Bulk insert (`INSERT BULK` followed by a bulk load data stream, [MS-TDS] 2.2.6.1).

use ironsql_core::WriteBuf;
use ironsql_pdu::bulk::{BulkColumn, bulk_type_info, encode_bulk_done, encode_bulk_metadata, encode_bulk_row};
use ironsql_pdu::packet::{HEADER_SIZE, PacketType};
use ironsql_pdu::token::ColumnFlags;
use ironsql_pdu::types::SqlValue;

use crate::client::Client;
use crate::stream::QueryItem;
use crate::{Error, Result};

/// `timestamp`/`rowversion` user type.
const USER_TYPE_TIMESTAMP: u32 = 80;

/// A bulk insert in progress, created by [`Client::bulk_insert`].
#[derive(Debug)]
pub struct BulkInsert<'a> {
    client: &'a mut Client,
    columns: Vec<BulkColumn>,
    pending: Vec<u8>,
    rows: u64,
}

impl Client {
    /// Starts a bulk insert into `table` (a possibly qualified and bracketed name).
    ///
    /// Rows hold one value per insertable column, in table order: identity, computed and `rowversion` columns
    /// are skipped.
    pub async fn bulk_insert(&mut self, table: &str) -> Result<BulkInsert<'_>> {
        // Fetch the destination columns.
        let mut stream = self.simple_query(&format!("SELECT TOP 0 * FROM {table}")).await?;
        let mut metadata = None;
        while let Some(item) = stream.try_next().await? {
            if let QueryItem::Metadata(columns) = item {
                metadata = Some(columns);
            }
        }
        let metadata = metadata.ok_or_else(|| Error::Protocol(format!("no column metadata for {table}")))?;

        let columns: Vec<BulkColumn> = metadata
            .iter()
            .filter(|c| {
                !c.flags.intersects(ColumnFlags::COMPUTED | ColumnFlags::IDENTITY) && c.user_type != USER_TYPE_TIMESTAMP
            })
            .map(|c| BulkColumn {
                name: c.name.clone(),
                type_info: bulk_type_info(&c.type_info),
                flags: c.flags,
            })
            .collect();
        if columns.is_empty() {
            return Err(Error::Usage(format!("{table} has no insertable column")));
        }

        let declarations = metadata
            .iter()
            .filter(|c| columns.iter().any(|b| b.name == c.name))
            .map(|c| format!("{} {}", quote_name(&c.name), c.type_info.sql_type_name()))
            .collect::<Vec<_>>()
            .join(", ");
        self.execute(&format!("INSERT BULK {table} ({declarations})"), &[])
            .await?;

        let mut buf = WriteBuf::new();
        encode_bulk_metadata(&mut buf, &columns)?;

        Ok(BulkInsert {
            client: self,
            columns,
            pending: buf.into_inner(),
            rows: 0,
        })
    }
}

impl BulkInsert<'_> {
    /// The destination columns, in the order row values are expected.
    pub fn columns(&self) -> &[BulkColumn] {
        &self.columns
    }

    /// Queues a row; data is sent as packets fill up.
    pub async fn send(&mut self, row: &[SqlValue]) -> Result<()> {
        let mut buf = WriteBuf::new();
        encode_bulk_row(&mut buf, &self.columns, row)?;
        self.pending.extend_from_slice(buf.as_slice());
        self.rows += 1;

        let chunk = self.client.packet_size() - HEADER_SIZE;
        if self.pending.len() >= chunk * 4 {
            let full = (self.pending.len() / chunk) * chunk;
            self.client
                .send_partial(PacketType::BulkLoad, &self.pending[..full], false)
                .await?;
            self.pending.drain(..full);
        }
        Ok(())
    }

    /// Sends the end of the data and returns the number of rows inserted.
    pub async fn finalize(mut self) -> Result<u64> {
        let mut buf = WriteBuf::new();
        encode_bulk_done(&mut buf, self.rows);
        self.pending.extend_from_slice(buf.as_slice());
        self.client
            .send_partial(PacketType::BulkLoad, &self.pending, true)
            .await?;

        let mut stream = crate::stream::QueryStream::new(self.client);
        let mut inserted = None;
        while let Some(item) = stream.try_next().await? {
            if let QueryItem::Done(done) = item {
                inserted = done.rows.or(inserted);
            }
        }
        Ok(inserted.unwrap_or(self.rows))
    }
}

/// Quotes an identifier with brackets.
pub fn quote_name(name: &str) -> String {
    format!("[{}]", name.replace(']', "]]"))
}
