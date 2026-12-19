//! Bulk insert (`INSERT BULK` followed by a bulk load data stream, [MS-TDS] 2.2.6.1).

use ironsql_core::WriteBuf;
use ironsql_pdu::bulk::{BulkColumn, bulk_type_info, encode_bulk_done, encode_bulk_metadata, encode_bulk_row};
use ironsql_pdu::packet::{HEADER_SIZE, PacketType};
use ironsql_pdu::token::{ColumnFlags, ColumnMetadata};
use ironsql_pdu::types::SqlValue;

use crate::client::Client;
use crate::stream::QueryItem;
use crate::{Error, Result};

/// `timestamp`/`rowversion` user type.
const USER_TYPE_TIMESTAMP: u32 = 80;

/// Sort direction of an [`BulkOptions::order`] hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    Ascending,
    Descending,
}

/// Options of a bulk insert ([`Client::bulk_insert_with`]).
#[derive(Debug, Clone, Default)]
pub struct BulkOptions {
    /// Destination columns, in the order row values are given. By default, every insertable column in table
    /// order: identity, computed and `rowversion` columns are left out.
    pub columns: Option<Vec<String>>,
    /// Send the values of identity columns instead of letting the server generate them.
    pub keep_identity: bool,
    /// Keep NULLs instead of applying column defaults (`KEEP_NULLS`).
    pub keep_nulls: bool,
    /// Take a table lock for the duration of the load (`TABLOCK`).
    pub table_lock: bool,
    /// Check constraints (`CHECK_CONSTRAINTS`).
    pub check_constraints: bool,
    /// Run insert triggers (`FIRE_TRIGGERS`).
    pub fire_triggers: bool,
    /// The order the rows are sent in, matching the clustered index (`ORDER(...)`).
    pub order: Vec<(String, SortOrder)>,
    /// Hint of the number of rows (`ROWS_PER_BATCH`).
    pub rows_per_batch: Option<u32>,
    /// Hint of the data size in KiB (`KILOBYTES_PER_BATCH`).
    pub kilobytes_per_batch: Option<u32>,
}

impl BulkOptions {
    /// The `WITH (...)` clause of `INSERT BULK`, empty without hints.
    fn hints(&self) -> String {
        let mut hints = Vec::new();
        if self.keep_nulls {
            hints.push(String::from("KEEP_NULLS"));
        }
        if self.table_lock {
            hints.push(String::from("TABLOCK"));
        }
        if self.check_constraints {
            hints.push(String::from("CHECK_CONSTRAINTS"));
        }
        if self.fire_triggers {
            hints.push(String::from("FIRE_TRIGGERS"));
        }
        if let Some(rows) = self.rows_per_batch {
            hints.push(format!("ROWS_PER_BATCH = {rows}"));
        }
        if let Some(kib) = self.kilobytes_per_batch {
            hints.push(format!("KILOBYTES_PER_BATCH = {kib}"));
        }
        if !self.order.is_empty() {
            let order = self
                .order
                .iter()
                .map(|(column, order)| {
                    let direction = match order {
                        SortOrder::Ascending => "ASC",
                        SortOrder::Descending => "DESC",
                    };
                    format!("{} {direction}", quote_name(column))
                })
                .collect::<Vec<_>>()
                .join(", ");
            hints.push(format!("ORDER({order})"));
        }
        if hints.is_empty() {
            String::new()
        } else {
            format!(" WITH ({})", hints.join(", "))
        }
    }
}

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
        self.bulk_insert_with(table, &BulkOptions::default()).await
    }

    /// Starts a bulk insert into `table` with options: chosen columns, kept identity values, table hints.
    pub async fn bulk_insert_with(&mut self, table: &str, options: &BulkOptions) -> Result<BulkInsert<'_>> {
        // Fetch the destination columns.
        let mut stream = self.simple_query(&format!("SELECT TOP 0 * FROM {table}")).await?;
        let mut metadata = None;
        while let Some(item) = stream.try_next().await? {
            if let QueryItem::Metadata(columns) = item {
                metadata = Some(columns);
            }
        }
        let metadata = metadata.ok_or_else(|| Error::Protocol(format!("no column metadata for {table}")))?;

        let insertable = |c: &&ColumnMetadata| {
            !c.flags.contains(ColumnFlags::COMPUTED)
                && c.user_type != USER_TYPE_TIMESTAMP
                && (options.keep_identity || !c.flags.contains(ColumnFlags::IDENTITY))
        };
        let selected: Vec<&ColumnMetadata> = match &options.columns {
            None => metadata.iter().filter(insertable).collect(),
            Some(names) => names
                .iter()
                .map(|name| {
                    let column = metadata
                        .iter()
                        .find(|c| &c.name == name)
                        .or_else(|| metadata.iter().find(|c| c.name.eq_ignore_ascii_case(name)))
                        .ok_or_else(|| Error::Usage(format!("{table} has no column {name}")))?;
                    if insertable(&column) {
                        Ok(column)
                    } else {
                        Err(Error::Usage(format!("column {name} of {table} cannot be inserted")))
                    }
                })
                .collect::<Result<_>>()?,
        };
        if selected.is_empty() {
            return Err(Error::Usage(format!("{table} has no insertable column")));
        }

        let columns: Vec<BulkColumn> = selected
            .iter()
            .map(|c| BulkColumn {
                name: c.name.clone(),
                type_info: bulk_type_info(&c.type_info),
                flags: c.flags,
            })
            .collect();
        let declarations = selected
            .iter()
            .map(|c| format!("{} {}", quote_name(&c.name), c.type_info.sql_type_name()))
            .collect::<Vec<_>>()
            .join(", ");
        let hints = options.hints();
        self.execute(&format!("INSERT BULK {table} ({declarations}){hints}"), &[])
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
