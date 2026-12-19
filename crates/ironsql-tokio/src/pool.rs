//! Connection pooling.

use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{Client, Config, Error, Result};

type ConnectFuture = Pin<Box<dyn Future<Output = Result<Client>> + Send>>;
type ConnectFn = Arc<dyn Fn() -> ConnectFuture + Send + Sync>;

/// Pool settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolOptions {
    /// Most connections open at once, in use or idle (`Max Pool Size`, default 100).
    pub max_size: usize,
    /// How long [`Pool::get`] waits for a connection when `max_size` are in use (default 30 seconds).
    pub checkout_timeout: Duration,
    /// Idle connections older than this are closed instead of being reused (default 5 minutes).
    pub idle_timeout: Option<Duration>,
    /// Connections that were opened longer ago than this are closed when they come back
    /// (`Connection Lifetime`/`Load Balance Timeout`, default none). Useful to spread load after a failover.
    pub max_lifetime: Option<Duration>,
    /// Runs `SELECT 1` on an idle connection before handing it out (default `false`). Without it, only
    /// connections that the server visibly closed are detected.
    pub test_on_checkout: bool,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            max_size: 100,
            checkout_timeout: Duration::from_secs(30),
            idle_timeout: Some(Duration::from_secs(300)),
            max_lifetime: None,
            test_on_checkout: false,
        }
    }
}

impl PoolOptions {
    /// Reads the pooling keys of an ADO.NET-style connection string: `Max Pool Size`,
    /// `Connection Lifetime`/`Load Balance Timeout` (seconds, 0 for none). Other keys are ignored.
    pub fn from_connection_string(s: &str) -> Result<Self> {
        let mut options = Self::default();
        for (key, value) in ironsql_connector::connection_string_pairs(s)? {
            let normalized = key
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            let number = || {
                value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| Error::Usage(format!("invalid number `{value}` for `{key}`")))
            };
            match normalized.as_str() {
                "maxpoolsize" => {
                    options.max_size = usize::try_from(number()?)
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or_else(|| Error::Usage(format!("`{key}` must be at least 1")))?;
                }
                "connectionlifetime" | "loadbalancetimeout" => {
                    options.max_lifetime = Some(number()?).filter(|&secs| secs > 0).map(Duration::from_secs);
                }
                _ => {}
            }
        }
        Ok(options)
    }
}

/// Counts of a pool's connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolStatus {
    /// Connections open (or being opened), in use or idle.
    pub open: usize,
    /// Connections waiting in the pool.
    pub idle: usize,
}

struct Idle {
    client: Client,
    created: Instant,
    since: Instant,
}

struct State {
    idle: Vec<Idle>,
    open: usize,
}

struct Inner {
    connect: ConnectFn,
    options: PoolOptions,
    /// One permit per connection handed out (or being opened for that).
    permits: Arc<Semaphore>,
    state: Mutex<State>,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn closed_one(&self) {
        let mut state = self.state();
        state.open = state.open.saturating_sub(1);
    }

    fn expired(&self, created: Instant, idle_since: Option<Instant>) -> bool {
        let now = Instant::now();
        self.options
            .max_lifetime
            .is_some_and(|lifetime| now.duration_since(created) >= lifetime)
            || idle_since
                .zip(self.options.idle_timeout)
                .is_some_and(|(since, timeout)| now.duration_since(since) >= timeout)
    }
}

/// A pool of connections to one server, with one configuration. Cloning gives another handle to the same pool.
///
/// The pool keeps idle connections and hands them out with [`Pool::get`]. A connection goes back to the pool
/// when its [`PooledClient`] is dropped, and its session state is reset (`RESETCONNECTION`) before its next
/// request: temporary tables, `SET` options, open transactions and prepared statements of the previous user are
/// gone. Broken connections are dropped instead of being returned.
///
/// ```no_run
/// use ironsql_tokio::Pool;
///
/// # async fn example() -> ironsql_tokio::Result<()> {
/// let pool = Pool::from_connection_string("Server=db.example.com;Integrated Security=true;Max Pool Size=20")?;
/// let mut client = pool.get().await?;
/// let count: i32 = client
///     .query("SELECT COUNT(*) FROM users", &[])
///     .await?
///     .into_row()
///     .await?
///     .map(|row| row.get(0))
///     .transpose()?
///     .unwrap_or(0);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Pool {
    inner: Arc<Inner>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("options", &self.inner.options)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl Pool {
    /// Creates a pool that opens connections with [`Client::connect`]. No connection is opened yet.
    pub fn new(config: Config, options: PoolOptions) -> Self {
        Self::with_connect(options, move || Client::connect(config.clone()))
    }

    /// Creates a pool from an ADO.NET-style connection string, with the pooling keys it holds
    /// ([`PoolOptions::from_connection_string`]).
    pub fn from_connection_string(s: &str) -> Result<Self> {
        Ok(Self::new(
            Config::from_connection_string(s)?,
            PoolOptions::from_connection_string(s)?,
        ))
    }

    /// Creates a pool that opens connections with `connect`, for example [`Client::connect_with_token_provider`].
    pub fn with_connect<F, Fut>(options: PoolOptions, connect: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Client>> + Send + 'static,
    {
        let max_size = options.max_size.max(1);
        Self {
            inner: Arc::new(Inner {
                connect: Arc::new(move || Box::pin(connect())),
                options,
                permits: Arc::new(Semaphore::new(max_size)),
                state: Mutex::new(State {
                    idle: Vec::new(),
                    open: 0,
                }),
            }),
        }
    }

    /// The pool settings.
    pub fn options(&self) -> &PoolOptions {
        &self.inner.options
    }

    /// The pool's connection counts.
    pub fn status(&self) -> PoolStatus {
        let state = self.inner.state();
        PoolStatus {
            open: state.open,
            idle: state.idle.len(),
        }
    }

    /// Closes the idle connections. Connections in use are not affected.
    pub fn clear(&self) {
        let idle = {
            let mut state = self.inner.state();
            let idle = core::mem::take(&mut state.idle);
            state.open -= idle.len();
            idle
        };
        drop(idle);
    }

    /// Takes an idle connection, or opens one. Waits up to [`PoolOptions::checkout_timeout`] when
    /// [`PoolOptions::max_size`] connections are in use, then fails with [`Error::Timeout`].
    ///
    /// Cancel safe: a connection being opened when the future is dropped is closed.
    pub async fn get(&self) -> Result<PooledClient> {
        let inner = &self.inner;
        let permit = tokio::time::timeout(
            inner.options.checkout_timeout,
            Arc::clone(&inner.permits).acquire_owned(),
        )
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Usage(String::from("the pool is closed")))?;

        loop {
            let idle = {
                let mut state = inner.state();
                let idle = state.idle.pop();
                if idle.is_none() {
                    // Reserved under the lock: with no idle connection and a permit held, open < max_size.
                    state.open += 1;
                }
                idle
            };
            let Some(Idle {
                mut client,
                created,
                since,
            }) = idle
            else {
                break;
            };
            if let Some(client) = self.revive(&mut client, created, since).await.then_some(client) {
                return Ok(PooledClient::new(client, created, Arc::clone(inner), permit));
            }
            inner.closed_one();
        }

        let mut reservation = Reservation { inner, kept: false };
        let client = (inner.connect)().await?;
        reservation.kept = true;
        Ok(PooledClient::new(client, Instant::now(), Arc::clone(inner), permit))
    }

    /// Makes an idle connection ready for a new user; `false` when it must be closed instead.
    async fn revive(&self, client: &mut Client, created: Instant, since: Instant) -> bool {
        if self.inner.expired(created, Some(since)) || !client.check_idle_alive() {
            return false;
        }
        if client.has_pending_response() && client.cancel().await.is_err() {
            return false;
        }
        if self.inner.options.test_on_checkout && client.execute("SELECT 1", &[]).await.is_err() {
            return false;
        }
        !client.is_broken()
    }
}

/// An `open` slot reserved while a connection is opened, given back if that fails or is cancelled.
struct Reservation<'a> {
    inner: &'a Inner,
    /// Set once the connection is open: it then holds the slot.
    kept: bool,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if !self.kept {
            self.inner.closed_one();
        }
    }
}

/// A connection taken from a [`Pool`]. It dereferences to [`Client`], and goes back to the pool when dropped.
pub struct PooledClient {
    client: Option<Client>,
    created: Instant,
    pool: Arc<Inner>,
    _permit: OwnedSemaphorePermit,
}

impl fmt::Debug for PooledClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledClient")
            .field("client", &self.client)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

impl PooledClient {
    fn new(client: Client, created: Instant, pool: Arc<Inner>, permit: OwnedSemaphorePermit) -> Self {
        Self {
            client: Some(client),
            created,
            pool,
            _permit: permit,
        }
    }

    /// Takes the connection out of the pool, which then opens another one when needed.
    pub fn detach(mut self) -> Client {
        self.pool.closed_one();
        self.client.take().expect("the client is present until drop")
    }

    /// Closes the connection instead of returning it to the pool, for example after changing server-level state
    /// that a reset does not undo.
    pub fn discard(mut self) {
        self.pool.closed_one();
        drop(self.client.take());
    }
}

impl Deref for PooledClient {
    type Target = Client;

    fn deref(&self) -> &Client {
        self.client.as_ref().expect("the client is present until drop")
    }
}

impl DerefMut for PooledClient {
    fn deref_mut(&mut self) -> &mut Client {
        self.client.as_mut().expect("the client is present until drop")
    }
}

impl Drop for PooledClient {
    fn drop(&mut self) {
        let Some(mut client) = self.client.take() else {
            return;
        };
        if client.is_broken() || self.pool.expired(self.created, None) {
            self.pool.closed_one();
            return;
        }
        client.reset_connection();
        self.pool.state().idle.push(Idle {
            client,
            created: self.created,
            since: Instant::now(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_from_connection_string() {
        let options =
            PoolOptions::from_connection_string("Server=db;Max Pool Size=5;Load Balance Timeout=60;Pooling=true")
                .unwrap();
        assert_eq!(options.max_size, 5);
        assert_eq!(options.max_lifetime, Some(Duration::from_secs(60)));

        let options = PoolOptions::from_connection_string("Connection Lifetime=0").unwrap();
        assert_eq!(options.max_lifetime, None);
        assert_eq!(options, PoolOptions::default());

        assert!(PoolOptions::from_connection_string("Max Pool Size=0").is_err());
        assert!(PoolOptions::from_connection_string("Max Pool Size=many").is_err());
    }

    #[tokio::test]
    async fn failed_connects_free_their_slot() {
        let pool = Pool::with_connect(
            PoolOptions {
                max_size: 1,
                checkout_timeout: Duration::from_millis(50),
                ..PoolOptions::default()
            },
            || async { Err(Error::Closed) },
        );
        for _ in 0..3 {
            assert!(matches!(pool.get().await, Err(Error::Closed)));
            assert_eq!(pool.status(), PoolStatus { open: 0, idle: 0 });
        }
    }
}
