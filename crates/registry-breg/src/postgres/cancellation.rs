// SPDX-License-Identifier: Apache-2.0

//! Cancel-on-drop ownership of one pooled session.
//!
//! A request runs its PostgreSQL work on a session it checked out of the
//! runtime pool. When the request is abandoned while a statement is in flight
//! (its deadline passes and the boundary drops its future), PostgreSQL keeps
//! executing that statement unless it is told to stop. Returning such a
//! session to the pool makes the next checkout wait behind it and then
//! replace it, so the abandoned backend keeps running beside a new one and
//! the session count climbs past the pool bound.
//!
//! [`QueryCancellationGuard`] owns the session for the request instead.
//! Disarmed, it hands the session back to the pool as usual. Dropped armed,
//! it cancels whatever the session is executing, waits for the session to
//! acknowledge, and only then discards it, so the pool slot stays occupied
//! until the abandoned backend has stopped working and no replacement starts
//! beside it.

use std::time::Duration;

use deadpool_postgres::ClientWrapper;
use tokio::sync::OwnedSemaphorePermit;
use tokio_postgres::{CancelToken, Client};

use super::RuntimePool;

/// How long a guard waits for the cancel request and then for the cancelled
/// session to drain before it discards the session anyway.
const QUERY_CANCEL_TIMEOUT: Duration = Duration::from_secs(2);

/// Owns a pooled session for one request and stops its in-flight statement
/// when the request is abandoned. See the module documentation.
pub(crate) struct QueryCancellationGuard {
    pool: RuntimePool,
    client: Option<deadpool_postgres::Client>,
    cancel_token: tokio_postgres::CancelToken,
    permit: Option<OwnedSemaphorePermit>,
    armed: bool,
}

impl QueryCancellationGuard {
    pub(crate) fn new(pool: RuntimePool, client: deadpool_postgres::Client) -> Self {
        let cancel_token = client.cancel_token();
        Self {
            pool,
            client: Some(client),
            cancel_token,
            permit: None,
            armed: true,
        }
    }

    /// Hold `permit` for as long as the session is in use. An abandoned
    /// session gives it up only once it has stopped.
    pub(crate) fn holding(mut self, permit: OwnedSemaphorePermit) -> Self {
        self.permit = Some(permit);
        self
    }

    pub(crate) fn client(&mut self) -> &mut deadpool_postgres::Client {
        self.client
            .as_mut()
            .expect("the guarded client is present while guarded")
    }

    /// Declare the session idle: dropping the guard now returns it to the
    /// pool without a cancellation.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    /// Cancel the in-flight statement, wait for the session to drain, and
    /// discard it before returning. The work runs on its own task, so a
    /// caller abandoned while it waits still has the session stopped.
    pub(crate) async fn cancel_and_discard(&mut self) {
        self.armed = false;
        if let Some(client) = self.client.take() {
            if let Some(stopping) = stop_in_background(
                self.pool.clone(),
                self.cancel_token.clone(),
                client,
                self.permit.take(),
            ) {
                let _ = stopping.await;
            }
        }
    }
}

impl Drop for QueryCancellationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(client) = self.client.take() {
            let _ = stop_in_background(
                self.pool.clone(),
                self.cancel_token.clone(),
                client,
                self.permit.take(),
            );
        }
    }
}

/// Stop `client` on a task of its own and return that task. Without a
/// runtime nothing can send the cancel request, so the session is discarded
/// at once; it is never returned to the pool either way.
fn stop_in_background(
    pool: RuntimePool,
    token: tokio_postgres::CancelToken,
    client: deadpool_postgres::Client,
    permit: Option<OwnedSemaphorePermit>,
) -> Option<tokio::task::JoinHandle<()>> {
    let session = Discarded {
        pool,
        client: Some(client),
        _permit: permit,
    };
    let runtime = tokio::runtime::Handle::try_current().ok()?;
    Some(runtime.spawn(stop_and_discard(session, token)))
}

/// A session on its way out of the pool. However the task holding it ends,
/// finished, cancelled at runtime shutdown, or panicking, dropping it
/// discards the session, so its pool slot and its permit are released only
/// then and the session is never reused.
struct Discarded {
    pool: RuntimePool,
    client: Option<deadpool_postgres::Client>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Drop for Discarded {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            self.pool.discard(client);
        }
    }
}

/// Ask PostgreSQL to cancel what the session is executing, then wait until
/// the session has answered everything queued on it, before it is discarded.
///
/// The session is discarded even when it drains cleanly: the cancel request
/// travels on its own connection and may land on whatever the session runs
/// next, so a cancelled session is never reused.
async fn stop_and_discard(session: Discarded, token: tokio_postgres::CancelToken) {
    if let Some(client) = &session.client {
        cancel_and_drain(&session.pool, token, client).await;
    }
}

async fn cancel_and_drain(pool: &RuntimePool, token: CancelToken, client: &Client) {
    let _ = tokio::time::timeout(QUERY_CANCEL_TIMEOUT, pool.cancel_query(token)).await;
    // The empty query is answered only after every request queued before
    // it, including the cancelled statement and the rollback its dropped
    // transaction queued, so its answer means the backend is idle.
    let _ = tokio::time::timeout(QUERY_CANCEL_TIMEOUT, client.simple_query("")).await;
}

/// The dedicated staging session retains its permit while cancellation drains it.
pub(crate) struct AttachmentStagingGuard {
    pool: RuntimePool,
    session: Option<(ClientWrapper, OwnedSemaphorePermit)>,
}

impl AttachmentStagingGuard {
    pub(super) fn new(
        pool: RuntimePool,
        client: ClientWrapper,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            pool,
            session: Some((client, permit)),
        }
    }

    pub(crate) fn client(&mut self) -> &mut ClientWrapper {
        &mut self
            .session
            .as_mut()
            .expect("the staging session is guarded")
            .0
    }

    pub(crate) fn disarm(mut self) {
        drop(self.session.take());
    }
}

impl Drop for AttachmentStagingGuard {
    fn drop(&mut self) {
        if let Some((client, permit)) = self.session.take() {
            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                return;
            };
            let pool = self.pool.clone();
            runtime.spawn(async move {
                cancel_and_drain(&pool, client.cancel_token(), &client).await;
                drop(client);
                drop(permit);
            });
        }
    }
}

#[cfg(all(test, feature = "postgres-tls-test"))]
mod tests {
    use std::{env, fs, future::poll_fn, pin::pin};

    use futures_core::Stream;
    use tokio::time::{sleep, timeout};
    use tokio_postgres::{error::SqlState, SimpleQueryMessage};

    use super::*;
    use crate::postgres::{ConnectionConfig, PoolBounds};

    const STATEMENT: &str = "SELECT 1 FROM pg_catalog.pg_sleep(30)";

    async fn tls_backend_pid(client: &Client) -> i32 {
        let row = client
            .query_one(
                "SELECT pid, ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid()",
                &[],
            )
            .await
            .unwrap_or_else(|_| panic!("read TLS state for this backend"));
        assert!(row.get::<_, bool>(1), "the staging backend must use TLS");
        row.get(0)
    }

    #[tokio::test]
    async fn verified_tls_attachment_staging_cancels_on_drop() {
        let url = env::var("BREG_TEST_TLS_DATABASE_URL").expect("TLS fixture URL is required");
        let ca_path = env::var("BREG_TEST_TLS_CA_DER_PATH").expect("TLS fixture CA is required");
        let ca = fs::read(ca_path).unwrap_or_else(|_| panic!("read the TLS fixture CA"));
        let connection_bound = Duration::from_secs(3);
        let bounds = PoolBounds::new(1, connection_bound, connection_bound, connection_bound)
            .expect("valid fixture connection bounds");
        let pool = ConnectionConfig::require_tls_with_custom_ca(&url, &ca, bounds)
            .expect("configure verified TLS with the fixture CA")
            .build_pool()
            .expect("build the fixture pool");

        timeout(Duration::from_secs(10), async {
            let observer = pool
                .get()
                .await
                .unwrap_or_else(|_| panic!("open the observer session"));
            let mut staging = pool
                .attachment_staging_connection()
                .await
                .unwrap_or_else(|_| panic!("open staging while the pool is full"));
            tls_backend_pid(staging.client()).await;
            staging.disarm();

            let mut staging = pool
                .attachment_staging_connection()
                .await
                .unwrap_or_else(|_| panic!("reacquire staging after disarm"));
            let staging_pid = tls_backend_pid(staging.client()).await;
            staging
                .client()
                .batch_execute("SET statement_timeout = 0")
                .await
                .unwrap_or_else(|_| panic!("disable the fixture's statement timeout"));
            // Queue the statement without waiting for a server response. Keep
            // its stream to read the result after dropping the guard.
            let mut rows = pin!(staging
                .client()
                .simple_query_raw(STATEMENT)
                .await
                .unwrap_or_else(|_| panic!("start the test-owned statement")));
            timeout(connection_bound, async {
                loop {
                    let waiting = observer
                        .query_one(
                            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity
                              WHERE pid = $1 AND state = 'active' AND query = $2
                              AND wait_event_type = 'Timeout' AND wait_event = 'PgSleep')",
                            &[&staging_pid, &STATEMENT],
                        )
                        .await
                        .unwrap_or_else(|_| panic!("observe the test-owned statement"))
                        .get::<_, bool>(0);
                    if waiting {
                        break;
                    }
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the test-owned statement must reach its wait before cancellation");
            drop(staging);
            let result = match poll_fn(|cx| rows.as_mut().poll_next(cx)).await {
                Some(Ok(SimpleQueryMessage::RowDescription(_))) => {
                    poll_fn(|cx| rows.as_mut().poll_next(cx)).await
                }
                result => result,
            };
            let Some(Err(error)) = result else {
                panic!("the test-owned statement must report cancellation");
            };
            assert!(
                error.code() == Some(&SqlState::QUERY_CANCELED),
                "the server must report SQLSTATE 57014 for the cancelled statement"
            );

            let mut replacement = pool
                .attachment_staging_connection()
                .await
                .unwrap_or_else(|_| panic!("reacquire staging after discard"));
            assert!(
                tls_backend_pid(replacement.client()).await != staging_pid,
                "reacquired staging must use a fresh backend"
            );
            replacement.disarm();
        })
        .await
        .expect("the staging TLS proof must finish within ten seconds");
    }
}
