//! Admission must precede body reading and all database-using middleware.
//! A lease follows checked-out connections through protocol/pool cleanup.
use sqlx::{pool::PoolConnection, PgConnection, PgPool, Postgres};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::sync::OnceLock;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) mod async_store;
mod creation;
mod current;
#[cfg(test)]
mod deployment;
mod history;
mod observations;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityClass {
    Ordinary,
    Revocation,
    Snapshot,
}

#[cfg(test)]
pub(crate) async fn reserve_class_for_test(class: CapacityClass) -> OwnedSemaphorePermit {
    let (limit, count) = match class {
        CapacityClass::Ordinary => (&*REQUESTS, MAX_REQUESTS as u32),
        CapacityClass::Revocation => (&*REVOCATIONS, 1),
        CapacityClass::Snapshot => (&*SNAPSHOTS, 1),
    };
    tokio::time::timeout(
        Duration::from_secs(10),
        limit.clone().acquire_many_owned(count),
    )
    .await
    .unwrap()
    .unwrap()
}

pub(crate) const MAX_REQUESTS: usize = 4;
static REQUESTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_REQUESTS)));
static REVOCATIONS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1)));
static SNAPSHOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1)));
static COMMIT_BOUNDARY: Mutex<()> = Mutex::new(());

/// No constructor accepts a caller-supplied claim or bypass flag.
#[derive(Clone)]
pub struct Admission {
    _permit: Arc<OwnedSemaphorePermit>,
    ownership: Arc<()>,
    limit: Arc<Semaphore>,
    class: CapacityClass,
    parent: Option<Arc<Self>>,
    #[cfg(test)]
    witness: Arc<OnceLock<WitnessBinding>>,
    #[cfg(test)]
    deployment: Option<Arc<super::witness::deployment::work::Owner>>,
    started: Arc<AtomicBool>,
    current: Option<Arc<current::Binding>>,
    failed: Arc<AtomicBool>,
}

#[cfg(test)]
struct WitnessBinding {
    epoch: super::witness::epoch::EpochBinding,
    store_label: String,
    history: Arc<super::witness::work::HistoryOwner>,
}

impl Admission {
    pub(super) fn is_snapshot(&self) -> bool {
        self.class == CapacityClass::Snapshot
    }

    pub(super) fn execution_budget(&self) -> Duration {
        match self.class {
            CapacityClass::Snapshot => Duration::from_secs(3600),
            CapacityClass::Ordinary | CapacityClass::Revocation => Duration::from_secs(30),
        }
    }

    #[cfg(test)]
    pub(super) fn prepare_witness_binding(&self) -> Result<(), sqlx::Error> {
        self.ensure_open()?;
        if Arc::strong_count(&self.ownership) != 1
            || self.parent.is_some()
            || self.started.load(Ordering::SeqCst)
            || self.witness.get().is_some()
            || self.deployment.is_some()
            || self.current.is_some()
        {
            return Err(sqlx::Error::Protocol(
                "Organizations witness requires fresh exclusive work".into(),
            ));
        }
        Ok(())
    }

    pub fn epoch_binding(&self) -> Result<&super::witness::epoch::EpochBinding, sqlx::Error> {
        self.ensure_open()?;
        if let Some(binding) = &self.current {
            return binding
                .epoch
                .as_ref()
                .ok_or_else(|| sqlx::Error::Protocol("Environment scope required".into()));
        }
        #[cfg(test)]
        {
            return self
                .witness
                .get()
                .map(|binding| &binding.epoch)
                .ok_or_else(|| {
                    sqlx::Error::Protocol("Organizations witness admission required".into())
                });
        }
        #[cfg(not(test))]
        Err(sqlx::Error::Protocol(
            "selected runtime admission required".into(),
        ))
    }

    pub(crate) fn store_label(&self) -> Result<Option<&str>, sqlx::Error> {
        self.ensure_open()?;
        #[cfg(test)]
        {
            return Ok(self
                .witness
                .get()
                .map(|binding| binding.store_label.as_str())
                .or_else(|| self.deployment.as_ref().map(|owner| owner.store_label())));
        }
        #[cfg(not(test))]
        Ok(None)
    }

    pub(super) fn start_store_work(&self) -> Result<(), sqlx::Error> {
        self.ensure_open()?;
        self.started.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) fn same_work(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.ownership, &other.ownership)
    }

    /// A cancelled caller does not cancel its synchronous store worker. Redis
    /// facades and their drivers retain this admission through actual cleanup.
    pub(crate) async fn blocking<T, F>(&self, function: F) -> Result<T, sqlx::Error>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.start_store_work()?;
        let owner = self.clone();
        tokio::task::spawn_blocking(move || crate::redis_io::organization::scope(owner, function))
            .await
            .map_err(|_| sqlx::Error::Protocol("Organizations store worker failed".into()))?
    }

    #[cfg(test)]
    pub(crate) fn available_for_test() -> usize {
        REQUESTS.available_permits()
    }

    #[cfg(test)]
    pub(crate) fn isolated_for_test() -> Result<Self, sqlx::Error> {
        Self::from_limit(&Arc::new(Semaphore::new(1)))
    }

    #[cfg(test)]
    pub(crate) fn closure_probe_for_test(&self) -> Arc<Semaphore> {
        self.limit.clone()
    }

    #[cfg(test)]
    pub(crate) async fn completion_for_test(self) -> Result<(), sqlx::Error> {
        self.wait_for_exclusive_completion().await
    }

    #[cfg(test)]
    pub(crate) async fn drain_for_test() -> Result<(), Box<dyn std::error::Error>> {
        // Pool closure may finish before the cleanup task releases its own
        // permit. Observe actual ownership without reopening or resetting it.
        let ordinary = tokio::time::timeout(
            Duration::from_secs(30),
            REQUESTS.clone().acquire_many_owned(MAX_REQUESTS as u32),
        )
        .await??;
        let revocation =
            tokio::time::timeout(Duration::from_secs(30), REVOCATIONS.clone().acquire_owned())
                .await??;
        let snapshot =
            tokio::time::timeout(Duration::from_secs(30), SNAPSHOTS.clone().acquire_owned())
                .await??;
        drop((ordinary, revocation, snapshot));
        Ok(())
    }

    pub(crate) fn close_until_restart(&self) {
        if cfg!(not(test)) || self.current.is_some() {
            // SQL transactions and domain receipts govern uncertain outcomes.
            // Refuse this work; a failed request does not poison shared capacity.
            self.failed.store(true, Ordering::SeqCst);
            return;
        }
        let _boundary = COMMIT_BOUNDARY
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.limit.close();
        if let Some(parent) = &self.parent {
            parent.limit.close();
        }
    }

    // The linearization point is this check under the closure lock. No database
    // I/O occurs under the lock; a commit admitted first may finish afterward.
    pub(crate) fn admit_commit(&self) -> Result<(), sqlx::Error> {
        if cfg!(not(test)) || self.current.is_some() {
            return self.start_store_work();
        }
        let _boundary = COMMIT_BOUNDARY.lock().map_err(|_| {
            self.limit.close();
            sqlx::Error::PoolClosed
        })?;
        self.start_store_work()
    }

    pub fn try_acquire() -> Result<Self, sqlx::Error> {
        Self::from_limit(&REQUESTS)
    }

    /// Only the revoke-only route may use this separate process-wide reserve.
    pub(crate) fn try_acquire_revocation() -> Result<Self, sqlx::Error> {
        Self::from_class(&REVOCATIONS, CapacityClass::Revocation)
    }

    /// Reserved for the read-only snapshot worker. Ordinary mutations retain
    /// their existing connection and transaction deadlines.
    pub(crate) fn try_acquire_snapshot() -> Result<Self, sqlx::Error> {
        Self::from_class(&SNAPSHOTS, CapacityClass::Snapshot)
    }

    /// Live authority work consumes ordinary capacity and retains the snapshot
    /// lease through any detached session/SQL/pool cleanup it owns.
    pub(crate) fn current_snapshot_authority(&self) -> Result<Self, sqlx::Error> {
        self.start_store_work()?;
        if self.class != CapacityClass::Snapshot {
            return Err(sqlx::Error::Protocol("snapshot admission required".into()));
        }
        if let Some(binding) = &self.current {
            let mut current = binding
                .runtime
                .admit(
                    CapacityClass::Ordinary,
                    binding.epoch.as_ref().map(|epoch| epoch.environment_id()),
                )
                .map_err(|_| sqlx::Error::PoolTimedOut)?;
            current.parent = Some(Arc::new(self.clone()));
            return Ok(current);
        }
        #[cfg(test)]
        {
            let mut current = Self::try_acquire()?;
            current.witness = self.witness.clone();
            current.deployment = self.deployment.clone();
            current.parent = Some(Arc::new(self.clone()));
            return Ok(current);
        }
        #[cfg(not(test))]
        Err(sqlx::Error::PoolClosed)
    }

    fn from_limit(limit: &Arc<Semaphore>) -> Result<Self, sqlx::Error> {
        Self::from_class(limit, CapacityClass::Ordinary)
    }

    #[cfg(test)]
    pub(crate) fn isolated_class_for_test(class: CapacityClass) -> Result<Self, sqlx::Error> {
        Self::from_class(&Arc::new(Semaphore::new(1)), class)
    }

    fn from_class(limit: &Arc<Semaphore>, class: CapacityClass) -> Result<Self, sqlx::Error> {
        limit
            .clone()
            .try_acquire_owned()
            .map(|permit| Self {
                _permit: Arc::new(permit),
                ownership: Arc::new(()),
                limit: limit.clone(),
                class,
                parent: None,
                #[cfg(test)]
                witness: Arc::new(OnceLock::new()),
                #[cfg(test)]
                deployment: None,
                started: Arc::new(AtomicBool::new(false)),
                current: None,
                failed: Arc::new(AtomicBool::new(false)),
            })
            .map_err(|error| match error {
                tokio::sync::TryAcquireError::NoPermits => sqlx::Error::PoolTimedOut,
                tokio::sync::TryAcquireError::Closed => sqlx::Error::PoolClosed,
            })
    }

    pub(crate) fn ensure_open(&self) -> Result<(), sqlx::Error> {
        if self.failed.load(Ordering::SeqCst) {
            return Err(sqlx::Error::PoolClosed);
        }
        if let Some(binding) = &self.current {
            binding.runtime.ensure_open()?;
        }
        if let Some(parent) = &self.parent {
            parent.ensure_open()?;
        }
        if self.limit.is_closed() {
            Err(sqlx::Error::PoolClosed)
        } else {
            Ok(())
        }
    }

    /// The last retained owner is the witness coordinator itself. A cancelled
    /// checkout, connection or pool-return task keeps its clone until confirmed
    /// completion, or closes the class on uncertainty. No transport timeout can
    /// manufacture this observation. The witness remains pending on any error.
    pub(super) async fn wait_for_exclusive_completion(&self) -> Result<(), sqlx::Error> {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                self.ensure_open()?;
                if Arc::strong_count(&self.ownership) == 1 {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    pub async fn connection(&self, pool: &PgPool) -> Result<AdmittedConnection, sqlx::Error> {
        self.connection_retaining(pool, None).await
    }

    /// An optional route permit follows the checkout and its cleanup even
    /// when the HTTP waiter or the original query future is dropped.
    pub(crate) async fn connection_retaining(
        &self,
        pool: &PgPool,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<AdmittedConnection, sqlx::Error> {
        self.start_store_work()?;
        // An opaque pool acquisition can run connection hooks. Its owner must
        // survive caller cancellation until the pool's own finite deadline.
        if pool.options().get_acquire_timeout() > Duration::from_secs(30) {
            return Err(sqlx::Error::Configuration(
                "Organizations pool acquisition exceeds 30 seconds".into(),
            ));
        }
        let pool = match &self.current {
            Some(binding) => binding.runtime.connection_pool(pool, self.class)?,
            None => pool,
        }
        .clone();
        let admission = self.clone();
        tokio::spawn(async move {
            let mut acquisition = Acquisition { admission: admission.clone(), finished: false };
            let connection = pool.acquire().await;
            acquisition.finished = true;
            let connection = connection?;
            let mut owned = AdmittedConnection {
                connection: Some(connection),
                permit,
                admission,
                previous: None,
                pending_begin: false,
                runtime: tokio::runtime::Handle::current(),
            };
            let previous: Vec<String> = sqlx::query_scalar(
                "SELECT ARRAY[current_setting('statement_timeout'),current_setting('lock_timeout'),current_setting('idle_in_transaction_session_timeout'),current_setting('transaction_timeout'),current_setting('application_name')]",
            )
            .fetch_one(owned.as_mut()?)
            .await?;
            owned.previous = Some(previous.try_into().map_err(|_| {
                sqlx::Error::Protocol("incomplete Organizations timeout settings".into())
            })?);
            let (idle, transaction) = if owned.admission.class == CapacityClass::Snapshot { (30_000i64, 3_600_000i64) } else { (10_000, 20_000) };
            sqlx::query(
                "SELECT set_config(name,LEAST(COALESCE(NULLIF(setting::bigint,0),budget),budget)::text,false) FROM pg_settings JOIN (VALUES ('statement_timeout',5000::bigint),('lock_timeout',1000::bigint),('idle_in_transaction_session_timeout',$1::bigint),('transaction_timeout',$2::bigint)) AS limits(name,budget) USING(name)",
            ).bind(idle).bind(transaction)
            .execute(owned.as_mut()?)
            .await?;
            if let Some(label) = owned.admission.store_label()?.map(str::to_owned) {
                sqlx::query("SELECT set_config('application_name',$1,false)")
                    .bind(label).execute(owned.as_mut()?).await?;
            }
            let admission = owned.admission.clone();
            admission.observe_primary(owned.as_mut()?).await?;
            Ok(owned)
        })
        .await
        .map_err(|error| sqlx::Error::Protocol(format!("Organizations connection worker failed: {error}")))?
    }
}

struct Acquisition {
    admission: Admission,
    finished: bool,
}

impl Drop for Acquisition {
    fn drop(&mut self) {
        if !self.finished {
            self.admission.close_until_restart();
        }
    }
}

pub struct AdmittedConnection {
    permit: Option<Arc<OwnedSemaphorePermit>>,
    connection: Option<PoolConnection<Postgres>>,
    admission: Admission,
    previous: Option<[String; 5]>,
    pending_begin: bool,
    runtime: tokio::runtime::Handle,
}

impl AdmittedConnection {
    pub fn as_mut(&mut self) -> Result<&mut PgConnection, sqlx::Error> {
        if self.pending_begin {
            return Err(sqlx::Error::Protocol("previous BEGIN is unresolved".into()));
        }
        self.admission.ensure_open()?;
        self.connection.as_deref_mut().ok_or_else(|| {
            sqlx::Error::Protocol("Organizations connection already released".into())
        })
    }

    pub(crate) async fn begin_raw(
        &mut self,
        statement: Option<std::borrow::Cow<'static, str>>,
    ) -> Result<(), sqlx::Error> {
        self.admission.ensure_open()?;
        let connection = self.connection.as_deref_mut().ok_or_else(|| {
            sqlx::Error::Protocol("Organizations connection already released".into())
        })?;
        crate::dcr_persistence::admitted_connection::begin_raw_tracked(
            connection,
            &mut self.pending_begin,
            statement,
        )
        .await
    }

    /// Keep an interrupted BEGIN owned even before SQLx observes its reply.
    pub async fn begin(&mut self) -> Result<sqlx::Transaction<'_, Postgres>, sqlx::Error> {
        self.admission.ensure_open()?;
        let connection = self.connection.as_deref_mut().ok_or_else(|| {
            sqlx::Error::Protocol("Organizations connection already released".into())
        })?;
        crate::dcr_persistence::admitted_connection::begin_tracked(
            connection,
            &mut self.pending_begin,
            None,
        )
        .await
    }

    pub async fn release(mut self) {
        if let Some(cleanup) = self.take_cleanup() {
            let _ = tokio::spawn(cleanup.run()).await;
        }
    }

    fn take_cleanup(&mut self) -> Option<Cleanup> {
        self.connection.take().map(|connection| Cleanup {
            _permit: self.permit.take(),
            connection: Some(connection),
            admission: self.admission.clone(),
            previous: self.previous.take(),
            pending_begin: self.pending_begin,
            finished: false,
            runtime: self.runtime.clone(),
        })
    }
}

// This owner must never spawn another cleanup from its destructor. A dying
// runtime cancels newly spawned futures before polling them.
struct Cleanup {
    _permit: Option<Arc<OwnedSemaphorePermit>>,
    connection: Option<PoolConnection<Postgres>>,
    admission: Admission,
    previous: Option<[String; 5]>,
    pending_begin: bool,
    finished: bool,
    runtime: tokio::runtime::Handle,
}

impl Cleanup {
    async fn run(mut self) {
        // A server-side statement timeout cannot bound a lost network reply or
        // a pool hook. Dropping this future closes admission on uncertainty.
        let _ = tokio::time::timeout(Duration::from_secs(30), self.drain_and_restore()).await;
    }

    async fn drain_and_restore(&mut self) {
        let Some(connection) = self.connection.as_mut() else {
            return;
        };
        if crate::dcr_persistence::admitted_connection::rollback_cleanup(
            connection,
            self.pending_begin,
        )
        .await
        .is_err()
        {
            return;
        }
        let restored = if let Some([statement, lock, idle, transaction, application]) =
            self.previous.take()
        {
            sqlx::query("SELECT set_config('statement_timeout',$1,false),set_config('lock_timeout',$2,false),set_config('idle_in_transaction_session_timeout',$3,false),set_config('transaction_timeout',$4,false),set_config('application_name',$5,false)")
                .bind(statement).bind(lock).bind(idle).bind(transaction).bind(application)
                .execute(&mut **connection).await.is_ok()
        } else {
            false
        };
        let observed = restored && self.admission.observe_primary(connection).await.is_ok();
        if observed {
            // SQLx transfers the live connection into its return future. The
            // fallback must not detach the empty wrapper after interruption.
            if let Some(mut returning) = self.connection.take() {
                returning.return_to_pool().await;
            }
            self.finished = true;
        } else if let Some(connection) = self.connection.take() {
            // SQLx close sends Terminate and shuts down the transport without
            // waiting for the backend. A lost ReadyForQuery is not proof that
            // a query or commit has ended; preserve the closed admission class.
            let _ = connection.close().await;
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if !self.finished {
            // An interrupted cleanup does not prove that the server stopped.
            // Close this admission class until process restart; never replenish
            // its capacity on an unconfirmed cleanup or shutdown.
            self.admission.close_until_restart();
            if let Some(connection) = self.connection.take() {
                // Detach before dropping the transport, never return a dirty
                // connection to the pool. SQLx may schedule pool maintenance;
                // enter the original handle even when dropped outside runtime.
                let _entered = self.runtime.enter();
                drop(connection.detach());
            }
        }
    }
}

impl Drop for AdmittedConnection {
    fn drop(&mut self) {
        if let Some(cleanup) = self.take_cleanup() {
            self.runtime.spawn(cleanup.run());
        }
    }
}

#[cfg(test)]
pub(in crate::organizations) mod tests;
