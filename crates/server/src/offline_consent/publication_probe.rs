//! Observe the transaction which actually holds an authority lock in a mounted request.
use tokio::sync::watch;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Phase {
    Publication,
    Withdrawal,
    BeforeExternalReply,
}

tokio::task_local! {
    pub(crate) static PAUSE: (Phase, watch::Sender<Option<i32>>, watch::Receiver<bool>);
}

pub(crate) async fn locked(phase: Phase, connection: &mut sqlx::PgConnection) -> sqlx::Result<()> {
    let probe = PAUSE
        .try_with(|(wanted, acquired, release)| {
            (*wanted == phase && !*release.borrow()).then(|| (acquired.clone(), release.clone()))
        })
        .ok()
        .flatten();
    if let Some((acquired, mut release)) = probe {
        let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(connection)
            .await?;
        acquired.send_replace(Some(pid));
        tokio::time::timeout(
            std::time::Duration::from_secs(12),
            release.wait_for(|done| *done),
        )
        .await
        .map_err(|_| sqlx::Error::Protocol("publication test did not resume".into()))?
        .map_err(|_| sqlx::Error::Protocol("publication test closed".into()))?;
    }
    Ok(())
}
