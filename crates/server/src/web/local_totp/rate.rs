//! Durable bounded backoff using the existing budget namespace and cleanup.
use super::{pending::Pending, AppState};
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use crate::web::local_auth_support::{
    login_rate_limit_allows_async, login_rate_limit_keys_for_subject,
};
use http::HeaderMap;
use std::{net::SocketAddr, time::Duration};
pub(super) fn backoff_seconds(failures: i32) -> u64 {
    1u64 << failures.clamp(0, 6)
}
pub(super) async fn admit(
    state: &AppState,
    headers: &HeaderMap,
    remote: SocketAddr,
    pending: &Pending,
) -> Result<bool, ()> {
    let subject = state
        .transport
        .rate_limit_subject(Some(remote), headers)
        .map_err(|_| ())?;
    let keys =
        login_rate_limit_keys_for_subject("local-totp", &subject, pending.password.subject());
    // IP has a fixed 60-second burst window. The account's failure count never
    // lengthens this shared NAT budget; exponential buckets are account-bound.
    if !state
        .device
        .local_login_rate_limiter
        .clone()
        .try_check_with_limit_async(keys[0].clone(), 60)
        .await
        .map_err(|_| ())?
    {
        return Ok(false);
    }
    if !login_rate_limit_allows_async(
        state.device.local_login_rate_limiter.clone(),
        keys[1..].to_vec(),
    )
    .await
    .map_err(|_| ())?
    {
        return Ok(false);
    }
    let mut connection = AdmittedConnection::acquire(&state.db_pool)
        .await
        .map_err(|_| ())?;
    let result=tokio::time::timeout(Duration::from_secs(5), async {
        sqlx::query_scalar::<_,i32>("SELECT consecutive_failures FROM aegaeon.end_user_totp_replay_state WHERE environment_id=$1 AND end_user_id=$2")
            .bind(pending.password.environment_id()).bind(pending.password.end_user_id())
            .fetch_optional(connection.as_mut().map_err(|_|())?).await.map_err(|_|())
    }).await.map_err(|_|()).and_then(|r|r);
    connection.release().await;
    let seconds = backoff_seconds(result?.unwrap_or(0));
    let prefix = format!("totp-backoff:{}", pending.password.environment_id());
    let keys = vec![
        format!(
            "{prefix}:device:{}:{}",
            pending.password.end_user_id(),
            pending.device
        ),
        format!("{prefix}:user:{}", pending.password.end_user_id()),
    ];
    state
        .device
        .local_login_rate_limiter
        .clone()
        .try_check_backoff_all_async(keys, seconds)
        .await
        .map_err(|_| ())
}
