use super::*;

impl PostgresAuthCodeBackend {
    pub(in crate::authcode) async fn read(
        &self,
        code: &str,
    ) -> Result<Option<StoredAuthorizationCode>, AuthCodeStorageError> {
        let digest = sha256_digest(code.as_bytes());
        let mut connection = AdmittedConnection::acquire(&self.database.pool)
            .await
            .map_err(|_| unavailable())?;
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let row = sqlx::query_as::<_,(String, Vec<u8>, i64)>(
            "SELECT payload,client_digest,(extract(epoch from expires_at)*1000000)::bigint FROM aegaeon.runtime_authorization_codes WHERE namespace=$1 AND token_digest=$2 AND expires_at>statement_timestamp()")
            .bind(self.database.namespace.as_ref()).bind(digest.as_slice()).fetch_optional(connection.as_mut().map_err(|_| unavailable())?).await.map_err(|_| unavailable())?;
            let stored = row.map(|(payload, client, expiry)| decode(code, payload, &client, expiry)).transpose()?.flatten();
            current(connection.as_mut().map_err(|_| unavailable())?, stored, false).await
        }).await.map_err(|_| unavailable()).and_then(|result| result);
        connection.release().await;
        result
    }

    pub(in crate::authcode) async fn consume(
        &self,
        code: &str,
    ) -> Result<Option<AuthorizationCode>, AuthCodeStorageError> {
        let digest = sha256_digest(code.as_bytes());
        let mut connection = AdmittedConnection::acquire(&self.database.pool)
            .await
            .map_err(|_| unavailable())?;
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            crate::organizations::request_work::async_store::admit_current_commit().map_err(|_| unavailable())?;
            let mut tx = connection.begin().await.map_err(|_| unavailable())?;
            let row = sqlx::query_as::<_,(String,Vec<u8>,i64,bool)>("DELETE FROM aegaeon.runtime_authorization_codes WHERE namespace=$1 AND token_digest=$2 RETURNING payload,client_digest,(extract(epoch from expires_at)*1000000)::bigint,expires_at>clock_timestamp()")
                .bind(self.database.namespace.as_ref()).bind(digest.as_slice()).fetch_optional(&mut *tx).await.map_err(|_| unavailable())?;
            let stored = match row {
                Some((payload, client, expiry, true)) => decode(code, payload, &client, expiry)?,
                _ => None,
            };
            let stored = current(&mut tx, stored, true).await?;
            tx.commit().await.map_err(|_| unavailable())?;
            Ok(stored.map(|stored| stored.into_parts().0))
        }).await.map_err(|_| unavailable()).and_then(|result| result);
        connection.release().await;
        result
    }
}

async fn current(
    connection: &mut sqlx::PgConnection,
    stored: Option<StoredAuthorizationCode>,
    lock: bool,
) -> Result<Option<StoredAuthorizationCode>, AuthCodeStorageError> {
    if let Some(code) = stored.as_ref().map(StoredAuthorizationCode::code) {
        if let Some(authority) = &code.local_authentication {
            if !authority
                .current_under_policy_on(
                    connection,
                    &code.user_id,
                    None,
                    Some(code.auth_time_epoch_secs),
                    lock,
                )
                .await
                .map_err(|_| unavailable())?
            {
                return Ok(None);
            }
        }
    }
    Ok(stored)
}

fn decode(
    requested: &str,
    payload: String,
    client: &[u8],
    expiry: i64,
) -> Result<Option<StoredAuthorizationCode>, AuthCodeStorageError> {
    let Some(stored) = StoredAuthorizationCode::decode(requested, payload)? else {
        return Ok(None);
    };
    if !crate::util::constant_time_eq(client, &sha256_digest(stored.code().client_id.as_bytes()))
        || expiry_micros(stored.code().expires_at)? != expiry
    {
        return Err(unavailable());
    }
    Ok(Some(stored))
}
