use super::*;
use crate::organizations::authentication::OriginalAuthentication;
use sqlx::{Postgres, Row, Transaction};

#[derive(Default)]
pub(super) struct Captured {
    pub(super) owner: Option<crate::web::auth_session::UpstreamOwner>,
    pub(super) authentication: Option<OriginalAuthentication>,
}

/// Called only after ID Token validation and the callback's identity/profile writes.
/// These are provenance facts; accepted MFA policy is checked separately at use.
pub(super) async fn capture(
    tx: &mut Transaction<'_, Postgres>,
    request: &UpstreamAuthRequest,
    exchange: &super::super::upstream_callback_exchange::UpstreamCallbackExchange,
    user: &UpstreamCallbackUserResolution,
) -> Result<Captured, sqlx::Error> {
    let Some(user_id) = user.local_end_user_id else {
        return Ok(Captured::default());
    };
    let Some(observed_at) = now_epoch_secs().ok().and_then(|v| i64::try_from(v).ok()) else {
        return Ok(Captured::default());
    };
    let row = sqlx::query("SELECT l.id,l.binding_revision,l.binding_provenance,u.organization_identity_revision FROM aegaeon.account_links l JOIN aegaeon.end_users u ON u.id=l.end_user_id AND u.environment_id=l.environment_id WHERE l.environment_id=$1 AND l.connection_id=$2 AND l.upstream_issuer=$3 COLLATE \"C\" AND l.upstream_sub_hash=$4 COLLATE \"C\" AND u.id=$5 AND u.subject=$6 COLLATE \"C\" AND u.status='ACTIVE' FOR SHARE OF l,u")
        .bind(request.context.environment_id).bind(request.context.connection_id)
        .bind(&request.issuer).bind(&exchange.upstream_sub_hash).bind(user_id)
        .bind(&user.user_id).fetch_optional(&mut **tx).await?;
    let Some(row) = row else {
        return Ok(Captured::default());
    };
    let owner = crate::web::auth_session::UpstreamOwner {
        context: request.context,
        issuer: exchange.id_token.claims.iss.clone(),
        upstream_client_id: request.client_id.clone(),
        upstream_subject_hash: exchange.upstream_sub_hash.clone(),
        user_id,
        subject: user.user_id.clone(),
        identity_revision: row.try_get("organization_identity_revision")?,
        account_link_id: row.try_get("id")?,
        account_link_revision: row.try_get("binding_revision")?,
        account_link_provenance: row.try_get("binding_provenance")?,
    };
    let authentication = exchange.id_token.claims.auth_time.and_then(|auth_time| {
        let evidence = OriginalAuthentication {
            version: 1,
            context: owner.context,
            issuer: owner.issuer.clone(),
            upstream_client_id: owner.upstream_client_id.clone(),
            upstream_subject_hash: owner.upstream_subject_hash.clone(),
            user_id: owner.user_id,
            subject: owner.subject.clone(),
            identity_revision: owner.identity_revision,
            account_link_id: owner.account_link_id,
            account_link_revision: owner.account_link_revision,
            account_link_provenance: owner.account_link_provenance.clone(),
            auth_time,
            observed_at,
            acr: exchange.id_token.claims.acr.clone(),
            amr: exchange.id_token.claims.amr.clone(),
        };
        evidence.validate().is_ok().then_some(evidence)
    });
    Ok(Captured {
        owner: authentication.is_none().then_some(owner),
        authentication,
    })
}
