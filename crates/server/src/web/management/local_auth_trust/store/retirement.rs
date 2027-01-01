//! Determine dependencies within the serialized Environment trust mutation.
use super::{
    error_response, extract_verified_mds_authority_certs, management_database_error,
    management_internal_error, EnvironmentTrustBundle, LocalAuthTrustPurpose, Postgres, Response,
    StatusCode, Transaction, TrustMutationContext, Uuid,
};
use crate::local_auth_verifier::{crl_reaches_anchor, mds_reaches_anchor};

fn in_use(request: &str) -> Response {
    error_response(
        StatusCode::CONFLICT,
        "trust_anchor_in_use",
        "An active CRL or an active or staged MDS snapshot requires this anchor",
        None,
        Some(request),
    )
}

async fn check_mds(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &TrustMutationContext<'_>,
    retired: &[u8],
    roots: &[&[u8]],
) -> Result<(), Response> {
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT compact_jws, floor(extract(epoch FROM staged_at))::bigint
         FROM aegaeon.environment_local_auth_mds_snapshots m
         JOIN aegaeon.environment_local_auth_trust_state s USING (environment_id)
         WHERE environment_id=$1 AND (m.active OR m.serial>coalesce(s.active_mds_serial,0))",
    )
    .bind(ctx.scope.environment)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| {
        management_database_error(ctx.request_id, &e, "Cannot inspect MDS dependencies")
    })?;
    for (blob, staged) in rows {
        let linked = |root: &[u8]| mds_reaches_anchor(&blob, root, staged);
        if linked(retired)
            .ok_or_else(|| management_internal_error(ctx.request_id, "Invalid stored MDS signer"))?
            && !roots.iter().any(|root| linked(root) == Some(true))
        {
            return Err(in_use(ctx.request_id));
        }
    }
    Ok(())
}

pub(super) async fn retire_dependencies(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &TrustMutationContext<'_>,
    bundle: &EnvironmentTrustBundle,
    purpose: LocalAuthTrustPurpose,
    retired: &[u8],
    cascade: bool,
) -> Result<Vec<Uuid>, Response> {
    let now = ctx.now_epoch_secs;
    let extra = extract_verified_mds_authority_certs(bundle, purpose, now);
    let mut roots: Vec<_> = bundle
        .active_anchors_for(purpose)
        .into_iter()
        .filter(|a| a.not_before_epoch_secs <= now && now <= a.not_after_epoch_secs)
        .map(|a| a.certificate_der.as_slice())
        .collect();
    roots.extend(extra.iter().map(Vec::as_slice));
    if purpose == LocalAuthTrustPurpose::Mds {
        check_mds(tx, ctx, retired, &roots).await?;
    }
    let mut ids = Vec::new();
    for row in bundle.active_crls_for(purpose) {
        let linked = |root: &[u8]| {
            crl_reaches_anchor(
                &row.crl_der,
                row.this_update_epoch_secs,
                &row.issuer_chain_der,
                root,
            )
        };
        if !linked(retired)
            .ok_or_else(|| management_internal_error(ctx.request_id, "Invalid stored CRL issuer"))?
            || roots.iter().any(|root| linked(root) == Some(true))
        {
            continue;
        }
        if !cascade {
            return Err(in_use(ctx.request_id));
        }
        ids.push(row.id);
    }
    if !ids.is_empty() {
        // Only supersede rows. The independent issuer high-water table is never reset.
        let count = sqlx::query(
            "UPDATE aegaeon.environment_local_auth_crls
            SET active=false, superseded_at=clock_timestamp()
            WHERE environment_id=$1 AND purpose=$3 AND active AND id=ANY($2)",
        )
        .bind(ctx.scope.environment)
        .bind(&ids)
        .bind(purpose.as_db_str())
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            management_database_error(ctx.request_id, &e, "Cannot supersede dependent CRLs")
        })?
        .rows_affected();
        if count != ids.len() as u64 {
            return Err(management_internal_error(
                ctx.request_id,
                "Dependent CRLs changed",
            ));
        }
    }
    Ok(ids)
}
