//! Populate queue occupancy without generating or sending thousands of mail proofs.
use super::Selection;
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) enum Backlog {
    PublicRecovery,
    ContactVerification,
}

pub(crate) async fn seed_backlog(
    pool: &PgPool,
    environment: Uuid,
    selection: Selection,
    kind: Backlog,
    (active, retained): (i32, i32),
    expires_at: i64,
) -> Result<(), sqlx::Error> {
    let (purpose, wire, public) = match kind {
        Backlog::PublicRecovery => ("password_recovery", 4_i16, true),
        Backlog::ContactVerification => ("contact_verification", 3_i16, false),
    };
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO aegaeon.notification_queue_capacity
           (environment_id,active_messages,retained_messages,public_active_messages,public_retained_messages)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(environment)
    .bind(active)
    .bind(retained)
    .bind(if public { active } else { 0 })
    .bind(if public { retained } else { 0 })
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "WITH rows AS MATERIALIZED (
            SELECT gen_random_uuid() AS id, n<=$2 AS pending FROM generate_series(1,$3) n
         ) INSERT INTO aegaeon.notification_messages
           (id,environment_id,object_id,deployment_id,runtime_generation,purpose,key_version,
            wire_version,context,encrypted_payload,created_at,expires_at,available_at,state,terminal_at,terminal_reason)
         SELECT id,$1,id,$4,$5,$7,'fixture',$8,
            jsonb_build_object('message_id',id,'deployment_id',$4::uuid,
                'runtime_generation',$5::uuid,'purpose',$7::text,'expires_at',$6::bigint,
                'template',$7::text,'template_version',1,
                'scope',jsonb_build_object('kind','environment','environment_id',$1::uuid))
              || CASE WHEN $8::smallint=4 THEN jsonb_build_object('adapter_wire_version',4)
                      ELSE '{}'::jsonb END,
            CASE WHEN pending THEN 'opaque fixture' END,100,$6,100,
            CASE WHEN pending THEN 'pending' ELSE 'terminal' END,
            CASE WHEN NOT pending THEN 101 END, CASE WHEN NOT pending THEN 'accepted' END
         FROM rows",
    )
    .bind(environment)
    .bind(active)
    .bind(retained)
    .bind(selection.deployment_id())
    .bind(selection.generation())
    .bind(expires_at)
    .bind(purpose)
    .bind(wire)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}
