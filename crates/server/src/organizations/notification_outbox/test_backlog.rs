//! Populate queue occupancy without generating or sending thousands of mail proofs.
use super::Selection;
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) async fn seed_public_backlog(
    pool: &PgPool,
    environment: Uuid,
    selection: Selection,
    active: i32,
    retained: i32,
    expires_at: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO aegaeon.notification_queue_capacity
           (environment_id,active_messages,retained_messages,public_active_messages,public_retained_messages)
         VALUES ($1,$2,$3,$2,$3)",
    )
    .bind(environment)
    .bind(active)
    .bind(retained)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "WITH rows AS MATERIALIZED (
            SELECT gen_random_uuid() AS id, n<=$2 AS pending FROM generate_series(1,$3) n
         ) INSERT INTO aegaeon.notification_messages
           (id,environment_id,object_id,deployment_id,runtime_generation,purpose,key_version,
            wire_version,context,encrypted_payload,created_at,expires_at,available_at,state,terminal_at,terminal_reason)
         SELECT id,$1,id,$4,$5,'password_recovery','fixture',4,
            jsonb_build_object('message_id',id,'deployment_id',$4::uuid,
                'runtime_generation',$5::uuid,'purpose','password_recovery','expires_at',$6::bigint,
                'template','password_recovery','template_version',1,'adapter_wire_version',4,
                'scope',jsonb_build_object('kind','environment','environment_id',$1::uuid)),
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
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}
