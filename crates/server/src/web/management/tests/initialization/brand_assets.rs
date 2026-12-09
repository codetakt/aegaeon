mod normalization;
mod rollout;
mod standard;

use super::palette::{operator_app, send};
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

const ORIGIN: &str = "https://admin.aegaeon.test";

fn fixture(shade: u8) -> String {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_color(png::ColorType::Grayscale);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&[shade]).unwrap();
    writer.finish().unwrap();
    STANDARD.encode(bytes)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_brand_assets_require_operator_and_publish_only_active_references(
) -> ManagementTestResult {
    let (control, pool, name) = database().await?;
    let result = publish_scenario(&pool).await;
    finish(result, cleanup(control, pool, &name).await)
}

async fn publish_scenario(pool: &PgPool) -> ManagementTestResult {
    let init = initialize_management(pool, &input()).await?;
    let (app, cookie) = operator_app(pool, init.environment_id).await?;
    let base = format!(
        "/api/v1/teams/{}/environments/{}",
        init.team_id, init.environment_id
    );
    let uploads = format!("{base}/brandAssets");
    let versions = format!("{base}/configurationVersions");
    let image = json!({"png":fixture(17)});
    for (identity, origin, csrf, status) in [
        ("", ORIGIN, true, StatusCode::UNAUTHORIZED),
        (
            &cookie,
            "https://other.example",
            true,
            StatusCode::FORBIDDEN,
        ),
        (&cookie, ORIGIN, false, StatusCode::FORBIDDEN),
    ] {
        let req = request(&uploads, image.clone(), identity, origin, csrf);
        assert_eq!(app.clone().oneshot(req).await?.status(), status);
    }
    let post = |path: &str, value| request(path, value, &cookie, ORIGIN, true);
    send(
        &app,
        post(&uploads, json!({"png":"invalid"})),
        StatusCode::BAD_REQUEST,
    )
    .await?;
    let unknown = post(&uploads, json!({"png":fixture(17),"extra":true}));
    assert_eq!(
        app.clone().oneshot(unknown).await?.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (staged, _) = send(&app, post(&uploads, image.clone()), StatusCode::CREATED).await?;
    let (again, _) = send(&app, post(&uploads, image), StatusCode::OK).await?;
    assert_eq!(again, staged);
    let digest = staged["digest"].as_str().ok_or("digest")?;
    let bytes: Vec<u8> = sqlx::query_scalar(
        "SELECT png FROM aegaeon.hosted_brand_assets WHERE environment_id=$1 AND digest=$2",
    )
    .bind(init.environment_id)
    .bind(digest)
    .fetch_one(pool)
    .await?;
    assert_eq!(digest, aegaeon_crypto::hash::sha256_hex(&bytes));
    assert_eq!(staged["bytes"], bytes.len());
    let pins = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM aegaeon.hosted_brand_web_pins WHERE environment_id=$1",
        )
        .bind(init.environment_id)
        .fetch_one(pool)
    };
    let mut document: Value = sqlx::query_scalar(
        "SELECT configuration_document FROM aegaeon.configuration_versions WHERE id=$1",
    )
    .bind(init.configuration_version_id)
    .fetch_one(pool)
    .await?;
    let draft = |document: &Value| json!({"baseConfigurationVersionId":init.configuration_version_id, "configurationDocument":document});
    document["presentation"] = json!({"assets":{"lightLogo":"a".repeat(64)}});
    send(
        &app,
        post(&versions, draft(&document)),
        StatusCode::BAD_REQUEST,
    )
    .await?;
    document["presentation"]["assets"] =
        json!({"lightLogo":digest, "darkLogo":digest, "favicon":digest});
    let (candidate, _) = send(&app, post(&versions, draft(&document)), StatusCode::CREATED).await?;
    assert_eq!(pins().await?, 0);
    let activate = format!(
        "{versions}/{}/activate",
        candidate["id"].as_str().ok_or("id")?
    );
    send(&app, post(&activate, json!({})), StatusCode::OK).await?;
    assert_eq!(pins().await?, 1);
    let active: bool = sqlx::query_scalar(
        "SELECT active FROM aegaeon.hosted_brand_web_pins WHERE environment_id=$1 AND digest=$2",
    )
    .bind(init.environment_id)
    .bind(digest)
    .fetch_one(pool)
    .await?;
    assert!(active);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_brand_assets_concurrent_uploads_respect_count_and_byte_limits() -> ManagementTestResult
{
    let (control, pool, name) = database().await?;
    let result = quota_scenario(&pool).await;
    finish(result, cleanup(control, pool, &name).await)
}

async fn quota_scenario(pool: &PgPool) -> ManagementTestResult {
    let init = initialize_management(pool, &input()).await?;
    let (app, cookie) = operator_app(pool, init.environment_id).await?;
    let path = format!(
        "/api/v1/teams/{}/environments/{}/brandAssets",
        init.team_id, init.environment_id
    );
    let colors = [fixture(17), fixture(18)];
    let post = |png: &str| request(&path, json!({"png":png}), &cookie, ORIGIN, true);
    let length = crate::hosted_brand_asset::canonicalize_upload(&colors[0])
        .unwrap()
        .len();
    assert_eq!(
        length,
        crate::hosted_brand_asset::canonicalize_upload(&colors[1])
            .unwrap()
            .len()
    );
    for (count, last_size) in [(63, 8), (32, 262144 - i32::try_from(length)?)] {
        // Existing retained bytes occupy the totals. The two HTTP requests compete for the last slot.
        sqlx::query("DELETE FROM aegaeon.hosted_brand_assets WHERE environment_id=$1")
            .bind(init.environment_id)
            .execute(pool)
            .await?;
        sqlx::query("INSERT INTO aegaeon.hosted_brand_assets(environment_id,digest,png)
            SELECT $1,encode(sha256(bytes),'hex'),bytes FROM
            (SELECT convert_to(repeat(chr(64+i),CASE WHEN i=$2 THEN $3 WHEN $2=32 THEN 262144 ELSE 8 END),'UTF8') AS bytes
             FROM generate_series(1,$2) i) existing")
            .bind(init.environment_id).bind(count).bind(last_size).execute(pool).await?;
        let (a, b) = tokio::join!(
            app.clone().oneshot(post(&colors[0])),
            app.clone().oneshot(post(&colors[1]))
        );
        let statuses = [a?.status(), b?.status()];
        assert!(
            statuses.contains(&StatusCode::CREATED) && statuses.contains(&StatusCode::CONFLICT),
            "{statuses:?}"
        );
        let winner = usize::from(statuses[1] == StatusCode::CREATED);
        send(&app, post(&colors[winner]), StatusCode::OK).await?;
    }
    Ok(())
}
