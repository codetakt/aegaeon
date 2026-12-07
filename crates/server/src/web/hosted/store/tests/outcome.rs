use super::*;
use crate::organizations::lifecycle::tests::Fixture;
use crate::web::hosted::{
    actions::record_intent,
    flow::{Allocated, Display},
    Action,
};
use serde_json::json;

fn awaiting_response(
    store: &Store,
    now: i64,
    expires: i64,
    hard_deadline: bool,
) -> anyhow::Result<(Flow, Action)> {
    let mut f = Flow::start(
        "browser",
        generation(),
        Uuid::new_v4(),
        invitation(store.environment, now),
        crate::web::Locale::En,
        None,
        now,
    );
    if hard_deadline {
        f.deadline = expires;
    }
    f.session = Some(hash("session binding"));
    f.session_subject = Some("private subject".into());
    f.session_until = f.deadline;
    let auth = oauth::Authorization::begin(&store.issuer, f.domain, f.deadline).unwrap();
    f.grant = Some(serde_json::from_value(json!({
        "subject":"private subject", "user_id":Uuid::new_v4(), "account":"private account",
        "sid":"private issuer session", "auth_time":now, "parent_expires_at":f.deadline,
        "cleanup":{"client_id":"fixture-client","deadline":f.deadline,"issuer":store.issuer,"refresh":"refresh secret"},
        "parent":"parent secret", "key":serde_json::to_value(auth)?["key"],
    }))?);
    let proof = MailLink {
        domain_id: f.domain,
        invitation_id: f.invitation,
        object_id: Uuid::new_v4(),
        template: "organization_recipient_challenge".into(),
        expires_at: expires,
        ..invitation(store.environment, now)
    };
    f.challenge = Some(Allocated {
        verified_contact: false,
        id: proof.object_id,
        key: "allocation".into(),
        remaining: 4,
        expires,
        child: serde_json::from_value(json!({"access":"recipient secret","expires_at":expires}))?,
        proof: Some(proof),
    });
    f.display = Some(Display {
        first_attempt: None,
        etag: "validator".into(),
        view: json!({"organization":"private organization"}),
    });
    f.step = Step::Confirm;
    let mut action = Action::Confirm {
        first_attempt: None,
        flow: f.handle,
        confirmation: f.view(store, now)["confirmation"].as_str().unwrap().into(),
    };
    anyhow::ensure!(record_intent(store, &mut f, &mut action, now).unwrap());
    anyhow::ensure!(f.step == Step::AcceptPending);
    Ok((f, action))
}

#[tokio::test]
async fn concurrent_verified_contact_confirmation_revokes_the_first_attempt_claim(
) -> anyhow::Result<()> {
    let pool = PgPool::connect_lazy("postgres://localhost/unused")?;
    let store = replica(pool, 1, Uuid::new_v4());
    let now = crate::web::hosted::now().unwrap();
    let (mut flow, mut first) = awaiting_response(&store, now, now + 60, false)?;
    flow.step = Step::Confirm;
    flow.challenge.as_mut().unwrap().verified_contact = true;
    let mut retry: Action = serde_json::from_value(json!({
        "action": "confirm", "flow": flow.handle,
        "confirmation": flow.view(&store, now)["confirmation"],
    }))?;
    assert!(record_intent(&store, &mut flow, &mut first, now).unwrap());
    let Action::Confirm {
        first_attempt: Some(owner),
        ..
    } = first
    else {
        anyhow::bail!("first verified confirmation must claim the decision");
    };
    assert_eq!(flow.display.as_ref().unwrap().first_attempt, Some(owner));
    for (status, error) in [(403, "insufficient_scope"), (409, "invalid_request")] {
        let mut refused: Flow = serde_json::from_value(serde_json::to_value(&flow)?)?;
        assert!(refused.resume_after_contact_refusal(status, Some(error), Some(owner)));
        assert_eq!(refused.view(&store, now)["step"], "signedIn");
        assert!(refused.grant.is_some() && refused.capability == flow.capability);
        assert!(refused.display.is_none() && refused.challenge.is_none());
    }
    let mut mailed: Flow = serde_json::from_value(serde_json::to_value(&flow)?)?;
    mailed.challenge.as_mut().unwrap().verified_contact = false;
    assert!(!mailed.resume_after_contact_refusal(409, Some("invalid_request"), Some(owner)));
    assert_eq!(mailed.view(&store, now)["step"], "acceptPending");
    assert!(!flow.resume_after_contact_refusal(409, Some("invalid_request"), None));
    assert!(!flow.resume_after_contact_refusal(409, Some("invalid_request"), Some(Uuid::new_v4())));
    assert!(!flow.resume_after_contact_refusal(
        409,
        Some("display_metadata_unavailable"),
        Some(owner)
    ));
    let mut persisted: Flow = serde_json::from_value(serde_json::to_value(&flow)?)?;
    assert!(record_intent(&store, &mut persisted, &mut retry, now).unwrap());
    assert_eq!(persisted.display.as_ref().unwrap().first_attempt, None);
    assert!(!persisted.resume_after_contact_refusal(409, Some("invalid_request"), Some(owner)));
    assert_eq!(persisted.view(&store, now)["step"], "acceptPending");
    assert!(matches!(
        retry,
        Action::Confirm {
            first_attempt: None,
            ..
        }
    ));
    assert!(!record_intent(&store, &mut persisted, &mut retry, now).unwrap());
    Ok(())
}

#[test]
fn exhausted_challenges_only_wait_for_mail_that_was_sent() -> anyhow::Result<()> {
    assert!(Allocated::at_limit(None) == Step::Exhausted);
    let proof = invitation(Uuid::new_v4(), 100);
    let mut allocation = Allocated {
        verified_contact: false,
        id: Uuid::new_v4(),
        key: "allocation".into(),
        remaining: 1,
        expires: 200,
        child: serde_json::from_value(json!({"access":"recipient","expires_at":200}))?,
        proof: Some(proof),
    };
    assert!(Allocated::at_limit(Some(&mut allocation)) == Step::ProofReady);
    assert_eq!(allocation.remaining, 0);
    allocation.proof = None;
    assert!(Allocated::at_limit(Some(&mut allocation)) == Step::ChallengeWaiting);
    allocation.verified_contact = true;
    assert!(Allocated::at_limit(Some(&mut allocation)) == Step::Exhausted);
    Ok(())
}

async fn check_outcome(pool: &PgPool, hard_deadline: bool) -> anyhow::Result<()> {
    let environment = Uuid::new_v4();
    let store = replica(pool.clone(), 1, environment);
    let now = crate::web::hosted::now().unwrap();
    let expires = now + 60;
    let (pending, mut confirm) = awaiting_response(&store, now, expires, hard_deadline)?;
    let mut tx = store.begin().await.unwrap();
    store.save(&mut tx, &pending).await.unwrap();
    tx.commit().await?;
    // The recipient response was never recorded. Resume the persisted intent.
    let mut tx = store.begin().await.unwrap();
    let mut f = store
        .find(&mut tx, Find::Handle(pending.handle))
        .await
        .unwrap()
        .unwrap();
    f.finish_interaction(&store, &mut tx, expires - 1)
        .await
        .unwrap();
    anyhow::ensure!(f.step == Step::AcceptPending && f.grant.is_some());
    f.finish_interaction(&store, &mut tx, expires)
        .await
        .unwrap();
    anyhow::ensure!(f.step == Step::Unconfirmed && f.capability.is_none() && f.grant.is_none());
    let generic =
        json!({"step":"unconfirmed","flow":f.handle,"csrfToken":f.csrf(&store),"locale":"en"});
    anyhow::ensure!(f.view(&store, expires) == generic);
    anyhow::ensure!(!record_intent(&store, &mut f, &mut confirm, expires).unwrap());
    store.save(&mut tx, &f).await.unwrap();
    tx.commit().await?;
    let mut tx = store.begin().await.unwrap();
    let mut f = store
        .find(&mut tx, Find::Handle(pending.handle))
        .await
        .unwrap()
        .unwrap();
    f.finish_interaction(&store, &mut tx, expires + 1)
        .await
        .unwrap();
    anyhow::ensure!(f.view(&store, expires + 1) == generic);
    let cleanups: i64 =
        sqlx::query_scalar("SELECT count(*) FROM hosted_invitation.cleanup WHERE environment=$1")
            .bind(environment)
            .fetch_one(&mut *tx)
            .await?;
    // At the hard deadline the issuer has already expired the root and family.
    anyhow::ensure!(cleanups == i64::from(!hard_deadline));
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; persistence and expiration of unconfirmed acceptance"]
async fn pg_hosted_store_unobserved_acceptance_at_deadline_returns_only_unconfirmed(
) -> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let result = async {
        setup_schema(&f.database, f.endpoint.get_username()).await?;
        check_outcome(&f.database, false).await?;
        check_outcome(&f.database, true).await
    }
    .await;
    f.finish().await?;
    result
}
