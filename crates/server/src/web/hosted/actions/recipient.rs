use super::*;
use flow::{Allocated, Display, Preparation};

pub(super) async fn prepare(
    state: &AppState,
    store: &Store,
    tx: &mut PgTransaction<'_>,
    f: &mut Flow,
    clock: i64,
) -> Result<()> {
    let grant = f.grant.as_ref().ok_or(Error::Refused)?;
    let child = match oauth::exchange(state, store.secret(f.domain)?, grant).await {
        Ok(c) => c,
        Err(oauth::Error::Unavailable) => return Err(Error::Unavailable),
        Err(_) => {
            f.retire(store, tx).await?;
            f.authorization = None;
            f.step = Invitation;
            return Ok(());
        }
    };
    let r = oauth::post(
        state,
        grant,
        &child,
        f.domain,
        f.invitation,
        oauth::Operation::Status,
        &json!({"invitationCapability":f.capability}),
    )
    .await
    .map_err(|_| Error::Unavailable)?;
    if r.status != 200 {
        return Err(Error::Refused);
    }
    let remaining = integer(&r.body, "remainingChallenges", 0, 5)?;
    let expires = integer(
        &r.body,
        "invitationExpiresAt",
        clock + 1,
        f.invitation_expiry,
    )?
    .min(child.expires_at);
    f.prepared = None;
    if f.challenge.is_none() && remaining > 0 && r.body["verifiedContactAvailable"] == true {
        let id = Uuid::new_v4();
        f.challenge = Some(Allocated {
            verified_contact: true,
            child,
            key: id.to_string(),
            id,
            expires: expires.min(f.deadline),
            remaining,
            proof: None,
        });
        f.step = ProofReady;
        return verify(state, store, tx, f, None).await;
    }
    if remaining == 0 {
        f.display = None;
        f.step = Allocated::at_limit(f.challenge.as_mut());
    } else {
        f.prepared = Some(Preparation {
            child,
            key: Uuid::new_v4().to_string(),
            confirmation: Uuid::new_v4().to_string(),
            remaining,
            expires,
        });
        f.step = SendReady;
    }
    Ok(())
}

/// Persist the precise user decision before contacting a service that commits
/// independently. A retry reuses the same key or validator, even after a crash.
pub(in crate::web::hosted) fn record_intent(
    store: &Store,
    f: &mut Flow,
    action: &mut Action,
    now: i64,
) -> Result<bool> {
    if f.deadline <= now {
        return Ok(false);
    }
    match action {
        Action::Send { confirmation, .. } if f.step == SendReady => {
            let p = f.prepared.as_ref().ok_or(Error::Refused)?;
            if p.expires <= now {
                return Ok(false);
            }
            if !cookies::equal(&p.confirmation, confirmation) {
                return Err(Error::Refused);
            }
            f.step = SendPending;
        }
        Action::Confirm {
            confirmation,
            first_attempt,
            ..
        } if matches!(f.step, Confirm | AcceptPending) => {
            let d = f.display.as_mut().ok_or(Error::Refused)?;
            if !cookies::equal(
                confirmation,
                &store.mac("confirm", &format!("{}:{}", f.handle, d.etag)),
            ) {
                return Err(Error::Refused);
            }
            let Some(challenge) = f.challenge.as_ref().filter(|c| c.expires > now) else {
                return Ok(false);
            };
            if f.step == Confirm {
                *first_attempt = challenge.verified_contact.then(Uuid::new_v4);
                d.first_attempt = *first_attempt;
                f.step = AcceptPending;
            } else if d.first_attempt.take().is_none() {
                return Ok(false);
            }
            // A retry invalidates the first sender's claim before either can
            // contact the recipient again, even if their transactions interleave.
        }
        _ => return Ok(false),
    }
    Ok(true)
}
pub(super) async fn send(
    state: &AppState,
    store: &Store,
    tx: &mut PgTransaction<'_>,
    f: &mut Flow,
    confirmation: &str,
) -> Result<()> {
    let p = f.prepared.as_ref().ok_or(Error::Refused)?;
    if p.confirmation != confirmation {
        return Err(Error::Refused);
    }
    if p.expires <= now()? {
        prepare(state, store, tx, f, now()?).await?;
        return Ok(());
    }
    if f.step != SendPending {
        return Err(Error::Refused);
    }
    let response = oauth::post(
        state,
        f.grant.as_ref().ok_or(Error::Refused)?,
        &p.child,
        f.domain,
        f.invitation,
        oauth::Operation::Challenge(&p.key),
        &json!({"invitationCapability":f.capability}),
    )
    .await;
    if let Ok(r) = response {
        match r.status {
            200 | 201 => {
                let id = uuid(&r.body, "challengeId")?;
                let remaining = integer(&r.body, "remainingChallenges", 0, 5)?;
                let expires = integer(
                    &r.body,
                    "expiresAt",
                    1,
                    p.child.expires_at.min(f.invitation_expiry).min(f.deadline),
                )?;
                let p = f.prepared.take().ok_or(Error::Refused)?;
                f.challenge = Some(Allocated {
                    verified_contact: false,
                    child: p.child,
                    key: p.key,
                    id,
                    expires,
                    remaining,
                    proof: None,
                });
                f.display = None;
                f.step = ChallengeWaiting;
            }
            409 if r.body["error"] == "display_metadata_unavailable" => {
                f.prepared = None;
                f.step = MetadataUnavailable
            }
            400..=499 => {
                f.prepared = None;
                f.step = SignedIn
            }
            _ => {}
        }
    }
    Ok(())
}
pub(super) async fn verify(
    state: &AppState,
    store: &Store,
    tx: &mut PgTransaction<'_>,
    f: &mut Flow,
    confirmation: Option<(&str, Option<Uuid>)>,
) -> Result<()> {
    if let Some((value, _)) = confirmation {
        let d = f.display.as_ref().ok_or(Error::Refused)?;
        if !cookies::equal(
            value,
            &store.mac("confirm", &format!("{}:{}", f.handle, d.etag)),
        ) {
            return Err(Error::Refused);
        }
        if f.step != AcceptPending {
            return Err(Error::Refused);
        }
    }
    let c = f.challenge.as_ref().ok_or(Error::Refused)?;
    let fields = if c.verified_contact {
        if c.expires <= now()? {
            return Err(Error::Refused);
        }
        json!({"invitationCapability":f.capability,"proofMode":crate::organizations::invitations::contact::MODE,"decisionId":c.id})
    } else {
        let proof = c
            .proof
            .as_ref()
            .filter(|l| l.expires_at > now().unwrap_or(i64::MAX))
            .ok_or(Error::Refused)?;
        json!({"invitationCapability":f.capability,"challengeId":c.id,"challengeCapability":proof.capability})
    };
    let op = if confirmation.is_some() {
        oauth::Operation::Accept(&f.display.as_ref().ok_or(Error::Refused)?.etag)
    } else {
        oauth::Operation::Preview
    };
    let grant = f.grant.as_ref().ok_or(Error::Refused)?;
    let response = oauth::post(state, grant, &c.child, f.domain, f.invitation, op, &fields).await;
    match response {
        Ok(r) if r.status == 200 && confirmation.is_some() => {
            if uuid(&r.body, "userId")? != grant.user_id
                || f.display
                    .as_ref()
                    .is_none_or(|d| r.body["organizationId"] != d.view["organizationId"])
            {
                return Err(Error::Unavailable);
            }
            f.retire(store, tx).await?;
            f.clear(Complete);
            f.confirmation_until = Some((now()? + 300).min(f.session_until));
        }
        Ok(r) if r.status == 200 => {
            let etag = r
                .etag
                .filter(|t| t.len() == 66 && t.starts_with('"') && t.ends_with('"'))
                .ok_or(Error::Unavailable)?;
            f.display = Some(Display {
                first_attempt: None,
                etag,
                view: r.body,
            });
            f.step = Confirm
        }
        Ok(r) if r.status == 409 && r.body["error"] == "display_metadata_unavailable" => {
            f.display = None;
            f.step = MetadataUnavailable
        }
        Ok(r) if r.status == 412 => {
            f.display = None;
            f.step = ProofReady
        }
        Ok(r) if (400..500).contains(&r.status) => {
            let first_attempt = confirmation.and_then(|(_, attempt)| attempt);
            if f.resume_after_contact_refusal(r.status, r.body["error"].as_str(), first_attempt) {
                return Ok(());
            }
            f.display = None;
            if confirmation.is_some() {
                f.retire(store, tx).await?;
                f.clear(Unconfirmed)
            } else {
                f.step = Expired
            }
        }
        Err(_) | Ok(_) if confirmation.is_some() => {}
        _ => return Err(Error::Unavailable),
    }
    Ok(())
}

impl Flow {
    pub(in crate::web::hosted) fn resume_after_contact_refusal(
        &mut self,
        status: u16,
        error: Option<&str>,
        first_attempt: Option<Uuid>,
    ) -> bool {
        let Some(owner) = first_attempt else {
            return false;
        };
        if !matches!(
            (status, error),
            (403, Some("insufficient_scope")) | (409, Some("invalid_request"))
        ) || !self.challenge.as_ref().is_some_and(|c| c.verified_contact)
            || self.display.as_ref().and_then(|d| d.first_attempt) != Some(owner)
        {
            return false;
        }
        self.display = None;
        self.challenge = None;
        self.step = SignedIn;
        true
    }
}
