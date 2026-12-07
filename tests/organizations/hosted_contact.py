"""Versioned contact facts and database assertions for the packaged invitation journey."""

from __future__ import annotations

from functools import partial

from current_database import connect
from delivery_journey import require


def seed_current_contact(db, address):
    with db.transaction():
        state = db.execute(
            "INSERT INTO aegaeon.verified_contact_states"
            "(environment_id,end_user_id,issuer,subject,revision) "
            "SELECT e.id,u.id,e.issuer_url,u.subject,1 FROM aegaeon.end_users u "
            "JOIN aegaeon.environments e ON e.id=u.environment_id WHERE u.email=%s "
            "ON CONFLICT (environment_id,end_user_id) DO UPDATE "
            "SET revision=aegaeon.verified_contact_states.revision+1 "
            "RETURNING environment_id,end_user_id,revision",
            (address,),
        ).fetchall()
        require(len(state) == 1, "one registered account for the contact fixture")
        environment, user, revision = state[0]
        contact = db.execute(
            "INSERT INTO aegaeon.verified_contacts(id,environment_id,end_user_id,contact_revision,"
            "address,proof_id,proof_purpose,verified_at,configuration_version_id,deployment_id,"
            "runtime_generation,recovery_eligible,notification_eligible) "
            "SELECT gen_random_uuid(),e.id,%s,%s,%s,gen_random_uuid(),'registration',"
            "extract(epoch FROM now())::bigint,e.active_configuration_version_id,g.deployment_id,"
            "g.generation,true,true FROM aegaeon.environments e "
            "CROSS JOIN aegaeon_lifecycle.current g "
            "WHERE e.id=%s RETURNING id",
            (user, revision, address, environment),
        ).fetchone()[0]
    return contact, revision


def withdraw_contact(admin, contact):
    with connect(admin) as db, db.transaction():
        changed = db.execute(
            "UPDATE aegaeon.verified_contacts SET revoked_at=extract(epoch FROM now())::bigint "
            "WHERE id=%s AND revoked_at IS NULL "
            "RETURNING environment_id,end_user_id,contact_revision",
            (contact,),
        ).fetchone()
        require(changed is not None, "withdraw a live fixture contact")
        require(
            db.execute(
                "UPDATE aegaeon.verified_contact_states SET revision=revision+1 "
                "WHERE environment_id=%s AND end_user_id=%s AND revision=%s",
                changed,
            ).rowcount
            == 1,
            "advance the current contact revision",
        )


def decision_counts(db, invitation, address):
    return db.execute(
        "SELECT i.state,i.result IS NOT NULL,"
        "(SELECT count(*) FROM aegaeon.organization_invitation_challenges c "
        "WHERE c.invitation_id=i.id AND c.delivery_revision=0 AND c.capability_hash IS NULL),"
        "(SELECT count(*) FROM aegaeon.organization_invitation_challenges c "
        "WHERE c.invitation_id=i.id AND c.delivery_revision>0 AND c.capability_hash IS NOT NULL),"
        "(SELECT count(*) FROM aegaeon.organization_memberships m JOIN aegaeon.end_users u "
        "ON u.id=m.end_user_id WHERE m.organization_id=i.organization_id AND u.email=%s),"
        "(SELECT count(*) FROM aegaeon.organization_authority_events e WHERE "
        "e.organization_id=i.organization_id AND e.event_type='organization.invitation_accepted' "
        "AND e.data->>'invitation_id'=i.id::text) "
        "FROM aegaeon.organization_invitations i WHERE i.id=%s",
        (address, invitation),
    ).fetchone()


def check_withdrawal_first(admin, frontend, run_browser, invitation, address):
    with connect(admin) as db:
        contact, _ = seed_current_contact(db, address)
    frontend.after_invitation_preview = (
        f"/{invitation}/preview",
        partial(withdraw_contact, admin, contact),
    )
    run_browser("withdrawn-member")
    require(frontend.after_invitation_preview is None, "committed preview barrier reached")
    with connect(admin) as db:
        require(
            decision_counts(db, invitation, address) == ("pending", False, 0, 1, 0, 0),
            "withdrawal committed first; one mailed challenge, no decision, member or audit",
        )
        return seed_current_contact(db, address)
