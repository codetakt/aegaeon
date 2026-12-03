CREATE TABLE hosted_invitation.cleanup_scope (
    cleanup_id uuid PRIMARY KEY REFERENCES hosted_invitation.cleanup(id) ON DELETE CASCADE,
    flow_id uuid NOT NULL,
    slot smallint NOT NULL CHECK (slot IN (1, 2)),
    domain_id uuid NOT NULL,
    invitation uuid NOT NULL,
    UNIQUE (flow_id, slot)
);
REVOKE ALL ON hosted_invitation.cleanup_scope FROM PUBLIC;

ALTER TABLE hosted_invitation.landing_import
    ADD COLUMN domain_id uuid,
    ADD COLUMN invitation uuid,
    ADD COLUMN original_invitation boolean,
    ADD CONSTRAINT import_scope_complete CHECK (num_nonnulls(domain_id, invitation, original_invitation) IN (0, 3));
