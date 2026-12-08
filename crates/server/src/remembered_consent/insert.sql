INSERT INTO aegaeon.remembered_consents (
    environment_id, end_user_id, client_registration_id, grant_kind, token_resource,
    rar_audience, organization_id, identity_revision, client_revision, profile_revision,
    policy_id, policy_revision, scopes, privileges, domain_id, domain_incarnation, domain_revision,
    client_binding_id, client_binding_revision, organization_generation, membership_incarnation,
    membership_generation, role_versions, online_sender_key, approved_at, expires_at,
    resource_hash, audience_hash
)
SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,
    now_at, now_at + $25::integer * interval '1 second', sha256(convert_to($5,'UTF8')), sha256(convert_to($6,'UTF8'))
FROM (SELECT clock_timestamp() AS now_at) observed
RETURNING id
