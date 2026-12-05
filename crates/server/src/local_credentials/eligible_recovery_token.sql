SELECT
  rt.id,
  rt.end_user_id,
  u.subject
FROM aegaeon.end_user_recovery_tokens rt
JOIN aegaeon.end_users u ON u.id = rt.end_user_id
WHERE rt.token_hash = $1
  AND rt.purpose = $2::aegaeon.end_user_recovery_token_purpose
  AND rt.redeemed_at IS NULL
  AND rt.revoked_at IS NULL
  AND rt.expires_at > now()
  AND u.environment_id = $3
  AND (
    ($2::aegaeon.end_user_recovery_token_purpose = 'activation' AND u.status = 'INVITED')
    OR ($2::aegaeon.end_user_recovery_token_purpose = 'password_reset' AND u.status = 'ACTIVE')
  )
