NOT EXISTS (
    SELECT 1
    FROM aegaeon.end_users other
    LEFT JOIN aegaeon.end_user_profiles p ON p.end_user_id=other.id
    CROSS JOIN LATERAL (VALUES (other.email), (p.verified_delivery_address)) AS candidate(address)
    WHERE other.environment_id=c.environment_id AND other.id<>c.end_user_id
      -- Legacy identifiers may contain surrounding whitespace trimmed by local login.
      AND lower(btrim(candidate.address, U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000') COLLATE "C")=c.comparison_key
)
