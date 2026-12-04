CREATE TABLE hosted_invitation.schema_migrations (
    version integer PRIMARY KEY CHECK (version > 0),
    checksum bytea NOT NULL CHECK (octet_length(checksum) = 32)
);
REVOKE ALL ON hosted_invitation.schema_migrations FROM PUBLIC;
