CREATE TABLE hosted_invitation.landing_import (
    environment uuid NOT NULL,
    nonce uuid NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY (environment, nonce)
);
CREATE INDEX landing_import_expiry ON hosted_invitation.landing_import(environment, expires_at);
REVOKE ALL ON hosted_invitation.landing_import FROM PUBLIC;
