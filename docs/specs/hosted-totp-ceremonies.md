# Hosted TOTP ceremonies

Status: draft
Status note: Local implementation; independent review and deployment qualification pending.
Last updated: 2026-12-31
Owner: Authentication maintainers
Audience: Contributors and operators

The plain HTML surface at `/auth/totp` uses the shared Presentation shell. It
requires an enabled, effectively accepted `password_plus_totp` profile; it refuses
phishing-resistant requirements. Local authorization continuations retain the
existing Organizations admission and live-policy rechecks. This surface grants
no management-plane step-up or lost-factor recovery capability.

## Bootstrap and primary binding

Provide the same dedicated `AEGAEON_TOTP_WRAPPING_KEYS` keyring on every replica.
The ordered secret keyring is operator bootstrap data, never an API policy field.
Retain old keys until stored seeds are rewrapped using the storage-layer rotation
operation. Reordering a keyring alone does not rewrap stored envelopes. Pending
cookies are issuer-bound AEAD ciphertext under a separate HKDF application
subkey; their short original deadline never extends on retries. Secrets must not
be placed in links, query strings, diagnostics or deployment examples.

A fresh password proof starts self service. The browser receives no new session
at that point. The pending transaction binds the primary factor incarnation,
identity revision, issuer, account, purpose, device nonce and single-use CSRF
membership in the shared store. Every mutation requires an exact Origin and
unambiguous cookie/form pair. All responses retain `no-store`, `script-src 'none'`
and `frame-ancestors 'none'`. Native forms work with JavaScript disabled.
Pages with a POST form send `Referrer-Policy: same-origin` to preserve the
browser's Origin on same-origin submissions and suppress cross-origin referrers.

## Enrollment and lifecycle

Sign-in never performs inline enrollment. An account without a TOTP factor
cannot obtain an MFA session by supplying a password and requesting a TOTP ACR.
Optional password sign-in without a TOTP requirement does not require an Origin
header; exact Origin is required when entering the TOTP ceremony. Selection of
other factor ceremonies belongs to their respective entry points.

First self-enrollment is available only through `/auth/totp/start`, only if the
password profile satisfies the current minimum, and only if no TOTP incarnation
or retirement history exists. A stricter minimum requires the invitation or
recovery owner's `EnrollmentPermit`; this HTTP surface does not accept or mint
that permit. A retired account must use recovery and is not shown a setup key.
This is a trust-on-first-use boundary. When PasswordOnly meets the minimum and
there is no TOTP history, someone who can prove the password may enroll a first
factor here. Enrollment issues no session. Only a separate sign-in with the
password and a fresh code from the enrolled factor can establish a TOTP session.
A single sign-in request cannot enroll a factor and upgrade itself to MFA.

Generate 32 random bytes for SHA-256. SHA-1 requires both an explicit
Environment compatibility opt-in and the separate RC-8 provider contract, and
uses 20 random bytes. Display the pinned algorithm with the manual base32 setup
key through the authenticated enrollment page only. The seed stays out of form
hidden inputs and is persisted only after possession confirmation. Verification
uses the stored algorithm without cross-hash fallback and honors the configured
zero- or one-step skew.

Rotation first consumes a fresh code from the exact old incarnation, then starts
a distinct new-seed confirmation phase. Its confirmation must consume a later
eligible step. Revocation verifies and retires the exact factor in one database
transaction. The locked account must retain an accepted sign-in route after
revocation. A checked password can qualify alone or with a usable security
key. A qualifying independent WebAuthn route also suffices. A refusal rolls
back the retirement and code consumption. Both rotation and revocation
preserve the account replay floor and failure budget. Deleting
or revoking a factor never authorizes password-only re-enrollment; recovery of a
lost factor belongs to the separate recovery ceremony. Existing password-only
sessions remain intact after enrolling or rotating a TOTP factor. Sessions that
depend on a revoked or replaced TOTP factor fail the existing two-axis checks.

All floor changes precede session publication and are committed together with
factor changes. A failed or unknown commit releases no proof/session. Subsequent
session publication locks and rechecks both password and TOTP incarnations.
Authentication carries v2 `PasswordPlusTotp`, `amr = ["pwd", "otp", "mfa"]` and
the actually achieved configured ACR, retaining the original primary timestamp.
Self-service confirmation preserves an existing session rather than silently
refreshing its authentication time.

The durable account lockout is complemented by shared IP/principal limits.
The IP bucket permits a fixed burst of 60 attempts per 60 seconds, independent
of any account's persisted failure count. Single-attempt account and
account-bound device buckets use 1, 2, 4, 8, 16, 32 and 64 second windows.
Clearing a device cookie cannot reset the account bucket. A failed account
cannot extend another account's shared-IP window. All buckets use the existing
limiter namespace and expiry cleanup; they do not replace the replay/lockout row.
`/auth/totp/start` and ordinary sign-in share the `local-login` password budget.

Pending, TOTP CSRF and device cookies are HttpOnly, Secure, SameSite=Strict,
Path=/auth, Max-Age=300. The encrypted pending deadline remains fixed on retry;
refreshing a cookie never extends that deadline. Invalid codes return 401;
persisted lockout and rate throttling return 429 with a distinct notice. The
account floor and failure budget remain authoritative across reenrollment.

Enrollment, rotation and revocation write attributable audit events in the same
PostgreSQL transaction as the factor and replay-floor changes. Audit failure
rolls back those changes. Verification failure, lockout and throttling are also
audited; failure to record those observations prevents successful continuation.
Password failures use the ordinary login-failure audit. Audit data contains only
factor identifiers and revisions, never the seed, supplied code or pending cookie.

## Verification boundary

`LocalAuth.InfoFlow` models explicit public and authorized private outputs and a
fixed-size comparison trace. It does not prove the complete HTTP program, AEAD,
HMAC provider, compiled timing, memory erasure, Organizations policy or database
atomicity. Those source correspondences and supplier obligations remain in the
model-fidelity register and runtime tests. Authorized setup-key disclosure includes enrollment preparation, rotation
confirmation and private 401/429 retry pages after the original admission;
503 clears the continuation without a seed. Public noninterference is a type-level
model property for fixed caller premises, not a proof about HTTP observations; recovery secrets and session keys have no such output.
No whole-product assurance claim is added by these ceremonies or model proofs.

Production promotion and new-profile activation require live Staging evidence
for the same commit, including normal operation, restart, native-form E2E,
legacy sign-in, issued ACR/AMR, upstream and step-up paths, and applicable
idempotency checks. Protected-catalog migration and recovery prerequisites of
the dependency changes continue to apply.
