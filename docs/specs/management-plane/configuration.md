# Management Plane Configuration Model

Last updated: 2026-11-18

Status: current implementation baseline

Owner: Product / Engineering

Audience: implementers, reviewers

## Timestamp representation

OAuth profile `createdAt`, `updatedAt` and present `expiresAt` values, and client
secret `createdAt` and `expiresAt` values, use RFC 3339 UTC timestamps
with millisecond precision, such as `2030-01-01T00:00:00.123Z`. The `T` and `Z`
are literal characters in the value, without surrounding quotation marks.
For OAuth profiles, an absent optional `expiresAt` field means that no expiry
is set. Client secrets require an expiry.

OAuth profile page tokens are opaque. Their timestamp component preserves
PostgreSQL microseconds and pairs the timestamp with the row UUID so that
pagination does not skip or repeat profiles created within one millisecond.
Clients should return the supplied page token unchanged. Tokens issued with
malformed timestamps by older versions must be discarded; restart the list
without a page token. This correction does not require a database migration.

## Issuer / domain policy (Phase 1)

### Canonical issuer

The [public issuer identity design](issuer-identity.md) separates public naming
from management topology. Its optional operator initialization input is a planned
implementation; existing installations keep their registered issuers.

- Canonical issuer URL: `issuerUrl = https://{issuerHost}`, with no trailing slash.
- The generated default is `{environment}.{tenant}.{region}.{issuerBaseDomain}`.
  Normal management API creation retains this policy. Operator initialization may
  explicitly select a different host under the linked design and acceptance plan.
- Never derive `issuerUrl` or public endpoint URLs from the inbound request host.
- Deployment ingress routing is fail-closed: if `Host` has no registered issuer or
  management route, return a 4xx (prefer `404` or `421`). The current backend selects
  an Environment at startup and does not implement general per-request Host routing;
  it always derives public metadata from that Environment. See the linked design
  for the separate ingress and runtime authority contracts.

### Issuer immutability (Phase 1)

Issuer identity is fundamental to OIDC. Phase 1 treats issuer as immutable:

- `environments.issuerHost` and `environments.issuerUrl` are immutable after Environment creation.
- Attempts to change issuer must be rejected (recommend `409` with `ISSUER_IMMUTABLE`).
- To “change issuer”, create a new Environment and migrate clients/policies via a controlled
  procedure (environment clone tooling is allowed).

### DNS label constraints

`environment` and `tenant` must be valid DNS labels:

- lowercase `a-z`, digits `0-9`, and `-`
- length 1–63
- must start and end with an alphanumeric
- reject reserved labels that would collide with shared infrastructure (examples: `admin`, `api`,
  `console`, `www`, `static`, `root`, `assets`, `support`).

### Certificates

Phase 1 does not require full automation. The operator must provision a certificate
covering each public issuer. For generated names, a wildcard can cover the single
Environment label: `*.{tenant}.{region}.{issuerBaseDomain}`. It does not cover an
independent custom host unless that host separately matches its certificate names.

## Secure defaults (Phase 1)

- Authorization Code + PKCE (S256) required by default.
- Client Credentials enabled for M2M.
- Implicit and Resource Owner Password grant are disabled by default.
- Redirect URI registration:
  - exact match,
  - `https` required (allow `http://localhost` for local development only).
- DCR disabled by default and must be enabled per Environment.

### Client secret policy (Phase 1)

- Secrets are time-bound (`createdAt`, `expiresAt` UTC).
- Default expiry: 180 days.
- Maximum allowed expiry: 730 days (2 years).
- Concurrent active secrets:
  - default: 2 (primary + secondary),
  - optional policy extension: allow 3.
- Secondary secret grace period:
  - default: 30 days,
  - maximum: 90 days.
- Secrets must not be stored in plaintext.

### Token lifetimes (TTL granularity; Phase 1)

Phase 1 must not use a single ambiguous “token TTL”. Token lifetimes must be modelled explicitly:

- `accessTokenTimeToLiveSeconds`
- `idTokenTimeToLiveSeconds`
- `refreshTokenTimeToLiveSeconds`
- `authorizationCodeTimeToLiveSeconds`

Recommended defaults (policy guidance; not normative):

- access token: 3600
- id token: 3600
- refresh token: 2592000 (30 days)
- authorisation code: 300

### DPoP replay detection (Redis required)

Rust FFI checks DPoP signatures and freshness, returning the `jti` and optional
nonce. Rust middleware owns replay storage and nonce policy; the FFI result does
not guarantee persistence.

- Derive namespaces from the management database Environment ID, without an
  issuer URL or `AEGAEON_DPOP_NAMESPACE` override.
- Key material consists of length-delimited `jkt` and `jti`. Combine it with the
  length-delimited environment namespace, hash with SHA-256, encode as base64url,
  and use the environment/surface Redis prefix. Do not include `htm`, `htu`, or
  `ath` in replay key material.
- Before insertion, middleware raises TTL to
  `max(2 * MAX_DPOP_IAT_WINDOW_SECS + 1, 2 * iat_window_secs + 1, caller TTL)`
  seconds. The current supported minimum is **601 seconds**. Preserve longer
  caller retention and fail closed on arithmetic overflow.
- The active configuration document's `policy.dpopIatWindowSeconds` determines
  the `iat` window. Retention covers the inclusive interval from the future edge
  to the final acceptable second. One window plus JWT leeway is insufficient;
  JWT leeway is not added to DPoP freshness.
- Recheck the authenticated `iat` using the current clock before and after
  atomic replay insertion. Reject expired in-flight proofs or clock failures;
  preserve any record already inserted until its TTL expires.
- Apply the same minimum with nonce enforcement enabled or disabled. Do not
  shorten it to nonce TTL or assume nonces are single-use.
- Server runtime requires shared Redis through `AEGAEON_DPOP_REDIS_URL` and
  atomically stores with `SET <key> 1 NX PX <ttl_ms>`. Reject existing keys as
  replays and fail closed with `503` / `temporarily_unavailable` on connection
  or storage failures. In-memory stores are for direct unit tests, fuzzing, and
  protocol harnesses.

Follow the [DPoP Replay Store Operations Guide](../../operations/dpop-replay-store.md)
for capacity, shared-store/no-eviction and clock premises, and the upgrade
admission suspension covering the maximum prior acceptance horizon after the
last old acceptance. New instances cannot restore expired records.

## Environment configuration

### Document state and independently managed objects

The versioned configuration document contains the issuer host/canonical URL,
policy toggles and TTLs, scope allowlist, key-store configuration and federation
settings. Client metadata, OAuth profiles, connections, runtime keys and client
secrets live in independently managed database rows. They are not historical
object snapshots embedded in `configuration_versions`.

The [activation contract](#current-persistence-and-activation-contract) defines
which current memberships move with a document version and which credential
version IDs retain provenance.

### Configuration scopes (Phase 1; normative)

The management plane separates configuration into two scopes:

- **System (process-global)**: deployment/operator configuration such as database connectivity,
  reverse-proxy trust, JWKS fetcher tuning, logging, and other host-level settings. These MUST NOT
  be stored in Environment configuration snapshots and MUST NOT be tenant-admin configurable.
- **Environment (issuer-scoped)**: policy and scope/key-store configuration are
  stored in `configuration_versions` and its document-state tables. Independently
  managed clients, profiles, connections and credentials also belong to an issuer,
  but are not restored from document history. Their mutations use the applicable
  management/runtime transaction and lifecycle rules.

### Environment-variable split (Phase 1; guidance)

Phase 1 introduces a clear split between:

- **System env vars (operator-controlled, process-global)**: affect server infrastructure and
  security caps; not versioned per issuer.
- **Environment configuration (DB-backed, issuer-scoped)**: document state is versioned;
  independent objects follow their own transaction and lifecycle rules.

Migration guidance (non-exhaustive; names reflect current code):

- Move to DB (stored in `configurationDocument.policy` / `environment_policies` and applied per
  Environment):
  - `AEGAEON_REQUIRE_STATE` → `policy.requireStateParameter`
  - `AEGAEON_STRICT_AUTHORIZE_REDIRECT` → `policy.strictAuthorizeRedirect`
  - `AEG_REQUIRE_CLIENT_AUTH_*` → `policy.requireClientAuth*`
  - `AEG_DPOP_*` → `policy.dpop*`
  - `AEGAEON_PAR_EXPIRES_IN` → `policy.parExpiresInSeconds`
  - `AEGAEON_REQUEST_OBJECT_JTI_TTL` → `policy.requestObjectJtiTtlSeconds`
  - `AEGAEON_ENABLE_PRIVATE_KEY_JWT` → `policy.privateKeyJwtEnabled`
  - `AEGAEON_CLIENT_JWT_ALLOWED_ALGS` / `AEGAEON_CLIENT_JWT_REQUIRE_KID` → `policy.clientJwt*`
  - `AEGAEON_PKJWT_JTI_WINDOW_SECS` / `AEGAEON_JWT_LEEWAY_SECS` → `policy.pkjwtJtiWindowSeconds` /
    `policy.jwtLeewaySeconds`
  - `AEG_DCR_REQUIRE_*` / `AEGAEON_DCR_ALLOWED_SENDER_METHODS` → `policy.dcr*`
  - `AEG_SSA_*` → `policy.ssa*`
  - `AEG_OIDC_*` feature toggles → `policy.oidc*` (issuer identity is derived from the Environment)
  - `AEG_MTLS_*` → `policy.mtls*`

- Remain env (system scope; not stored per Environment):
  - Database bootstrap: `AEGAEON_DATABASE_URL`, `AEGAEON_DB_MAX_CONNECTIONS`,
    `AEGAEON_DB_ACQUIRE_TIMEOUT_SECS`. PostgreSQL is required; `DATABASE_URL` is not a server
    runtime fallback. `AEGAEON_DB_ENABLED` was removed and any configured value fails closed.
  - Runtime environment selection: `AEGAEON_RUNTIME_ISSUER_HOST` selects the active
    management-database Environment by canonical `issuer_host`. Public issuer URL authority remains
    in PostgreSQL.
  - Transport/proxy trust: `AEGAEON_TRUSTED_PROXIES`, `AEGAEON_REQUIRE_TLS_PROXY`,
    `AEGAEON_ALLOW_PROXY_CHAIN_LENGTH`, `AEGAEON_REQUIRE_MTLS_FROM_PROXY`, `AEGAEON_FORWARD_HEADER_LOG_VALUES`
  - JWKS fetcher tuning (global): `AEG_JWKS_*`
  - Global security posture caps: `AEG_POLICY_*`
  - Verified-parser feature flags: `AEGAEON_REQUEST_OBJECT_EVERPARSE_RUNTIME`,
    `AEGAEON_DCR_EVERPARSE_RUNTIME`
  - Management plane integration: management Origin allowlist and issuer base-domain defaults are
    authoritative in `aegaeon.control_plane_policies`; management cookies are always Secure and
    `AEGAEON_MANAGEMENT_COOKIE_SECURE` is rejected if present.
  - Dev/test helpers: `AEG_TEST_CLIENT_*`. Main-server metrics exposure was removed; operational
    metrics are served by the authenticated management endpoint.

Serving local-authentication trust also requires installation identity,
expected-replica inventory and an independently retained receipt. See
[serving replicas and offline local-authentication trust](local-auth-trust-runtime.md)
for the startup, expiry and database-restore boundary. These are installation
data, not tenant policy or an environment-name branch.

### Snapshot schema (schemaVersion = 1; Phase 1; normative)

In Phase 1, `configuration_versions.configurationDocument` uses `schemaVersion = 1` and MUST be a
JSON object with the following top-level keys (all JSON keys use `camelCase`):

- `schemaVersion` (number; MUST be `1`)
- `issuerHost` (string; DNS host)
- `issuerUrl` (string; MUST be `https://{issuerHost}` with no trailing slash)
- `policy` (object; policy document used by the data plane)
- `scopeAllowlist` (array of strings)
- `clients` (array; client registry entries required by the data plane)
- `signingKeys` (array; signing key metadata and public JWKS material)
- `keyStore` (object; keystore configuration reference / redacted public view)
- `rateLimit` (object, optional; Phase 1 minimal)
- `connections` (object, optional; reserved for Phase 2+)
- `environmentNotificationDelivery` (optional object) configures the adapter used
  for identity mail in one Environment, including an Environment with zero
  Organization domains. Set `environmentId` to the Environment's own UUID.
  The `channel` object contains the HTTPS `endpoint`, the lowercase hexadecimal
  SHA-256 digest of the adapter credential in `credentialSha256`, and an
  `encryption` object with the deployment ID, key version, pinned public SPKI
  and key validity times. The adapter credential and private key live on the
  worker. Omit the field to leave the Environment route unconfigured.
  Saving a draft preserves the currently active route. A route change takes
  effect through the usual configuration activation and runtime restart.
- `presentation` (object, optional; hosted end-user page identity and language, described below)

Hosted page presentation (`presentation`, optional; normative):

- `serviceName` (string, optional): the name shown as the primary header of Aegaeon-hosted sign-in,
  consent, organization selection, sign-out, browser continuation and invitation pages. It MUST be
  1 to 64 Unicode scalar values with no leading or trailing whitespace, control characters, or
  bidirectional or invisible format characters. It is rendered as literal text, never as markup. When
  it is set, the pages show secondary provider attribution by default.
  When it is absent, the pages show the built-in Aegaeon mark and name.
- `defaultLocale` (string, optional): the page language used when no language the request prefers,
  such as the browser's `Accept-Language`, matches a bundled catalog. It MUST be a supported catalog
  tag (`en` or `ja`); the default is `en`.
- Environment operators can set `hideProviderAttribution` to `true` to hide the provider mark
  and its text in the Web footer. Omitting the field or setting it to `false` restores the default.
  With the built-in header, the provider appears once in the header. Configured service links
  are visible with either setting. The setting applies only to the hosted Web footer.
- The optional `links` object accepts `terms`, `privacy`, `support` and `home`. Each
  supplied value must be an absolute HTTPS URL with a host and without credentials,
  whitespace or control characters. Each URL may use at most 2,048 bytes, both as
  supplied in UTF-8 and after URL serialization (including percent-encoding).
  Each configured link is shown with a localized label. Following it sends no
  referrer, including on same-origin navigation.
  The unavailable invitation landing omits navigation while it clears the mail
  link fragment and asks the recipient to reopen the message later.
  These URLs serve only the footer. OAuth and logout redirect registration and issuer
  discovery metadata are independent.
- Service names must be NFC text and exclude Unicode default-ignorable and bidirectional control characters.
- At initial negotiation, all `Accept-Language` field lines share the same byte and preference limits.
  A language range with multiple quality parameters is ignored.
- `headingTypeface` accepts `sans` (the default) or `serif`. The latter selects local Mincho
  or serif fonts for the service name, h1 and h2. Body text and controls use the standard font.
  The service name uses zero letter spacing when the negotiated document language is Japanese.
- `colors` contains a `light` and a `dark` object. Each takes opaque `#RRGGBB` values for
  `primary`, `primaryHover`, `onPrimary`, `link`, `focus`, `page`, `surface` (card and form
  fields), `bodyText`, and `border`. Optional `headingText` defaults to that scheme's body text.
  Omitting `colors` uses the built-in themes. The template derives muted text, subtle surfaces
  and control borders. It owns error colors, shadows, spacing and radii.
- Validate every rendered combination against its actual background. Text needs 4.5:1, including
  small card headings, muted text and links on subtle surfaces. The service name and the
  card title (h1) use the large-heading color at 3:1. Smaller headings use the body color.
  Control boundaries and keyboard focus need 3:1. By default, a below-benchmark palette returns HTTP 400 with
  `details.field` equal to `presentation.colors`. Each entry in `details.pairs` reports `scheme`, `foreground`,
  `background`, `measuredRatio` and `requiredRatio`. The measurement uses unrounded relative
  luminance. For example, white button text passes on `#356D79` and fails on `#5CA6B6`.
  `details.primaryActions` previews the primary button label in each scheme. `normal` applies
  at rest and on keyboard focus. `hover` also applies when the button has both hover and
  focus. Each state reports the opaque background, foreground and border. The scheme also
  reports `configuredForeground` and the keyboard focus ring in `focus`. The border keeps
  the button fill when it reaches 3:1 against the card. Otherwise it uses the configured
  border or a contrasting template color. The focus ring also needs 3:1 against the card.
  At an unrounded label contrast below 2.5:1 the template keeps the background
  and selects the higher-contrast black or white foreground. The reported shortfalls still
  use the configured colors and the 4.5:1 benchmark. Activation requires a matching human acknowledgment for these warnings.
  `details.pickerOptions` shows the organization choices in each scheme. Each normal and hover
  state reports its background, foreground (name) and border. Only an opted-in scheme adds
  `identifierForeground` to each state; in a legacy scheme `foreground` applies to both lines.
  Names and identifiers need 4.5:1 on the option background. The boundary and the separate keyboard
  focus ring need 3:1 against the card. The preview reports the focus ring in `focus`.
  Each of `presentation.colors.light` and `presentation.colors.dark` independently accepts five
  optional picker members: `pickerStyle` (`filled` or `outlined`), `pickerBackground` (resting
  background only), `pickerHoverBackground` (hover background only), `pickerText` (both name and
  the entire identifier line at rest and on hover), and `pickerBorder` (explicit boundary in both
  states, measured against `surface`). Explicit JSON `null` for any of the five, an unknown style,
  or an invalid `#RRGGBB` color is rejected with HTTP 400. Absent members are omitted from canonical
  serialization, while explicit presence (including `"filled"`) is preserved through storage and
  reload. Omitting all five from a scheme preserves legacy rendering and its filled-picker label
  fallback; supplying any one opts that scheme into strict validation with omitted `pickerStyle`
  defaulting to `filled`. Under `filled`, defaults are `primary` / `primaryHover` fills,
  `onPrimary` for both lines, and each state's effective fill as boundary when it reaches 3:1
  against `surface` (else `border.legible_on(surface, 3.0)`). Under `outlined`, defaults are
  `surface` / `subtleSurface` fills, `bodyText` / `mutedText` lines, and `primary` as boundary when
  it reaches 3:1 against `surface` (else `border.legible_on(surface, 3.0)`), kept on hover even
  when a fill is overridden. Opted-in text (name or identifier) below 4.5:1 against either state's
  effective fill or an explicit `pickerBorder` below 3:1 against `surface` is never silently
  repaired and always blocks version creation and activation with HTTP 400 `invalid_request` before
  persisting a draft, even with `previewPaletteWarnings: true`. In blocking responses,
  `details.pairs` contains only the blocking pairs, each with `scheme`, `state` (`normal` or
  `hover`), `foreground` (`pickerName`, `pickerIdentifier`, or `pickerBorder`), `background`
  (`pickerBackground`, `pickerHoverBackground`, or `surface`), `measuredRatio`, `requiredRatio`,
  and `acknowledgeable: false` (emitting both `normal` and `hover` rows for a failing explicit
  border), alongside all six component previews in `details`.
  Validate a new configuration version before activating it. These palette and font settings
  apply to hosted HTML.
  `details.secondaryActions` reports the normal and hover background, label and border colors
  and the keyboard focus ring for secondary actions such as Deny and Cancel. Labels use the
  body text color when it reaches 4.5:1 on the rendered surface. The border and focus ring
  use 3:1 against the surrounding card.
- `details.signInFields` reports the sign-in field colors for each scheme. Labels, entered
  text and password masking glyphs use `foreground` on the card or field `background`,
  including during keyboard focus and supported browser autofill. The field uses `border`
  at rest, `hoverBorder` under the pointer and `focus` for the keyboard focus outline.
- The `errorNotice` preview shows the error background, foreground and border in each scheme.
  When both the error fill and the original border fall below 3:1 against the card, the
  template selects a black or white border. Configuration validation checks the rendered
  border. When the template replaces the border, the scheme's `originalBorderWarning` in
  the preview records the original pair and its contrast ratio.
- The contrast preview's `decisionInformation` reports each scheme's text, label, link and focus
  colors for consent, organization selection, invitation and sign-out confirmation. Decision
  text uses at least 4.5:1 on the card, and focus outlines use at least 3:1. The
  `providerAttribution` color uses 4.5:1 against the page behind the footer. The original
  palette warnings remain available to the operator.
- To stage a palette with contrast warnings, set `previewPaletteWarnings` to `true` on the
  create-version request. Read that version by ID and review `paletteReview.diagnostics`
  in both schemes. Keep the strong `ETag` from that response. The active presentation
  continues serving while the operator reviews the draft.
- To activate the reviewed version, an Environment lifecycle administrator sends
  `paletteAcknowledgmentReason` and that exact `If-Match` value to the version's
  activation endpoint using a live interactive management session. A missing precondition
  returns 428. A different preview, a changed active base, a weak tag or a wildcard
  returns 412. Bearer credentials cannot acknowledge warnings. Invalid configuration fields
  and the separate security-downgrade checks still prevent activation.
- A successful activation stores `paletteAcknowledgment` on the version, with its
  Environment, version, actor, time, reason, fingerprint and the full accepted diagnostics.
  GET the version to inspect the decision after restart. A replica recomputes the preview
  before it renders the acknowledged colors. A new version with warnings needs its own
  acknowledgment. To edit other settings on such a palette, use the full configuration-version
  workflow. To revert the appearance on the migrated database, activate a version
  whose colors pass the original contrast checks and use a binary qualified for the
  current catalog. The palette migration also changes the protected PostgreSQL catalog.
  The preceding release rejects that catalog even after a passing palette is active.
  To return to that release, restore its matching pre-migration database with intake
  stopped, then apply the generation and reconciliation steps in the
  [restore runbook](../../design/organizations/restore-runbook.md) before reopening.
- When all five picker members are absent from both `light` and `dark`, the canonical document,
  diagnostics shape and `hosted-palette/v1` review fingerprint input remain unchanged, so
  pre-upgrade acknowledgments continue to load across startup and reload with matching ETags.
  When either scheme supplies any picker member, the review fingerprint uses
  `["hosted-palette/v2", canonicalColors, diagnostics]` whenever ordinary warnings warrant review;
  a `hosted-palette/v1` receipt cannot authorize an opted-in configuration, and no database
  migration is required.
- Rollout and rollback order for picker settings: upgrade every serving and management API replica
  before creating or activating a configuration containing any of the five picker members. Before
  rolling back to a pre-picker binary, use the upgraded management API to activate and verify a
  configuration version with all five picker members absent from both schemes, then deploy a
  rollback binary compatible with the installed database schema and active palette. With a
  pre-picker reader, listing configuration version summaries continues to work, while reading an
  opted-in historical version by ID can return HTTP 500 during canonicalization and reactivation of
  that historical version fails; preserve the historical rows rather than mutating history.

- Unknown keys inside `presentation` are rejected. Both the management API and each replica validate
  the object before use, and an invalid object prevents activation.

### Hosted images

An Environment lifecycle administrator in a live interactive management session can POST
`{"png":"…"}` to `/api/v1/teams/{teamId}/environments/{environmentId}/brandAssets`.
Send a single PNG as padded standard base64. Both the source and the canonical image are
limited to 256 KiB and each dimension to 1,024 pixels. The response identifies the canonical
sRGB image by its SHA-256 digest. Uploading the same image again returns the same digest.
Untagged PNG images are interpreted as sRGB. For tagged sources, export to sRGB with an
`sRGB` chunk before upload. Its standard companion gamma and chromaticity values are
accepted. Embedded ICC profiles, other color spaces and HDR metadata are rejected.
Each server process normalizes up to two authorized uploads at a time across all Environments.
If both slots are occupied, the upload returns HTTP 429 immediately. Retry after a slot is free.
A disconnected upload holds its slot until its normalization worker finishes.
An Environment can retain up to 64 distinct images and 8 MiB of canonical bytes.

Use the digests in `presentation.assets.lightLogo`, `darkLogo` and `favicon` on a configuration
version. Roles can share a digest. Stage the files in that Environment before creating the
version. Update all serving replicas to an asset-capable build before activating the version.
Activation publishes the digests at `/assets/branding/{digest}.png` on the issuer origin.
On the standard server, apply the runtime grants from `scripts/operations/provision-runtime.sql`
before starting the new binary. Startup reads the primary's lifecycle selection, which can be
empty. If that read fails, the process exits before it listens for HTTP. Restore primary
access and restart the server. Observed serving uses its independently validated generation.
Budget up to 32 sustained primary lookups per second per serving replica, a burst of
64 and up to four simultaneous lookups.

Rehearse the following procedure in staging before first publishing images in production.
Record the configuration and generation used, the drain time and the outcome. Keep separate
records for staging and production.

1. Verify that intermediaries honor `Cache-Control: no-store` on hosted HTML. Stop the
   last replica that can return the retired presentation and disable its automatic restart.
   Include every pool that can still serve that configuration.
2. Run `scripts/operations/collect-hosted-brand-assets.sql` on the primary with the verified
   `environment_id`, `configuration_version_id`, `deployment_id` and `generation`.
   Set `previous_renderers_drained=true` and review the dry-run counts. Once the drain
   is confirmed, repeat with `commit=true`. This first committed observation starts the
   86,400-second retention period on the primary clock. Repeating it in the same generation
   cannot extend the deadline for the same retired reference. Later sweeps can omit the
   drain assertion.
3. For a binary downgrade, first roll back the presentation. Drain every replica that can still
   return the withdrawn presentation, then downgrade all serving peers together. The rollback
   pin protects the immediately preceding configuration. If an emergency requires a mixed fleet, set an explicit end time and keep
   image requests routed to asset-capable peers for as long as rendered pages can refer to
   those images. Drafts retain their staged bytes.
4. After a restore into a new runtime generation, verify the serving fleet and automatic
   restart settings again. Record a fresh drain for that generation to start its retention
   period.

On a standard primary with no lifecycle generation, pass `empty_lifecycle=true`,
`environment_id` and the current `configuration_version_id`. Omit `deployment_id`
and `generation`. This sweep reclaims staged uploads aged at least 86,400 seconds
that have no web pin and no reference in any configuration version. It preserves
previously rendered images and rejects a renderer-drain assertion. Review the dry
run before passing `commit=true`. The first lifecycle activation and this sweep
exclude one another. Use the generation-bound procedure above for retired web pins.

Qualify image references in queued mail separately under #391 before enabling them.
The approved limits for branded mail in #391 are five seconds total to fetch a sealed
logo and three seconds total to read an adapter capability response, with a maximum body
of 16,384 bytes. Cap probe backoff at 60 seconds. Successful observations expire after
five minutes. Keep the serialized mail envelope within 8,192 bytes. A deliverable message
must retain its assets through its original deadline independently of the web retention period.

### Other hosted response policies

- OAuth `form_post` success and error pages use the authorization's selected language for
  the page title and manual submit control. Both languages use the registered destination,
  the original protocol field values and the same nonce-protected submission script.
- RP-initiated logout resolves its validated `ui_locales` at initiation. Without a supported
  explicit preference it uses the initial browser preference, then the Environment default.
  The issuer stores the selected catalog in the five-minute confirmation transaction and uses
  it on the confirmation, completion and cancellation screens. Transactions issued by an older
  reader use the existing browser/default fallback. Upgrade all logout readers before relying
  on locale continuity across replicas. The separate local session endpoint,
  `POST /auth/logout`, redirects the browser without rendering a confirmation page.
- Replicas hold the active values in memory, so rendering performs no database lookup. Activating a
  version that changes only `presentation` follows the same revision change and replica restart as
  any other configuration version; it does not rotate the Organizations runtime generation.
- Upgrade all configuration readers before activating a document with `presentation`. Before
  downgrading any reader, activate a version that omits the entire field and verify readiness.

The authorization endpoint resolves `ui_locales` from the direct request, signed Request Object,
or pushed request that it validates. Signed and pushed requests ignore an outer browser locale.
If the request has no supported preference, the browser header and then the Environment default
select the catalog. The issuer saves the selected tag with the login and consent transactions.
Sign-in, consent and their browser continuations reuse it on later requests.

Locale-aware replicas can resume older version 3 transactions. New version 4 transactions
carry the chosen catalog and require a locale-aware reader. During rollout, switch interactive
authorization traffic to a pool of upgraded readers before it creates new transactions. During
downgrade, drain new authorization, login and consent transactions on those readers through
completion or their ordinary expiry before returning traffic to the previous release.

Canonicalisation rules (MUST):

- Control-plane writers MUST serialise `configurationDocument` with deterministic ordering (sorted
  object keys, UTF-8, no insignificant whitespace) so `configurationHash` comparisons are stable
  across services.
- Arrays MUST use deterministic ordering. In particular, `clients` SHOULD be sorted by
  `clientIdentifier`, `signingKeys` by `kid`, and allowlists alphabetically.
- Consumers MUST reject snapshots with unknown `schemaVersion` values and MUST ignore unknown keys to
  preserve forward compatibility.

Secret material rules (MUST):

- The snapshot MUST NOT contain any plaintext client secrets or keystore credentials/tokens.
- Any secret material MUST be stored separately (encrypted) and referenced by identifiers, or
  treated as write-only input that is never returned by read endpoints.

#### Policy document (schemaVersion = 1; Phase 1; normative)

Introspection always requires successful registered-client authentication. The
legacy `requireClientAuthIntrospection` field remains in stored documents and
management API round trips, including historical `false` values, but cannot
disable authentication. Runtime policy projection uses `true`; even direct Rust
configuration of the field to `false` does not admit credentialless requests.
Stored values, document digests and revision identities are not rewritten. Existing
management downgrade acknowledgments still apply to changes of the stored field.
No startup environment override is available.

`configurationDocument.policy` MUST be a JSON object with the following keys:

- `clientCredentials` (object; optional on historical documents, defaults to deny-all version 1;
  see [client-credentials target authorization](../../configurations/client-credentials.md)
  for caller/target rules, defaults and independent resource-server introspection bindings)
- `localAuthentication` (object, optional; when omitted, canonical document serialization omits the key and preserves single-ACR legacy password-only behavior. Configures the five local profiles `passwordOnly`, `passwordPlusTotp`, `passwordPlusSecurityKey`, `passkeyUv`, and `attestedHardwareKey`, injective ACR mappings listed in `acrValuesSupported`, `minimumProfile`, `requirePhishingResistant`, `pubKeyCredParams` subset of `[-7, -35, -8]`, `totp.allowSha1Compatibility` gated by installation `RC-8` provider contract confirmation, `passkey` `multifactorEligible` / `disallowBackupEligible` / `roleDisallowBackupEligible` / `requireMinimumTwoAuthenticators`, `hardware` `disallowBackupEligible: true` / AAGUID allowlist-denylist with deny precedence / offline MDS and CRL pins, and `recovery` session/permit TTLs, pending-request caps, and environment-agnostic `acknowledgeNoRecoveryPath`)
- `pkceRequired` (boolean)
- `dcrEnabled` (boolean)
- `requireStateParameter` (boolean)
- `strictAuthorizeRedirect` (boolean)
- `requireClientAuthToken` (boolean)
- `requireClientAuthPar` (boolean)
- `requireClientAuthIntrospection` (boolean; legacy compatibility field, effective runtime value always true)
- `requireClientAuthRevocation` (boolean)
- `dpopStrict` (boolean)
- `dpopIatWindowSeconds` (number)
- `parExpiresInSeconds` (number)
- `privateKeyJwtEnabled` (boolean)
- `clientJwtAllowedAlgs` (array of strings)
- `clientJwtRequireKid` (boolean)
- `jwtLeewaySeconds` (number)
- `pkjwtJtiWindowSeconds` (number)
- `requestObjectJtiTtlSeconds` (number)
- `dcrRequirePkceForPublic` (boolean)
- `dcrRequirePkceForConfidential` (boolean)
- `dcrRequireSenderConstrained` (boolean)
- `dcrAllowedSenderMethods` (array of strings)
- `ssaJwtPem` (string, optional; RSA public key PEM used to verify DCR software statements)
- `ssaExpectedIss` (string, optional)
- `ssaExpectedAud` (string, optional)
- `ssaLeewaySeconds` (number)
- `oidcEnabled` (boolean)
- `oidcEnableDiscovery` (boolean)
- `oidcEnableUserinfo` (boolean)
- `oidcEnableLogout` (boolean)
- `oidcEnableBackchannelLogout` (boolean)
- `oidcLogoutSessionTtlSeconds` (number)
- `oidcBackchannelLogoutTimeoutSeconds` (number)
- `oidcRequireNonce` (boolean)
- `mtlsEnabled` (boolean; when true, discovery documents include RFC 8705 mTLS metadata)
- `mtlsBaseUrl` (string, optional; defaults to `issuerUrl` when omitted)
- `mtlsAliasParEnabled` (boolean; non-standard alias toggle)
- `allowedSigningAlgorithms` (array of strings)
- `allowedGrantTypes` (array of strings)
- `accessTokenTimeToLiveSeconds` (number)
- `idTokenTimeToLiveSeconds` (number)
- `refreshTokenTimeToLiveSeconds` (number)
- `authorizationCodeTimeToLiveSeconds` (number)

Example (abridged):

```json
{
  "schemaVersion": 1,
  "issuerHost": "prod.acme.apne1.aegaeon.cloud",
  "issuerUrl": "https://prod.acme.apne1.aegaeon.cloud",
  "policy": {
    "pkceRequired": true,
    "dcrEnabled": false,
    "requireStateParameter": true,
    "strictAuthorizeRedirect": true,
    "requireClientAuthToken": true,
    "requireClientAuthPar": true,
    "requireClientAuthIntrospection": true,
    "requireClientAuthRevocation": true,
    "dpopStrict": true,
    "dpopIatWindowSeconds": 300,
    "privateKeyJwtEnabled": false,
    "clientJwtAllowedAlgs": ["RS256"],
    "clientJwtRequireKid": false,
    "jwtLeewaySeconds": 60,
    "pkjwtJtiWindowSeconds": 300,
    "requestObjectJtiTtlSeconds": 600,
    "parExpiresInSeconds": 90,
    "dcrRequirePkceForPublic": false,
    "dcrRequirePkceForConfidential": false,
    "dcrRequireSenderConstrained": false,
    "dcrAllowedSenderMethods": ["dpop"],
    "ssaLeewaySeconds": 120,
    "oidcEnabled": false,
    "oidcEnableDiscovery": true,
    "oidcEnableUserinfo": true,
    "oidcEnableLogout": false,
    "oidcEnableBackchannelLogout": false,
    "oidcLogoutSessionTtlSeconds": 600,
    "oidcBackchannelLogoutTimeoutSeconds": 2,
    "oidcRequireNonce": false,
    "mtlsEnabled": false,
    "mtlsAliasParEnabled": false,
    "allowedSigningAlgorithms": ["RS256", "EdDSA"],
    "allowedGrantTypes": ["authorization_code", "refresh_token"],
    "accessTokenTimeToLiveSeconds": 3600,
    "idTokenTimeToLiveSeconds": 3600,
    "refreshTokenTimeToLiveSeconds": 2592000,
    "authorizationCodeTimeToLiveSeconds": 300
  },
  "scopeAllowlist": ["openid", "profile"],
  "keyStore": { "type": "databaseEncrypted", "configuration": {}, "redacted": true }
}
```

`passkey.roleDisallowBackupEligible` and
`passkey.requireMinimumTwoAuthenticators` participate in configuration validation
and relaxation classification. The [hosted WebAuthn ceremonies](../hosted-webauthn-ceremonies.md)
apply these controls at enrollment, assertion and self-service boundaries.
Role-transition controls remain in #581.

### Current persistence and activation contract

The immutable configuration document stores policy, scope allowlist, key-store
configuration and federation settings. It does not contain client, profile,
connection, runtime-key or client-secret snapshots. These objects are managed
independently in their stable-ID database rows; runtime readers use the database.

Policy PATCH and explicit activation MUST hold the environment row lock and
commit the following changes together:

1. Validate and persist the selected configuration document and its policy,
   scope-allowlist and key-store state.
2. Transfer current-version ACTIVE clients and profiles, and ACTIVE or DISABLED
   connections, to the selected version. Preserve every other field, including
   profile expiry, connection status, object identity and credential bindings.
3. Archive the previous version, activate the selected version, update the
   environment pointer and write the audit events.

The transfer source is the current version read from the locked environment,
including when activating a draft based on an older version. Historical and
unrelated-environment rows MUST NOT be imported. Deleted/retired objects remain
unchanged. An unexpected live membership already in the destination rejects the
transition with `409 configuration_membership_conflict`. Re-activating the current
version does not transfer memberships.

Runtime-key and client-secret version IDs record provenance. Their runtime
selection depends on environment, identity and lifecycle/expiry, rather than
active-version equality. Activation MUST preserve that provenance and MUST NOT
restore revoked or expired credentials.

## Configuration versioning and recovery

`environments.activeConfigurationVersionId` selects the active document. A
successful activation changes the document and effective memberships atomically;
an aborted transaction leaves the committed state unchanged. If the COMMIT
acknowledgement is lost, the outcome is unknown and must be reconciled before
retrying. Concurrent writers
must derive the active version from the locked environment, including after a
lock wait.

This is not complete restoration of a historical environment snapshot. Archived
versions are not directly reactivated by the current API. Reverting document
settings requires a validated new draft and the existing security-downgrade and
revocation checks; it does not restore historical clients or credentials.

An environment already damaged by an earlier incomplete activation needs an
explicitly audited recovery based on its known prior membership set. A later
activation must not automatically collect every historical row in that environment.
Use the [configuration membership recovery runbook](../../operations/configuration-membership-recovery.md)
for an approved row set, rollback-only rehearsal, atomic audit and post-recovery
checks. Runtime fingerprints require PostgreSQL 11 or newer
(`pg_catalog.sha256(bytea)`).

### Rollback safety: irreversible operations

Activation MUST NOT make revoked keys, revoked secrets or expired credentials
usable again. The current implementation preserves the independently managed
credential rows, their version provenance and their lifecycle/expiry fields.
Runtime readers continue to enforce those fields after a configuration change.

The schema also contains legacy revocation-ledger tables. The compatibility
activation guard can reject revoked IDs in a legacy `clientSecrets` document;
this is not a claim that the current strict document format contains credential
snapshots, or that every ledger is consulted by every activation path.

Complete historical snapshot restoration is not implemented. Any future support
must separately specify and validate monotonic revocation checks for all restored
credential types; it must not infer safety from the presence of ledger tables.

### Security downgrade gating (Phase 1; normative)

Security downgrades require explicit intent and stronger operator gates. Downgrades include (minimum
set):

- disabling PKCE requirements,
- enabling or loosening DCR,
- enabling additional grant/response types (especially implicit/ROPC),
- widening signing algorithm allowlists,
- materially increasing token lifetimes.

Phase 1 requirements:

- Downgrade activations (including rollback) MUST require explicit intent:
  - the activation request must include `allowSecurityDowngrade = true`,
  - and MUST include a human-readable `reason` stored in audit logs.
- Downgrade activation SHOULD be restricted to privileged roles (Owner/Administrator) and MFA-gated
  in SaaS/Enterprise deployments.

Data plane fetch policy:

- Recommended: continue serving last-known-good configuration on fetch failures and emit alerts.
- Alternative: fail-closed (deployment policy choice).

### Access-token issuance and verification keys

`policy.jwtAccessTokensEnabled` controls issuance format and the built-in resource
validator's strict JWT mode. Disabling it does not disable verification of previously
issued JWT access tokens. Stored introspection classifies tokens by Aegaeon's issued
format: values containing a period require JWT verification; ordinary opaque values
remain eligible in either issuance mode, subject to current authorization checks.

The runtime installs a verification-only view of `JWT_ACCESS_TOKEN_SIGNING` public
keys independently of access issuance and JWT introspection response capabilities.
A retiring-only view needs no active signer or private-key decryption and honors
exclusive retirement expiry at each use. Other-purpose keys cannot substitute.
An empty view cannot validate signed tokens; invalid configured public material is
an initialization error. Enabling signing capabilities still requires their existing
active signing keys. See [stored-token behavior and upgrade notes](../../operations/oauth-conformance.md#stored-access-token-signature-verification).
