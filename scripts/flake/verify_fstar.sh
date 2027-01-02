#!/usr/bin/env bash
set -euo pipefail

: "${OUT_DIR:?OUT_DIR not set}"
if (($# > 1)) || [[ $# == 1 && $1 != --parallel-build ]]; then
	echo "Usage: verify_fstar.sh [--parallel-build]" >&2
	exit 2
fi

if [[ -z ${HACL_FSTAR_PATH:-} ]]; then
	echo "HACL_FSTAR_PATH is not set" >&2
	exit 1
fi
if [[ -z ${STEEL_PATH:-} ]]; then
	echo "STEEL_PATH is not set" >&2
	exit 1
fi
if [[ -z ${EVERPARSE_FSTAR_PATH:-} ]]; then
	echo "EVERPARSE_FSTAR_PATH is not set" >&2
	exit 1
fi
if [[ -z ${EVERPARSE_PRELUDE_PATH:-} ]]; then
	echo "EVERPARSE_PRELUDE_PATH is not set" >&2
	exit 1
fi
if [[ -z ${EVERPARSE_LOWPARSER_PATH:-} ]]; then
	echo "EVERPARSE_LOWPARSER_PATH is not set" >&2
	exit 1
fi
if [[ -z ${KRMLLIB_PATH:-} ]]; then
	echo "KRMLLIB_PATH is not set" >&2
	exit 1
fi

REPO_ROOT="$(pwd)"
FSTAR_DIR="$REPO_ROOT/fstar"

if [[ ${1:-} == --parallel-build ]]; then
	# The workers make proof sources read-only. Only change modes in the
	# disposable source copy used by the Nix builder.
	build_top=$(realpath -e -- "${NIX_BUILD_TOP:?parallel verification requires a Nix build directory}")
	source_dir=$(pwd -P)
	if [[ $build_top == / || ($source_dir != "$build_top" && $source_dir != "$build_top/"*) || -e .git ]]; then
		echo "Parallel verification requires a disposable source copy in the Nix build directory" >&2
		exit 2
	fi
	if [[ $(uname -s) != Linux ]]; then
		echo "Parallel verification is supported only in Linux builds" >&2
		exit 2
	fi
fi

if [ ! -d "$FSTAR_DIR" ]; then
	echo "fstar directory not found under $REPO_ROOT" >&2
	exit 1
fi

OUT_DIR="$(realpath -m "$OUT_DIR")"
mkdir -p "$OUT_DIR"
# Each run must have a fresh evidence directory. Never reuse successful records.
mkdir "$OUT_DIR/invocations"
LOG="$OUT_DIR/verify.log"
: >"$LOG"

run_pass() {
	local pass_id="$1"
	local pass_status
	shift
	if [[ -n ${FSTAR_SOLVER:-} ]]; then
		set -- --smt "$FSTAR_SOLVER" "$@"
	fi
	# Capture the actual proof's ordered batch schedule and load decisions.
	# The separate admitted-SMT probe is diagnostic evidence only.
	set -- --debug Dep --debug CheckedFiles "$@"
	if python3 "$REPO_ROOT/scripts/validation/run_fstar_invocation.py" \
		--out-dir "$OUT_DIR" --pass-id "$pass_id" --combined-log "$LOG" -- fstar.exe "$@"; then
		# Record the verifier's own dependency closure and checked-file load decisions
		# for the same arguments; these feed the effective-assumption graph and are
		# never admitted as verification results.
		if ! python3 "$REPO_ROOT/scripts/validation/assumption_graph.py" probe \
			--out-dir "$OUT_DIR" --pass-id "$pass_id" -- fstar.exe "$@"; then
			printf '[FAIL] Pass %s: dependency/load probe failed\n' "$pass_id" |
				tee -a "$LOG" >&2
			return 1
		fi
		return 0
	else
		pass_status=$?
		printf '[FAIL] Pass %s: F* invocation failed (exit %s)\n' "$pass_id" "$pass_status" |
			tee -a "$LOG" >&2
		return "$pass_status"
	fi
}

cd "$FSTAR_DIR"

export FSTAR_LOOPS_ORIGIN=pre-existing

if [ ! -f C.Loops.fst ]; then
	export FSTAR_LOOPS_ORIGIN=builder-generated-assumptions
	printf '%s\n' \
		"module C.Loops" \
		"" \
		"open FStar.Classical" \
		"module HS = FStar.HyperStack" \
		"module HST = FStar.HyperStack.ST" \
		"" \
		"assume val while" \
		"  : #test_pre:(HS.mem -> Type0)" \
		"  -> #test_post:(bool -> HS.mem -> Type0)" \
		"  -> (unit -> HST.Stack bool" \
		"        (requires (fun h -> test_pre h))" \
		"        (ensures (fun h res h' -> test_post res h')))" \
		"  -> (unit -> HST.Stack unit" \
		"        (requires (fun h -> test_post true h))" \
		"        (ensures (fun h _ h' -> test_pre h')))" \
		"  -> HST.Stack unit" \
		"       (requires (fun h -> test_pre h))" \
		"       (ensures (fun h _ h' -> exists (res:bool). test_post res h'))" \
		"" \
		"assume val do_while" \
		"  : inv:(HS.mem -> bool -> Type0)" \
		"  -> (unit -> HST.Stack bool" \
		"        (requires (fun h -> inv h false))" \
		"        (ensures (fun h stop h' -> inv h' stop)))" \
		"  -> HST.Stack unit" \
		"       (requires (fun h -> inv h false))" \
		"       (ensures (fun h _ h' -> inv h' true))" \
		"" \
		"assume val total_while" \
		"  : #a:Type0" \
		"  -> (a -> nat)" \
		"  -> (bool -> a -> Type0)" \
		"  -> (a -> Tot (bool * a))" \
		"  -> a" \
		"  -> Tot a" \
		>C.Loops.fst
fi

echo "--- C.Loops.fst (builder copy) ---" >&2
sed -n '1,40p' C.Loops.fst >&2
echo "----------------------------------" >&2

# Set up environment
export HACL_FSTAR_PATH
export STEEL_PATH
export EVERPARSE_FSTAR_PATH
export EVERPARSE_PRELUDE_PATH
export EVERPARSE_LOWPARSER_PATH
export KRMLLIB_PATH

# Build argument list for fstar.exe
WARN_ERROR_FLAGS=(
	--warn_error -241 --warn_error -242 --warn_error -252 --warn_error -328
	--warn_error -274 --warn_error -285 --warn_error -333 --warn_error -276
)

FSTAR_ARGS=(--use_hints --hint_dir . --expose_interfaces)
FSTAR_ARGS+=(--include crypto --include "$HACL_FSTAR_PATH")
# HACL* subdirectories (required by Spec.Ed25519 and Spec.Curve25519.Lemmas).
for hacl_sub in "$HACL_FSTAR_PATH"/*/; do
	if [ -d "$hacl_sub" ]; then FSTAR_ARGS+=(--include "$hacl_sub"); fi
done
FSTAR_ARGS+=(--include "$KRMLLIB_PATH" --include "$STEEL_PATH")
FSTAR_ARGS+=(--include "$EVERPARSE_FSTAR_PATH" --include "$EVERPARSE_PRELUDE_PATH")
FSTAR_ARGS+=(--include "$EVERPARSE_PRELUDE_PATH/buffer" --include "$EVERPARSE_PRELUDE_PATH/extern")
FSTAR_ARGS+=(--include "$EVERPARSE_LOWPARSER_PATH" "${WARN_ERROR_FLAGS[@]}")

# =========================================================================
# Pass 1: Federation Policy Algebra (separate invocation to avoid Z3 4.13 label encoding bug)
# These modules depend only on FStar.List.Tot and are verified with a clean SMT context.
# =========================================================================
POLICY_MODULES="\
	jose/Jose.Federation.Policy.Types.fst \
	jose/Jose.Federation.Policy.Merge.fst \
	jose/Jose.Federation.Policy.Order.fst \
	jose/Jose.Federation.Policy.Lemmas.fst"
# Build minimal args for policy modules (no --expose_interfaces, minimal includes)
POLICY_FSTAR_ARGS=(--use_hints --hint_dir . "${WARN_ERROR_FLAGS[@]}")
policy_count=$(echo "$POLICY_MODULES" | wc -w)
echo "=> Pass 1: Verifying Policy modules ($policy_count files)" | tee "$LOG" >&2
# shellcheck disable=SC2086
run_pass 1 --detail_errors --query_stats \
	"${POLICY_FSTAR_ARGS[@]}" \
	$POLICY_MODULES
echo "[OK] Pass 1: F* invocation succeeded" | tee -a "$LOG" >&2

# Expected rejections remain outside module admission and the assumption graph.
# --hint_info records solver starts without --detail_errors, which expands an
# expected error into diagnostic Error 9 reports and changes fixture behavior.
run_control() {
	local name="$1"
	shift
	local recorder_log="$OUT_DIR/${name}-controls.recorder.log"
	sha256sum "$@" >"$OUT_DIR/${name}-controls.sha256"
	if ! python3 "$REPO_ROOT/scripts/validation/run_fstar_invocation.py" \
		--out-dir "$OUT_DIR/controls" --pass-id "$name" -- \
		fstar.exe --hint_info --smt "${FSTAR_SOLVER:-}" --include authcode "$@" \
		>"$recorder_log" 2>&1; then
		cat "$recorder_log" >&2
		echo "[FAIL] $name negative-control gate" | tee -a "$LOG" >&2
		return 1
	fi
	cp "$OUT_DIR/controls/invocations/$name/output.log" "$OUT_DIR/${name}-controls.log"
	if ! python3 "$REPO_ROOT/scripts/validation/check_fstar_controls.py" \
		--out-dir "$OUT_DIR" --control "$name"; then
		cat "$recorder_log" >&2
		echo "[FAIL] $name negative-control gate" | tee -a "$LOG" >&2
		return 1
	fi
	echo "[OK] $name negative-control gate (not admitted proof evidence)" | tee -a "$LOG" >&2
}

run_control redis-flag \
	authcode/AuthCode.RedisFlag.fst ../tests/fstar/property/TestAuthCodeRedisFlag.fst
run_control authorization-revision \
	authcode/Authorization.ProjectionRevision.fst ../tests/fstar/property/TestAuthorizationProjectionRevision.fst
python3 "$REPO_ROOT/scripts/validation/check_fstar_controls.py" \
	--out-dir "$OUT_DIR" --verify-records

# =========================================================================
# Pass 1b: Jose.Federation (separate invocation to avoid Z3 4.13 label_1 bug
# in large Pass 2 context)
# Includes Policy modules + direct deps (Jose.Alg_policy,
# Jose.Jwk_structure, FStar.Json, FStar.Base64)
# NOTE: Phase A — Jose.Jws.Verify now depends on Verified.Crypto.Bridge (HACL*), so
# HACL/KaRaMeL includes are needed. Include paths don't affect Z3 context size.
# =========================================================================
FED_MODULES="\
	jose/Jose.Federation.Policy.Types.fst \
	jose/Jose.Federation.Policy.Merge.fst \
	jose/Jose.Federation.Policy.Order.fst \
	jose/Jose.Federation.Policy.Lemmas.fst"
FED_MODULES="$FED_MODULES \
	FStar.Json.fst \
	FStar.Base64.fst \
	jose/Jose.Alg_policy.fst \
	jose/Jose.Jwk_structure.fst \
	jose/Jose.Jws_serialization.fst \
	jose/Jose.Jws.Verify.fst \
	jose/Jose.Federation.fst"
FED_FSTAR_ARGS=(--use_hints --hint_dir . --expose_interfaces)
# HACL* and KaRaMeL includes (needed by Jose.Jws.Verify -> Verified.Crypto.Bridge).
FED_FSTAR_ARGS+=(--include crypto --include "$HACL_FSTAR_PATH")
for hacl_sub in "$HACL_FSTAR_PATH"/*/; do
	if [ -d "$hacl_sub" ]; then FED_FSTAR_ARGS+=(--include "$hacl_sub"); fi
done
FED_FSTAR_ARGS+=(--include "$KRMLLIB_PATH" "${WARN_ERROR_FLAGS[@]}")
fed_count=$(echo "$FED_MODULES" | wc -w)
echo "=> Pass 1b: Verifying Federation module ($fed_count files)" | tee -a "$LOG" >&2
# shellcheck disable=SC2086
run_pass 1b --detail_errors --query_stats \
	"${FED_FSTAR_ARGS[@]}" \
	$FED_MODULES
echo "[OK] Pass 1b: F* invocation succeeded" | tee -a "$LOG" >&2

# =========================================================================
# Pass 2: All other modules
# =========================================================================
# Foundation lemmas and utilities
MODULES="\
	FStar.Base64.fst \
	jose/JoseNatLemmas.fst \
	jose/JoseU32Lemmas.fst \
	jose/Jose.Arith.Bounds.fst \
	jose/Jose.UInt32Bounds.fst \
	jose/Jose.Utf8.fst \
	jose/Jose.Utf8.Validity.fst \
	jose/Jose.Utf8.Encoding.fst \
	jose/Jose.Utf8.Lemmas.fst \
	jose/Jose.Utf8Lemmas.fst \
	jose/Jose.ListMapLemmas.fst \
	jose/Jose.BufferListLemmas.fst \
	ConstTime.fst \
	HashComputation.fst \
	common/EqHelpers.fst"
# JOSE foundation
MODULES="$MODULES \
	FStar.Json.fst \
	jose/Jose.fst \
	jose/Jose.False.fst \
	jose/Jose.BytesBlock.fst \
	jose/Jose.TlvResultSpec.fst \
	jose/Jose.TlvInterface.fst \
	jose/Jose.TlvLemmas.fst \
	jose/Jose.JsonTlvEquiv.fst"
# JOSE string and header lemmas
MODULES="$MODULES jose/Jose.StringLemmas.fst jose/Jose.HeaderKeyLemmas.fst"
# JOSE policy and metadata
MODULES="$MODULES jose/Jose.Alg_policy.fst jose/Jose.Policy.fst jose/Jose.Metadata.fst"
# JOSE headers
MODULES="$MODULES \
	jose/Jose.HeaderSpec.fst \
	jose/Jose.HeaderPolicy.fst \
	jose/Jose.HeaderMicro.fst \
	jose/Jose.HeaderParser.Assumptions.fst \
	jose/Jose.HeaderParser.Spec.fst \
	jose/Jose.HeaderParser.Runtime.fst \
	jose/Jose.HeaderParser.TLV.fst \
	jose/Jose.HeaderParser.Proofs.fst \
	jose/Jose.HeaderParser.fst \
	jose/Jose.JsonHeaderSpec.fst \
	jose/Jose.Context.fst"
# JOSE implementation (JWK, JWS, JWE, JWT)
MODULES="$MODULES \
	jose/Jose.Jwk_metadata.fst \
	jose/Jose.Jwk_structure.fst \
	jose/Jose.Jws.Verify.fst \
	jose/Jose.Jwk_thumbprint_uri.fst \
	jose/Jose.Jws_header.fst \
	jose/Jose.Jws_signature.fst \
	jose/Jose.Jws_serialization.fst \
	jose/Jose.Jwe_header.fst \
	jose/Jose.Jwe_aad.fst \
	jose/Jose.Jwe_chacha20poly1305.fst \
	jose/Jose.Jwt_claims.fst \
	jose/Jose.Jwt_validation.fst \
	jose/Jose.Hmac_verification.fst \
	jose/Jose.Rsa_signatures.fst"
# DCR and SD-JWT
MODULES="$MODULES jose/Jose.Dcr.fst jose/Jose.SdJwt.fst"
# EverParse generated parsers
MODULES="$MODULES ../generated/everparse/JoseHeader.fsti ../generated/everparse/JoseHeader.fst"
MODULES="$MODULES ../generated/everparse/DCR.fsti ../generated/everparse/DCR.fst"
MODULES="$MODULES \
	../generated/everparse/IdTokenSchema.fsti \
	../generated/everparse/IdTokenSchema.fst"
# Dpop EverParse schema renamed to DpopSchema to avoid module name conflict with dpop/Dpop.fst
MODULES="$MODULES ../generated/everparse/DpopSchema.fsti ../generated/everparse/DpopSchema.fst"
MODULES="$MODULES \
	../generated/everparse/DcrRegistration.fsti \
	../generated/everparse/DcrRegistration.fst"
MODULES="$MODULES \
	../generated/everparse/LogoutTokenSchema.fsti \
	../generated/everparse/LogoutTokenSchema.fst"
MODULES="$MODULES \
	../generated/everparse/RequestObjectSchema.fsti \
	../generated/everparse/RequestObjectSchema.fst"
# Token and Bearer
MODULES="$MODULES \
	token/Token.fst \
	token/JwtAccessToken.fst \
	token/Bearer.fst \
	token/Bearer.Policy.fst \
	token/Bearer_validation.fst"
# Shared string helpers
MODULES="$MODULES common/StringHelpers.fst"
# Resource Indicators and Protected Resource Metadata
MODULES="$MODULES resource/ResourceIndicators.fst resource/ProtectedResourceMetadata.fst"
# DPoP
MODULES="$MODULES \
	dpop/Dpop.Header.fst \
	dpop/Dpop.Claims.fst \
	dpop/Dpop.Signature.fst \
	dpop/Dpop.Iat_validation.fst \
	dpop/Dpop.Htm_validation.fst \
	dpop/Dpop.Htu_validation.fst \
	dpop/Dpop.Ath_validation.fst \
	dpop/Dpop.Token_binding.fst \
	dpop/Dpop.Replay.fst \
	dpop/Dpop.Validation.fst \
	dpop/Dpop.fst"
# PKCE
MODULES="$MODULES \
	pkce/Pkce.Challenge.fst \
	pkce/Pkce.Verifier.fst \
	pkce/Pkce.Method_selection.fst \
	pkce/Pkce.Verification.fst \
	pkce/Pkce.fst"
# PAR
MODULES="$MODULES \
	par/Authorization.fst \
	par/Client_auth.fst \
	par/ParBinding.fst \
	par/Lifetime.fst \
	par/Request_uri.fst \
	par/RequestObject.fst \
	par/Response.fst \
	par/ParApp.fst \
	par/Par_Internal.fst \
	par/Par.fsti \
	par/Par.fst \
	par/Par_Steel.fst \
	par/Par_Ticket.fst \
	par/Par_Ticket_Unit.fst"
# PKJWT, ID Token, Logout, Form Post, Introspection, and Revocation
MODULES="$MODULES \
	auth/Pkjwt.fst \
	oidc/IdToken.Spec.fst \
	oidc/IdToken.fst \
	oidc/IdToken.Low.Plan.fst \
	oidc/IdToken.Low.Runtime.fst \
	oidc/Logout.Spec.fst \
	oidc/Logout.fst \
	oidc/FormPost.fst \
	introspection/Introspection.fst \
	introspection/JwtIntrospection.fst \
	revocation/Revocation.fst"
# Crypto trust boundaries
MODULES="$MODULES \
	crypto/Crypto.fst \
	crypto/Random.fst \
	crypto/Drbg.HmacSha256.fst \
	crypto/Verified.Crypto.Bridge.fst \
	crypto/Verified.Crypto.Hmac.KeyEquiv.fsti \
	crypto/Verified.Crypto.Hmac.KeyEquiv.fst"
# AuthCode flow
MODULES="$MODULES \
	authcode/AuthCode.Types.fst \
	authcode/AuthCode.Store.fst \
	authcode/AuthCode.Flow.fst"
# Authorization snapshot, effective target, consent and reauthentication slices.
MODULES="$MODULES authcode/AuthCode.Snapshot.fst authcode/AuthCode.RedisGrant.fst"
MODULES="$MODULES authcode/AuthCode.RedisFlag.fst"
MODULES="$MODULES authcode/Authorization.ProjectionRevision.fst"
MODULES="$MODULES resource/ResourceIndicators.EffectiveTarget.fst"
MODULES="$MODULES oidc/OIDC.OfflineConsent.fst oidc/OIDC.RequestObjectTarget.fst oidc/OIDC.Reauthentication.fst"
MODULES="$MODULES oidc/OIDC.AuthorizationTransactions.fst"
# Shared finite fixtures must match their generated F* cases exactly.
python3 "$REPO_ROOT/scripts/validation/authcode_redis_fixtures.py" --check
MODULES="$MODULES ../tests/fstar/property/TestAuthCodeRedisGrant.fst"
MODULES="$MODULES ../tests/fstar/property/TestHmacEquivalentCompromise.fst"
MODULES="$MODULES ../tests/fstar/property/TestForgeryKeyProvenance.fst"
MODULES="$MODULES token/TokenExchange.TargetPolicy.fst"
MODULES="$MODULES token/TokenExchange.GrantLaws.fst token/TokenExchange.Lifetime.fst"
MODULES="$MODULES management/Configuration.Membership.fst token/TokenExchange.Integration.fst"
# Step-up
MODULES="$MODULES stepup/StepUp.fst local_auth/LocalAuth.State.fst"
# TOTP ceremony observations and fixed-width comparison contract.
MODULES="$MODULES local_auth/LocalAuth.InfoFlow.fsti local_auth/LocalAuth.InfoFlow.fst"
# WebAuthn ceremony contract over the State challenge and counter.
MODULES="$MODULES local_auth/LocalAuth.WebAuthnCeremony.fsti local_auth/LocalAuth.WebAuthnCeremony.fst"
# HashComputation model
MODULES="$MODULES HashComputation.Model.fst"
# DCR Management (Phase 8b)
MODULES="$MODULES dcr/DcrManagement.fst"
# Device Authorization (Phase 6)
MODULES="$MODULES device_authz/DeviceAuthz.fst"
# DPoP Nonce (Phase 11)
MODULES="$MODULES dpop/Dpop.Nonce.fst"
# Federation (Phase 6-8) — Jose.Federation.fst verified in Pass 1b;
# remaining federation modules here
MODULES="$MODULES \
	federation/Federation.EntityConfig.fst \
	federation/Federation.PgRepo.fst \
	federation/OpEntityConfiguration.fst \
	federation/OpSubordinateStatement.fst \
	federation/TrustMark.fst \
	federation/UpstreamRefresh.fst"
# OIDC RP (Phase 5)
MODULES="$MODULES \
	federation/OidcRp.Types.fst \
	federation/OidcRp.Transitions.fst \
	federation/OidcRp.Properties.fst \
	federation/OidcRp.BrowserBinding.fst \
	federation/OidcRp.BrowserBindingWitnesses.fst \
	federation/OidcRp.IssuerPolicy.fst"
# Management (Phase 4-5)
MODULES="$MODULES \
	management/Management.ClientLifecycle.fst \
	management/Management.Initialization.fst \
	management/Management.KeyRotation.fst \
	management/Management.PolicyProfile.fst"
# RAR
MODULES="$MODULES rar/Rar.AuthorizationDetails.fst"
# Verified Core WASM API (HACL* Low* interface + claims runtime)
MODULES="$MODULES \
	verifiedcore/api/VerifiedCore.Crypto.Hacl.fst \
	verifiedcore/api/VerifiedCore.Api.Claims.Runtime.fst"
# Low* extraction stubs (Spec is verification-only to prevent drift)
MODULES="$MODULES \
	jose/Jose.LowStar.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Helpers.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Runtime.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Types.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Utf8.fst \
	jose/LowStar/Json/Jose.LowStar.Json.ParseEntries.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Spec.fst \
	jose/LowStar/Json/Jose.LowStar.Json.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Stack.fst"

# Formal test suites
MODULES="$MODULES \
	../tests/fstar/unit/TestFormPostCsp.fst \
	../tests/fstar/property/TestFormPostEncoder.fst"

# =========================================================================
# Pass 2a: LowStar JSON modules (separate invocation to test independently)
# =========================================================================
# LowStar deps: mirror the foundation + JOSE modules from Pass 2b (all transitive deps).
LOWSTAR_DEPS="\
	FStar.Base64.fst \
	jose/JoseNatLemmas.fst \
	jose/JoseU32Lemmas.fst \
	jose/Jose.Arith.Bounds.fst \
	jose/Jose.UInt32Bounds.fst \
	jose/Jose.Utf8.fst \
	jose/Jose.Utf8.Validity.fst \
	jose/Jose.Utf8.Encoding.fst \
	jose/Jose.Utf8.Lemmas.fst \
	jose/Jose.Utf8Lemmas.fst \
	jose/Jose.ListMapLemmas.fst \
	jose/Jose.BufferListLemmas.fst \
	ConstTime.fst \
	HashComputation.fst \
	common/EqHelpers.fst"
LOWSTAR_DEPS="$LOWSTAR_DEPS \
	FStar.Json.fst \
	jose/Jose.fst \
	jose/Jose.False.fst \
	jose/Jose.BytesBlock.fst \
	jose/Jose.TlvResultSpec.fst \
	jose/Jose.TlvInterface.fst \
	jose/Jose.TlvLemmas.fst \
	jose/Jose.JsonTlvEquiv.fst"
LOWSTAR_DEPS="$LOWSTAR_DEPS jose/Jose.StringLemmas.fst jose/Jose.HeaderKeyLemmas.fst"
LOWSTAR_DEPS="$LOWSTAR_DEPS jose/Jose.Alg_policy.fst jose/Jose.Policy.fst jose/Jose.Metadata.fst"
LOWSTAR_DEPS="$LOWSTAR_DEPS \
	jose/Jose.HeaderSpec.fst \
	jose/Jose.HeaderPolicy.fst \
	jose/Jose.HeaderMicro.fst \
	jose/Jose.HeaderParser.Assumptions.fst \
	jose/Jose.HeaderParser.Spec.fst \
	jose/Jose.HeaderParser.Runtime.fst \
	jose/Jose.HeaderParser.TLV.fst \
	jose/Jose.HeaderParser.Proofs.fst \
	jose/Jose.HeaderParser.fst \
	jose/Jose.JsonHeaderSpec.fst \
	jose/Jose.Context.fst"
LOWSTAR_DEPS="$LOWSTAR_DEPS \
	jose/Jose.Jwk_metadata.fst \
	jose/Jose.Jwk_structure.fst \
	jose/Jose.Jws.Verify.fst \
	jose/Jose.Jwk_thumbprint_uri.fst \
	jose/Jose.Jws_header.fst \
	jose/Jose.Jws_signature.fst \
	jose/Jose.Jws_serialization.fst \
	jose/Jose.Jwe_header.fst \
	jose/Jose.Jwe_aad.fst \
	jose/Jose.Jwe_chacha20poly1305.fst \
	jose/Jose.Jwt_claims.fst \
	jose/Jose.Jwt_validation.fst \
	jose/Jose.Hmac_verification.fst \
	jose/Jose.Rsa_signatures.fst"
LOWSTAR_DEPS="$LOWSTAR_DEPS jose/Jose.Dcr.fst jose/Jose.SdJwt.fst"
LOWSTAR_DEPS="$LOWSTAR_DEPS \
	../generated/everparse/JoseHeader.fsti \
	../generated/everparse/JoseHeader.fst \
	../generated/everparse/DCR.fsti \
	../generated/everparse/DCR.fst \
	../generated/everparse/IdTokenSchema.fsti \
	../generated/everparse/IdTokenSchema.fst \
	../generated/everparse/DpopSchema.fsti \
	../generated/everparse/DpopSchema.fst \
	../generated/everparse/DcrRegistration.fsti \
	../generated/everparse/DcrRegistration.fst \
	../generated/everparse/LogoutTokenSchema.fsti \
	../generated/everparse/LogoutTokenSchema.fst \
	../generated/everparse/RequestObjectSchema.fsti \
	../generated/everparse/RequestObjectSchema.fst"
LOWSTAR_DEPS="$LOWSTAR_DEPS common/StringHelpers.fst"
LOWSTAR_MODULES_SPEC="\
	jose/Jose.LowStar.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Helpers.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Runtime.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Types.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Utf8.fst \
	jose/LowStar/Json/Jose.LowStar.Json.ParseEntries.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Spec.fst"
LOWSTAR_MODULES_JSON="\
	jose/LowStar/Json/Jose.LowStar.Json.fst \
	jose/LowStar/Json/Jose.LowStar.Json.Stack.fst"

verify_lowstar_passes() {
	# Pass 2a-1: Verify LowStar JSON Spec and dependencies (separate invocation to
	# avoid Z3 context pollution from Spec.fst's quantifier-heavy list predicates
	# breaking the simple subtype obligations in Jose.LowStar.Json.fst).
	lowstar_spec_count=$(echo "$LOWSTAR_DEPS $LOWSTAR_MODULES_SPEC" | wc -w)
	echo \
		"=> Pass 2a-1: Verifying LowStar JSON Spec modules ($lowstar_spec_count files)" |
		tee -a "$LOG" >&2
	# shellcheck disable=SC2086
	run_pass 2a-1 --detail_errors --query_stats \
		"${FSTAR_ARGS[@]}" \
		$LOWSTAR_DEPS \
		$LOWSTAR_MODULES_SPEC
	echo "[OK] Pass 2a-1: F* invocation succeeded" | tee -a "$LOG" >&2

	# Pass 2a-2: Verify Jose.LowStar.Json.fst and Stack separately.
	# Spec.fst is listed as a dependency (checked but not reverified).
	lowstar_json_count=$(echo "$LOWSTAR_DEPS $LOWSTAR_MODULES_SPEC $LOWSTAR_MODULES_JSON" | wc -w)
	echo \
		"=> Pass 2a-2: Verifying LowStar JSON main modules ($lowstar_json_count files)" |
		tee -a "$LOG" >&2
	# shellcheck disable=SC2086
	run_pass 2a-2 --detail_errors --query_stats \
		"${FSTAR_ARGS[@]}" \
		$LOWSTAR_DEPS \
		$LOWSTAR_MODULES_SPEC \
		$LOWSTAR_MODULES_JSON
	echo "[OK] Pass 2a-2: F* invocation succeeded" | tee -a "$LOG" >&2
}

verify_remaining_pass() {
	# Pass 2b: All other modules
	# =========================================================================
	count=$(echo "$MODULES" | wc -w)
	echo "=> Pass 2b: Verifying remaining F* modules ($count files)" | tee -a "$LOG" >&2
	# shellcheck disable=SC2086 # intentional word-splitting for multi-arg strings
	run_pass 2b --detail_errors --query_stats "${FSTAR_ARGS[@]}" $MODULES
	echo "[OK] Pass 2b: F* invocation succeeded" | tee -a "$LOG" >&2
}

if [[ ${1:-} == --parallel-build ]]; then
	# The Nix builder owns this disposable source copy. Both provers must resolve
	# identical paths. --use_hints only reads the shared hints.
	chmod -R a-w "$FSTAR_DIR" "$REPO_ROOT/generated" "$REPO_ROOT/tests/fstar"
	worker_tmp=$(mktemp -d)
	for lane in 2a 2b; do
		mkdir "$worker_tmp/$lane"
		: >"$worker_tmp/$lane/verify.log"
		: >"$worker_tmp/$lane/console.log"
	done
	pids=()
	finish_workers() {
		local pid lane
		for pid in "${pids[@]}"; do
			kill -KILL -- "-$pid" 2>/dev/null || true
			wait "$pid" 2>/dev/null || true
		done
		# Failed Nix builds have no output store path. Replay complete or
		# partial worker diagnostics to the build log on cancellation as well.
		for lane in 2a 2b; do
			cat "$worker_tmp/$lane/console.log" >&2
			cat "$worker_tmp/$lane/verify.log" >>"$LOG"
		done
		rm -rf -- "$worker_tmp"
	}
	trap 'trap "" INT TERM; finish_workers' EXIT
	# A signal may arrive between starting a job and saving $!. Defer exit
	# until every launched process group is visible to the cleanup trap.
	cancel_status=0
	trap 'cancel_status=130' INT
	trap 'cancel_status=143' TERM
	# Give each worker a process group so cancellation also stops its solver.
	set -m
	for lane in 2a 2b; do
		(
			set +m
			export TMPDIR="$worker_tmp/$lane"
			LOG="$worker_tmp/$lane/verify.log"
			if [[ $lane == 2a ]]; then
				verify_lowstar_passes
			else
				verify_remaining_pass
			fi
		) >"$worker_tmp/$lane/console.log" 2>&1 &
		pids+=("$!")
		((cancel_status == 0)) || exit "$cancel_status"
	done
	set +m
	trap 'exit 130' INT
	trap 'exit 143' TERM
	((cancel_status == 0)) || exit "$cancel_status"

	# Collect whichever lane exits first. A killed shell cannot clean up
	# its own group. Preserve the peer's diagnostics and lane-order status.
	statuses=(0 0)
	while ((${#pids[@]})); do
		status=0
		wait -n -p completed "${pids[@]}" || status=$?
		if [[ -z ${completed:-} ]]; then
			echo "Could not identify a completed F* worker" >&2
			exit 1
		fi
		for index in "${!pids[@]}"; do
			[[ ${pids[index]} == "$completed" ]] || continue
			if ((status != 0)); then
				kill -KILL -- "-$completed" 2>/dev/null || true
			fi
			statuses[index]=$status
			unset 'pids[index]'
			break
		done
	done
	worker_status=${statuses[0]}
	if ((worker_status == 0)); then worker_status=${statuses[1]}; fi
	finish_workers
	trap - EXIT INT TERM
	((worker_status == 0)) || exit "$worker_status"
else
	verify_lowstar_passes
	verify_remaining_pass
fi

echo "[OK] All five required F* invocations succeeded" | tee -a "$LOG" >&2

# Exit status alone does not show that every requested implementation and
# interface produced exactly one result under the pinned output contract.
echo "=> Admitting per-module results for passes 1 1b 2a-1 2a-2 2b" | tee -a "$LOG" >&2
if ! python3 "$REPO_ROOT/scripts/validation/admit_fstar_modules.py" \
	--out-dir "$OUT_DIR" --passes 1 1b 2a-1 2a-2 2b --source-root "$FSTAR_DIR"; then
	echo "[FAIL] Per-module admission rejected the F* evidence" | tee -a "$LOG" >&2
	exit 1
fi
echo "[OK] Every requested F* module was admitted" | tee -a "$LOG" >&2

# Effective-assumption graph: reconstruct from the records above, then re-check the
# stored graph against the same fixed inputs and the register. Consistency here is a
# formal property of the evidence; qualification is reported separately and is
# expected to be incomplete until every premise carries an accepted review.
echo "=> Building the effective-assumption graph" | tee -a "$LOG" >&2
if ! python3 "$REPO_ROOT/scripts/validation/assumption_graph.py" build \
	--evidence "$OUT_DIR" --source-root "$REPO_ROOT" \
	--out "$OUT_DIR/assumption-graph.json"; then
	echo "[FAIL] Effective-assumption graph could not be reconstructed" | tee -a "$LOG" >&2
	exit 1
fi
if ! python3 "$REPO_ROOT/scripts/validation/assumption_graph.py" check \
	--evidence "$OUT_DIR" --source-root "$REPO_ROOT" \
	--graph "$OUT_DIR/assumption-graph.json"; then
	echo "[FAIL] Effective-assumption graph is inconsistent with its inputs or the register" |
		tee -a "$LOG" >&2
	exit 1
fi
echo "[OK] Effective-assumption graph is consistent (not a qualification)" | tee -a "$LOG" >&2
qualify_status=0
python3 "$REPO_ROOT/scripts/validation/assumption_graph.py" qualify \
	--evidence "$OUT_DIR" --source-root "$REPO_ROOT" \
	--graph "$OUT_DIR/assumption-graph.json" >"$OUT_DIR/assumption-graph.qualify.log" ||
	qualify_status=$?
grep '^ASSUMPTION-GRAPH ' "$OUT_DIR/assumption-graph.qualify.log" |
	sed 's/^ASSUMPTION-GRAPH //' >"$OUT_DIR/assumption-graph.qualify.json"
case "$qualify_status" in
0) echo "[OK] Effective-assumption graph qualified" | tee -a "$LOG" >&2 ;;
2) echo "[INFO] Effective-assumption graph qualification incomplete (see assumption-graph.qualify.json)" |
	tee -a "$LOG" >&2 ;;
*)
	echo "[FAIL] Effective-assumption graph qualification failed with status $qualify_status" |
		tee -a "$LOG" >&2
	exit 1
	;;
esac
