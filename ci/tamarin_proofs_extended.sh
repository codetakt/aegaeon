#!/usr/bin/env bash
# Extended Tamarin models kept outside the blocking CI baseline.
# These models provide additional assurance but are not referenced by the
# current compliance-matrix claim set.

PROOFS_EXTENDED=(
	# --- federation trust-anchor lifecycle model ---
	# Note: stepup/stepup_acr_enforcement.spthy was promoted to ci/tamarin_proofs.sh
	# under Issue #579 with 4 reachability witnesses and 11 security lemmas.
	"federation/trust_anchor_rotation.spthy:"
	"anchor_continuity,no_trust_gap_during_rotation,revoked_anchor_no_trust,"
	"new_anchor_requires_admin,anchor_key_authenticity,no_stale_anchor_cache,"
	"rollback_prevention"
)
