#!/usr/bin/env bash
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
COMPOSE_FILE="${DEV_COMPOSE_FILE:-$ROOT/tests/docker/docker-compose.yml}"
POSTGRES_PORT="${AEGAEON_POSTGRES_PORT:-5432}"
DEFAULT_AEGAEON_DATABASE_URL="postgres://aegaeon:aegaeon@localhost:${POSTGRES_PORT}/aegaeon?sslmode=disable"
AEGAEON_DATABASE_URL="${AEGAEON_DATABASE_URL:-$DEFAULT_AEGAEON_DATABASE_URL}"
AEGAEON_TEST_REDIS_URL="${AEGAEON_TEST_REDIS_URL:-redis://localhost:6379/0}"
SCOPE="${1:-${AEGAEON_SERVER_CONTAINER_TEST_SCOPE:-all}}"

# These fixtures have their own required isolated-supplier runners in CI. They must not
# run in a broad ignored sweep against the host's network or Compose services.
# LTI browser/CSP has its own required Nix check and Chromium transport fixture.
# Capture first so a malformed contract cannot disappear in process substitution.
SKIP_ARGUMENTS=$(python3 "$ROOT/scripts/validation/database_execution.py" skips)
mapfile -t NAMESPACE_TEST_SKIPS <<<"$SKIP_ARGUMENTS"

usage() {
	cat <<'USAGE'
usage: run_server_container_integration.sh [all|redis|postgres|mixed|mixed-other|mixed-organizations|--no-run]

Runs ignored aegaeon-server Redis/Postgres integration tests against the
repository Docker Compose services. The positional scope overrides
AEGAEON_SERVER_CONTAINER_TEST_SCOPE when both are set.
Tests marked shared_redis_ require both services and run in all or mixed scope.
The two mixed subgroups can run independently on separate service instances.
Use --no-run to compile the two test executables without starting services.
USAGE
}

if [[ $# -gt 1 || $SCOPE == "-h" || $SCOPE == "--help" ]]; then
	usage
	if [[ $# -gt 1 ]]; then
		exit 2
	fi
	exit 0
fi

export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CC_x86_64_unknown_linux_gnu="${CC_x86_64_unknown_linux_gnu:-clang}"
export CXX_x86_64_unknown_linux_gnu="${CXX_x86_64_unknown_linux_gnu:-clang++}"

# The mixed database lane drives the native TOTP forms in a real browser.
if [[ $(uname -s) == Linux && -z ${AEGAEON_CHROMIUM:-} ]]; then
	case "$SCOPE" in
	all | mixed | mixed-other)
		AEGAEON_CHROMIUM=$(command -v chromium) || {
			echo "Chromium is required for the mixed browser tests" >&2
			exit 1
		}
		export AEGAEON_CHROMIUM
		;;
	esac
fi

if [[ ${1:-} == "--no-run" ]]; then
	exec cargo test -p aegaeon-server --lib --test dcr_database_test --no-run
fi

case "$SCOPE" in
all | redis | postgres | mixed | mixed-other | mixed-organizations) ;;
pg)
	SCOPE="postgres"
	;;
*)
	echo "unknown server container integration scope: $SCOPE" >&2
	echo "expected all, redis, postgres, mixed, mixed-other, or mixed-organizations" >&2
	exit 2
	;;
esac

export AEGAEON_DATABASE_URL
export DATABASE_URL="${AEGAEON_DATABASE_URL}"
export AEGAEON_TEST_REDIS_URL
# Owned loopback notification receivers are part of the ignored acceptance suite.
export AEGAEON_BACKCHANNEL_LOGOUT_ALLOW_HTTP_LOOPBACK_FOR_TESTS=true
# Synthetic fixture key matches the owned upstream acceptance fixture.
export AEGAEON_KEY_ENCRYPTION_KEY="V1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1c"

compose() {
	if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
		docker compose -f "$COMPOSE_FILE" "$@"
	elif command -v docker-compose >/dev/null 2>&1; then
		docker-compose -f "$COMPOSE_FILE" "$@"
	else
		echo "docker compose is required for server container integration tests" >&2
		exit 1
	fi
}

wait_for_postgres() {
	for _ in $(seq 1 60); do
		if compose exec -T postgres pg_isready -h 127.0.0.1 -U aegaeon -d aegaeon >/dev/null 2>&1; then
			return 0
		fi
		sleep 1
	done
	compose logs postgres >&2 || true
	echo "postgres did not become ready" >&2
	exit 1
}

wait_for_redis() {
	for _ in $(seq 1 60); do
		if compose exec -T redis redis-cli ping 2>/dev/null | grep -q '^PONG$'; then
			return 0
		fi
		sleep 1
	done
	compose logs redis >&2 || true
	echo "redis did not become ready" >&2
	exit 1
}

with_test_redis() {
	# All actual adapters share the dedicated fixture Redis endpoint.
	env \
		AEGAEON_AUTH_CODE_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_AUTH_SESSION_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_CLIENT_ASSERTION_REPLAY_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_DEVICE_CODE_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_DEVICE_CSRF_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_DEVICE_RATE_LIMIT_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_DPOP_NONCE_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_DPOP_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_JWKS_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_LOCAL_AUTH_CSRF_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_LOCAL_LOGIN_RATE_LIMIT_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_MANAGEMENT_LOGIN_RATE_LIMIT_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_MANAGEMENT_SESSION_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_OIDC_LOGOUT_SESSION_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_PAR_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_REQUEST_OBJECT_JTI_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_STEPUP_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_TOKEN_STORE_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_UPSTREAM_AUTH_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		AEGAEON_UPSTREAM_LOGOUT_RELAY_REDIS_URL="$AEGAEON_TEST_REDIS_URL" \
		"$@"
}

run_redis_tests() {
	echo "running Redis-backed aegaeon-server ignored tests"
	with_test_redis bash scripts/validation/run_required_cargo_test.sh -p aegaeon-server redis_ --lib -- --ignored --test-threads=1 --skip shared_redis_ "${NAMESPACE_TEST_SKIPS[@]}"
}

run_mixed_selection() {
	local filter="$1"
	shift
	with_test_redis bash scripts/validation/run_required_cargo_test.sh -p aegaeon-server "$filter" --lib -- --ignored --test-threads=1 "$@" "${NAMESPACE_TEST_SKIPS[@]}"
}

run_mixed_tests() {
	case "$SCOPE" in
	mixed-organizations) run_mixed_selection shared_redis_organizations_ ;;
	mixed-other) run_mixed_selection shared_redis_ --skip shared_redis_organizations_ ;;
	*)
		if [[ -n ${AEGAEON_DATABASE_EXECUTION_PLAN:-} ]]; then
			run_mixed_selection shared_redis_ --skip shared_redis_organizations_
			run_mixed_selection shared_redis_organizations_
		else
			run_mixed_selection shared_redis_
		fi
		;;
	esac
}

confirm_recorded_process_cleanup() {
	if [[ -n ${AEGAEON_DATABASE_EXECUTION_PLAN:-} || -n ${AEGAEON_DATABASE_EXECUTION_RESULTS:-} ]]; then
		# This shell is still running: absent receipts cannot yet prove that a
		# nested owner never started. The outer lane can make that determination
		# after confirming this entire command group has stopped.
		python3 scripts/validation/database_execution.py confirm-cleanup --lane "$SCOPE" --require-all
	fi
}

cleanup_subject_database_fixture() {
	local test_status=$?
	trap - EXIT
	if ! confirm_recorded_process_cleanup; then
		echo "retaining subject database fixture until nested cleanup is confirmed: $SUBJECT_FIXTURE_DIRECTORY" >&2
		if [[ $test_status == 0 ]]; then test_status=1; fi
		exit "$test_status"
	fi
	if ! python3 scripts/tests/subject_ownership_fixture.py cleanup "$SUBJECT_FIXTURE_DIRECTORY"; then
		echo "owned subject database fixture cleanup failed: $SUBJECT_FIXTURE_DIRECTORY" >&2
		if [[ $test_status == 0 ]]; then test_status=1; fi
	fi
	exit "$test_status"
}

prepare_subject_database_fixture() {
	export AEGAEON_TEST_ADMIN_DATABASE_URL="${AEGAEON_TEST_ADMIN_DATABASE_URL:-$AEGAEON_DATABASE_URL}"
	SUBJECT_FIXTURE_DIRECTORY=$(mktemp -d "${TMPDIR:-/tmp}/aegaeon-subject-fixture.XXXXXXXX")
	chmod 700 "$SUBJECT_FIXTURE_DIRECTORY"
	trap cleanup_subject_database_fixture EXIT
	python3 scripts/tests/subject_ownership_fixture.py "${1:-prepare}" "$SUBJECT_FIXTURE_DIRECTORY"
	# The generated file is private and contains only shell-quoted fixture URLs.
	# shellcheck disable=SC1091
	source "$SUBJECT_FIXTURE_DIRECTORY/runtime-env.sh"
}

run_postgres_tests() {
	if [[ -n ${AEGAEON_DATABASE_EXECUTION_PLAN:-} ]]; then
		python3 scripts/validation/database_execution.py run --name fixture-guards
	else
		bash scripts/tests/database_fixture_guards.sh
	fi
	echo "applying database migrations"
	prepare_subject_database_fixture

	# Run the full ignored sweep (minus Redis-backed tests) instead of a
	# name-prefix filter: prefix filtering silently skipped DB-gated tests
	# that were not named pg_* (e.g. the dcr_configuration_* RFC 7592 tests).
	echo "running Postgres-backed aegaeon-server ignored lib tests"
	with_test_redis bash scripts/validation/run_required_cargo_test.sh -p aegaeon-server --lib -- --ignored --test-threads=1 --skip redis_ --skip pre_migration_ "${NAMESPACE_TEST_SKIPS[@]}"

	echo "running Postgres-backed dynamic client registration integration test"
	with_test_redis bash scripts/validation/run_required_cargo_test.sh -p aegaeon-server --test dcr_database_test -- --ignored --test-threads=1
}

compose_services_for_scope() {
	case "$SCOPE" in
	all | postgres | mixed | mixed-other | mixed-organizations)
		printf '%s\n' postgres redis
		;;
	redis)
		printf '%s\n' redis
		;;
	*)
		echo "invalid normalized server container integration scope: $SCOPE" >&2
		return 2
		;;
	esac
}

cd "$ROOT"

mapfile -t COMPOSE_SERVICES < <(compose_services_for_scope)

if [[ ${AEGAEON_SERVER_CONTAINER_SKIP_UP:-0} != "1" ]]; then
	compose up -d "${COMPOSE_SERVICES[@]}"
fi

case "$SCOPE" in
all | postgres | mixed | mixed-other | mixed-organizations)
	wait_for_postgres
	wait_for_redis
	;;
redis)
	wait_for_redis
	;;
esac

if [[ $SCOPE != "redis" ]]; then
	python3 scripts/tests/check_postgresql_version.py || {
		probe_status=$?
		if [[ ${AEGAEON_SERVER_CONTAINER_DOWN:-0} == "1" ]]; then
			compose down || echo "Compose teardown failed after PostgreSQL version refusal" >&2
		fi
		exit "$probe_status"
	}
fi

case "$SCOPE" in
all)
	run_redis_tests
	run_postgres_tests
	run_mixed_tests
	;;
redis)
	run_redis_tests
	;;
postgres)
	run_postgres_tests
	;;
mixed | mixed-other | mixed-organizations)
	prepare_subject_database_fixture prepare-runtime
	run_mixed_tests
	;;
esac

if [[ -n ${SUBJECT_FIXTURE_DIRECTORY:-} ]]; then
	confirm_recorded_process_cleanup
	python3 scripts/tests/subject_ownership_fixture.py cleanup "$SUBJECT_FIXTURE_DIRECTORY"
	trap - EXIT
fi

if [[ ${AEGAEON_SERVER_CONTAINER_DOWN:-0} == "1" ]]; then
	confirm_recorded_process_cleanup
	compose down
fi
