#!/usr/bin/env bash
# Exercise the public docker-setup stop command without a Docker daemon.
set -euo pipefail

repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
fixture_dir="$(mktemp -d)"
trap 'rm -rf "$fixture_dir"' EXIT
cp "$repo_dir/docker-setup" "$fixture_dir/docker-setup"

cat > "$fixture_dir/docker" <<'DOCKER'
#!/usr/bin/env bash
set -euo pipefail

printf '%s %s %s\n' "$1" "$2" "${3:-}" >> "$DRAIN_FIXTURE/calls"
case "$1:$2" in
    container:inspect)
        case "$DRAIN_CASE" in
            initial_inspection_failed|absent) exit 1 ;;
            stopped) echo 'false|original-start'; exit 0 ;;
        esac
        if [[ -f "$DRAIN_FIXTURE/drained" ]]; then
            case "$DRAIN_CASE" in
                post_drain_inspection_failed) exit 1 ;;
                accepted_exit) echo 'false|original-start'; exit 0 ;;
                accepted_restart) echo 'true|new-start'; exit 0 ;;
            esac
        fi
        echo 'true|original-start'
        ;;
    container:ls)
        # A successful empty listing proves the container is absent.
        [[ "$DRAIN_CASE" == absent ]]
        ;;
    exec:openswap-makerd)
        case "$3" in
            sed)
                case "$DRAIN_CASE" in
                    lookup_failed) exit 1 ;;
                    lookup_empty) exit 0 ;;
                    lookup_invalid) echo '65536' ;;
                    *) echo '6203' ;;
                esac
                ;;
            maker-cli)
                [[ "$*" == 'exec openswap-makerd maker-cli -p 127.0.0.1:6203 stop' ]]
                case "$DRAIN_CASE" in
                    post_drain_inspection_failed|accepted_exit|accepted_restart)
                        touch "$DRAIN_FIXTURE/drained"
                        echo 'drain accepted'
                        ;;
                    unconfirmed_request)
                        echo 'Error: IO(ConnectionReset)' >&2
                        exit 1
                        ;;
                    auth_failed)
                        echo 'unauthorized' >&2
                        echo 'Error: General("makerd rejected the request")' >&2
                        exit 1
                        ;;
                    rejected_request)
                        echo 'unknown request: StopAfterSwaps' >&2
                        echo 'Error: General("makerd rejected the request")' >&2
                        exit 1
                        ;;
                    *) exit 97 ;;
                esac
                ;;
            *) exit 97 ;;
        esac
        ;;
    compose:down) ;;
    *) exit 97 ;;
esac
DOCKER

printf '#!/usr/bin/env bash\nexit 0\n' > "$fixture_dir/sleep"
chmod +x "$fixture_dir/docker" "$fixture_dir/sleep"

check_stop() {
    local scenario="$1" expected_status="$2" expected_inspects="$3" expected_stops="$4" expected_down="$5"
    shift 5
    local status=0 actual_inspects actual_stops actual_down=0
    : > "$fixture_dir/calls"
    rm -f "$fixture_dir/drained"

    PATH="$fixture_dir:$PATH" DRAIN_FIXTURE="$fixture_dir" DRAIN_CASE="$scenario" \
        bash "$fixture_dir/docker-setup" stop "$@" > "$fixture_dir/output" 2>&1 || status=$?

    actual_inspects="$(grep -c '^container inspect ' "$fixture_dir/calls" || true)"
    actual_stops="$(grep -c '^exec openswap-makerd maker-cli$' "$fixture_dir/calls" || true)"
    if grep -q '^compose down ' "$fixture_dir/calls"; then
        actual_down=1
    fi

    if [[ "$status" != "$expected_status" || "$actual_inspects" != "$expected_inspects" ||
          "$actual_stops" != "$expected_stops" || "$actual_down" != "$expected_down" ]]; then
        printf 'FAIL %s (status=%s, inspections=%s, stop requests=%s, compose down=%s)\n' \
            "$scenario" "$status" "$actual_inspects" "$actual_stops" "$actual_down" >&2
        cat "$fixture_dir/output" "$fixture_dir/calls" >&2
        return 1
    fi
    if [[ "$scenario" == accepted_* ]] && ! grep -Fq 'makerd has exited.' "$fixture_dir/output"; then
        cat "$fixture_dir/output" >&2
        return 1
    fi
    printf 'PASS %s\n' "$scenario"
}

check_stop initial_inspection_failed 1 5 0 0
check_stop post_drain_inspection_failed 1 6 1 0
check_stop unconfirmed_request 1 1 1 0
check_stop rejected_request 0 1 1 1
check_stop auth_failed 1 1 1 0
check_stop lookup_failed 1 1 0 0
check_stop lookup_empty 1 1 0 0
check_stop lookup_invalid 1 1 0 0
check_stop accepted_exit 0 2 1 1
check_stop accepted_restart 0 2 1 1
check_stop absent 0 1 0 1
check_stop stopped 0 1 0 1
check_stop immediate 0 0 0 1 --now
