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
        if [[ "$DRAIN_CASE" == initial_inspection_failed || -f "$DRAIN_FIXTURE/drained" ]]; then
            exit 1
        fi
        echo 'true|original-start'
        ;;
    container:ls)
        # Docker cannot confirm the container is absent.
        exit 1
        ;;
    exec:openswap-makerd)
        case "$3" in
            sed) echo '6203' ;;
            maker-cli)
                [[ "$*" == 'exec openswap-makerd maker-cli -p 127.0.0.1:6203 stop' ]]
                case "$DRAIN_CASE" in
                    post_drain_inspection_failed)
                        touch "$DRAIN_FIXTURE/drained"
                        echo 'drain accepted'
                        ;;
                    unconfirmed_request)
                        echo 'Error: IO(ConnectionReset)' >&2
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
    local scenario="$1" expected_status="$2" expected_inspects="$3" expected_down="$4"
    local status=0 actual_inspects actual_down=0
    : > "$fixture_dir/calls"
    rm -f "$fixture_dir/drained"

    PATH="$fixture_dir:$PATH" DRAIN_FIXTURE="$fixture_dir" DRAIN_CASE="$scenario" \
        bash "$fixture_dir/docker-setup" stop > "$fixture_dir/output" 2>&1 || status=$?

    actual_inspects="$(grep -c '^container inspect ' "$fixture_dir/calls" || true)"
    if grep -q '^compose down ' "$fixture_dir/calls"; then
        actual_down=1
    fi

    if [[ "$status" != "$expected_status" || "$actual_inspects" != "$expected_inspects" ||
          "$actual_down" != "$expected_down" ]]; then
        printf 'FAIL %s (status=%s, inspections=%s, compose down=%s)\n' \
            "$scenario" "$status" "$actual_inspects" "$actual_down" >&2
        cat "$fixture_dir/output" "$fixture_dir/calls" >&2
        return 1
    fi
    printf 'PASS %s\n' "$scenario"
}

check_stop initial_inspection_failed 1 5 0
check_stop post_drain_inspection_failed 1 6 0
check_stop unconfirmed_request 1 1 0
check_stop rejected_request 0 1 1
