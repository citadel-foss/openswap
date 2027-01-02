#!/usr/bin/env bash
# Exercise the public docker-setup lifecycle commands without a Docker daemon.
set -euo pipefail

repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
fixture_dir="$(mktemp -d)"
trap 'rm -rf "$fixture_dir"' EXIT
cp "$repo_dir/docker-setup" "$fixture_dir/docker-setup"

cat > "$fixture_dir/.docker-config" <<'CONFIG'
BITCOIN_DATADIR="$DRAIN_FIXTURE/bitcoin"
USE_EXTERNAL_BITCOIND=true
if [[ "$DRAIN_CASE" == ibd_* ]]; then USE_EXTERNAL_BITCOIND=false; fi
USE_EXTERNAL_TOR=true
export DRAIN_SCRIPT_PID=$$
case "$DRAIN_CASE" in
    deadline|deadline_unknown|delayed_restart_expired) trap 'SECONDS=$((SECONDS + 3900))' USR1 ;;
    delayed_restart_lookup_timeout) trap 'SECONDS=$((SECONDS + 3897))' USR1 ;;
    delayed_restart_after_lookup|delayed_restart_budget) trap 'SECONDS=$((SECONDS + 3880))' USR1 ;;
    delayed_restart*) trap 'SECONDS=$((SECONDS + 20))' USR1 ;;
esac
CONFIG
printf '%s\n' 'fixture-passphrase' > "$fixture_dir/.docker-wallet-passphrase"

cat > "$fixture_dir/docker" <<'DOCKER'
#!/usr/bin/env bash
set -euo pipefail

# Return a successful Docker answer eventually. Disconnect sleep's streams
# so they cannot keep a killed mock command's output pipe open.
stall() {
    /bin/sleep 2 </dev/null >/dev/null 2>&1 9<&-
}

printf '%s\n' "$*" >> "$DRAIN_FIXTURE/calls"
case "$1:${2:-}" in
    info:) ;;
    inspect:-f)
        if [[ "$DRAIN_CASE" == policy_failed ]]; then exit 1; fi
        if [[ "$3" == '{{.State.Running}}' ]]; then
            case "$DRAIN_CASE" in
                restore_inspect)
                    if [[ ! -f "$DRAIN_FIXTURE/retried" ]]; then
                        touch "$DRAIN_FIXTURE/retried"
                        exit 1
                    fi
                    echo false ;;
                replacement_state_failed|replacement_state_timeout)
                    if [[ "$4" == openswap-makerd ]]; then
                        if [[ "$DRAIN_CASE" == replacement_state_timeout ]]; then stall; fi
                        exit 1
                    fi
                    echo true ;;
                restore_start|seed_cancel_drain|down_failed|replacement_exited) echo false ;;
                *) echo true ;;
            esac
        else
            echo 'maker-container-id|unless-stopped'
        fi
        ;;
    update:--restart=no)
        if [[ "$DRAIN_CASE" == disable_failed ]]; then exit 1; fi ;;
    update:--restart=unless-stopped)
        case "$DRAIN_CASE" in
            restore_timeout) stall ;;
            restore_update)
                if [[ ! -f "$DRAIN_FIXTURE/retried" ]]; then
                    touch "$DRAIN_FIXTURE/retried"
                    exit 1
                fi ;;
        esac ;;
    start:maker-container-id)
        if [[ "$DRAIN_CASE" == restore_start && ! -f "$DRAIN_FIXTURE/retried" ]]; then
            touch "$DRAIN_FIXTURE/retried"
            exit 1
        fi ;;


    container:inspect)
        if [[ "$4" == '{{.Id}}' ]]; then
            [[ "$5" == maker-container ]] || exit 1
            if [[ "$DRAIN_CASE" == short_collision ]]; then echo maker-container-other; else echo maker-container-id; fi
            exit 0
        fi
        case "$DRAIN_CASE" in
            initial_inspection_failed|absent|listing_timeout) exit 1 ;;
            initial_inspection_timeout) stall; echo 'false|original-start'; exit 0 ;;
            stopped) echo 'false|original-start'; exit 0 ;;
            transient) [[ -f "$DRAIN_FIXTURE/listed" ]] || exit 1 ;;
        esac
        if [[ -f "$DRAIN_FIXTURE/drained" ]]; then
            polls=0
            if [[ -f "$DRAIN_FIXTURE/polls" ]]; then
                read -r polls < "$DRAIN_FIXTURE/polls"
            fi
            polls=$((polls + 1))
            printf '%s\n' "$polls" > "$DRAIN_FIXTURE/polls"
            case "$DRAIN_CASE" in
                post_drain_inspection_failed) exit 1 ;;
                post_drain_inspection_timeout) stall; echo 'false|original-start'; exit 0 ;;
                accepted_exit|changed_tor|short_id|survived_down|down_failed|seed_graceful|seed_restarting|lookup_timeout|stop_timeout) echo 'false|original-start'; exit 0 ;;
                accepted_restart|replacement_exited|replacement_state_*)
                    if [[ "$polls" == 1 ]]; then
                        touch "$DRAIN_FIXTURE/replacement"
                        rm "$DRAIN_FIXTURE/config.toml"
                        echo 'true|new-start'
                    else
                        [[ "$DRAIN_CASE" == replacement_exited || -f "$DRAIN_FIXTURE/replacement-drained" ]] || exit 97
                        echo 'false|new-start'
                    fi
                    exit 0
                    ;;
                delayed_restart*)
                    case "$polls" in
                        1)
                            if [[ "$DRAIN_CASE" != delayed_restart_expired ]]; then kill -USR1 "$DRAIN_SCRIPT_PID"; fi
                            exit 1
                            ;;
                        2|3|4) exit 1 ;;
                        5)
                            if [[ "$DRAIN_CASE" == delayed_restart_expired ]]; then kill -USR1 "$DRAIN_SCRIPT_PID"; fi
                            printf 'rpc_port = 6303\n' > "$DRAIN_FIXTURE/config.toml"
                            touch "$DRAIN_FIXTURE/replacement"
                            echo 'true|new-start'
                            exit 0
                            ;;
                        *)
                            [[ -f "$DRAIN_FIXTURE/replacement-drained" ]] || exit 97
                            echo 'false|new-start'
                            exit 0
                            ;;
                    esac
                    ;;
                deadline_unknown) kill -USR1 "$DRAIN_SCRIPT_PID"; exit 1 ;;
                deadline)
                    # All 65 minutes elapse inside an inspect, before any sleep.
                    if [[ "$polls" == 1 ]]; then
                        kill -USR1 "$DRAIN_SCRIPT_PID"
                    else
                        echo 'false|original-start'
                        exit 0
                    fi
                    ;;
                transient)
                    case "$polls" in
                        5) ;;  # One success resets the consecutive failure count.
                        10) echo 'false|original-start'; exit 0 ;;
                        *) exit 1 ;;
                    esac
                    ;;
                seed_cancel_drain)
                    kill -INT "$DRAIN_SCRIPT_PID"
                    echo 'false|original-start'
                    exit 0
                    ;;
            esac
        fi
        echo 'true|original-start'
        ;;
    container:ls)
        if [[ "$*" == *'id=maker-container-id'* ]]; then
            if [[ "$DRAIN_CASE" == survived_down ]]; then echo maker-container-id; fi
            exit 0
        fi
        case "$DRAIN_CASE" in
            absent) ;;
            initial_inspection_timeout) echo 'maker-container-id' ;;
            listing_timeout) stall ;;
            transient) touch "$DRAIN_FIXTURE/listed"; echo 'maker-container-id' ;;
            *) exit 1 ;;
        esac
        ;;
    exec:openswap-makerd)
        case "$3" in
            sed)
                [[ "$#" == 6 && "$6" == /home/openswap/.openswap/maker/config.toml ]]
                if [[ "$DRAIN_CASE" == lookup_timeout ]]; then stall; fi
                if [[ -f "$DRAIN_FIXTURE/replacement" ]]; then
                    case "$DRAIN_CASE" in
                        replacement_exited|replacement_state_*) exit 1 ;;
                        accepted_restart)
                            if [[ ! -f "$DRAIN_FIXTURE/config.toml" ]]; then
                                echo 'rpc_port = 6303' > "$DRAIN_FIXTURE/config.toml"
                                exit 1
                            fi
                            ;;
                        delayed_restart_lookup_timeout) kill -USR1 "$DRAIN_SCRIPT_PID"; stall ;;
                        delayed_restart_after_lookup) kill -USR1 "$DRAIN_SCRIPT_PID" ;;
                    esac
                fi
                sed "$4" "$5" "$DRAIN_FIXTURE/config.toml"
                ;;
            maker-cli)
                if [[ -f "$DRAIN_FIXTURE/replacement" ]]; then
                    if [[ "$*" == 'exec openswap-makerd maker-cli -p 127.0.0.1:6303 send-ping' ]]; then
                        if [[ "$DRAIN_CASE" == accepted_restart && ! -f "$DRAIN_FIXTURE/ready" ]]; then
                            touch "$DRAIN_FIXTURE/ready"
                            exit 1
                        fi
                        exit 0
                    fi
                    [[ "$*" == 'exec openswap-makerd maker-cli -p 127.0.0.1:6303 stop' ]]
                    if [[ "$DRAIN_CASE" == delayed_restart_unconfirmed ]]; then
                        echo 'Error: IO(ConnectionReset)' >&2
                        exit 1
                    fi
                    if [[ "$DRAIN_CASE" == delayed_restart_budget ]]; then stall; fi
                    touch "$DRAIN_FIXTURE/replacement-drained"
                    echo 'replacement drain accepted'
                    exit 0
                fi
                [[ "$*" == 'exec openswap-makerd maker-cli -p 127.0.0.1:6203 stop' ]]
                if [[ "$DRAIN_CASE" == stop_timeout ]]; then stall; fi
                case "$DRAIN_CASE" in
                    post_drain_inspection_failed|post_drain_inspection_timeout|lookup_timeout|stop_timeout|accepted_*|changed_tor|short_id|survived_down|replacement_state_*|replacement_exited|down_failed|deadline*|delayed_restart*|transient|seed_graceful|seed_restarting|seed_cancel_drain)
                        touch "$DRAIN_FIXTURE/drained"
                        echo 'drain accepted'
                        ;;
                    restore_*|unconfirmed_request|seed_unconfirmed|restart_unconfirmed)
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
    compose:exec) echo '{"initialblockdownload":false,"blocks":100}' ;;
    compose:ps)
        [[ "$*" != *--no-trunc* ]] || exit 1
        if [[ "$DRAIN_CASE" == changed_tor ]]; then
            if [[ "$*" == *makerd-internal* ]]; then echo maker-container-id; fi
            exit 0
        fi
        if [[ "$DRAIN_CASE" == short_* ]]; then echo maker-container; exit 0; fi
        if [[ "$DRAIN_CASE" == other_project ]]; then exit 0; fi
        if [[ "$DRAIN_CASE" == unknown_project ]]; then exit 1; fi
        if [[ "$DRAIN_CASE" == ibd_* ]]; then
            if [[ "$DRAIN_CASE" != ibd_stopped ]]; then echo bitcoind; fi
            exit 0
        fi
        if [[ "$DRAIN_CASE" != seed_restarting || "$*" == *-aq* || "$*" == *'--status restarting'* ]]; then
            echo 'maker-container-id'
        fi
        ;;
    compose:down)
        if [[ "$DRAIN_CASE" == changed_tor ]]; then
            [[ "$COMPOSE_PROFILES" == *internal-tor* && "$COMPOSE_PROFILES" == *external-tor* ]] || exit 1
        fi
        if [[ "$DRAIN_CASE" == down_failed ]]; then exit 1; fi
        ;;
    compose:logs)
        if [[ "$*" == *makerd* ]]; then
            [[ ! -d "$DRAIN_FIXTURE/.docker-lifecycle.lock" ]] || exit 97
            if command -v flock >/dev/null; then
                exec 8<"$DRAIN_FIXTURE"
                flock -n 8
            fi
        fi ;;
    compose:up|compose:stop|compose:run) ;;
    compose:-f)
        [[ "$*" == *" --entrypoint makerd makerd -w openswap-maker "* ]]
        if [[ "$DRAIN_CASE" == seed_cancel_run ]]; then
            kill -INT "$DRAIN_SCRIPT_PID"
            for ((attempt = 0; attempt < 100; attempt++)); do
                [[ ! -f "$DRAIN_FIXTURE/seed-stopped" ]] || exit 0
                /bin/sleep 0.05
            done
            exit 97
        fi
        ;;
    stop:openswap-seed-*) touch "$DRAIN_FIXTURE/seed-stopped" ;;
    rm:-f) [[ "$3" == openswap-seed-* ]] ;;
    *) exit 97 ;;
esac
DOCKER

cat > "$fixture_dir/sleep" <<'SLEEP'
#!/usr/bin/env bash
printf 'sleep %s\n' "$*" >> "$DRAIN_FIXTURE/calls"
if [[ "$DRAIN_CASE" == ibd_cancel && "$1" == 30 ]]; then kill -TERM "$DRAIN_SCRIPT_PID"; fi
SLEEP
chmod +x "$fixture_dir/docker" "$fixture_dir/sleep"

# Exercise the real no-timeout path without depending on the host's tools.
mkdir "$fixture_dir/no-timeout"
for cmd in bash dirname grep mkdir rmdir cut tr; do
    ln -s "$(command -v "$cmd")" "$fixture_dir/no-timeout/$cmd"
done
ln -s ../docker ../sleep "$fixture_dir/no-timeout/"

# Run real GNU timeout with shorter test waits. Record its exit status and
# the original arguments so the checks still enforce the production limits.
real_timeout="$(command -v timeout || command -v gtimeout)"
mkdir "$fixture_dir/short-timeouts"
cat > "$fixture_dir/short-timeouts/timeout" <<'TIMEOUT'
#!/usr/bin/env bash
set -euo pipefail
status=0
"$DRAIN_REAL_TIMEOUT" "$1" "$2" "$3" 0.5 "${@:5}" || status=$?
printf 'timeout-result %s %s\n' "$status" "$*" >> "$DRAIN_FIXTURE/calls"
exit "$status"
TIMEOUT
chmod +x "$fixture_dir/short-timeouts/timeout"

# Seed commands require a terminal even with a configured fixture passphrase.
cat > "$fixture_dir/run-in-terminal.py" <<'PYTHON'
import errno
import os
import pty
import subprocess
import sys

master, slave = pty.openpty()
with subprocess.Popen(sys.argv[1:], stdin=slave, stdout=slave, stderr=slave) as child:
    os.close(slave)
    try:
        status = child.wait(timeout=15)
    except subprocess.TimeoutExpired:
        child.kill()
        status = 124
    while True:
        try:
            data = os.read(master, 4096)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            break
        if not data:
            break
        sys.stdout.buffer.write(data)
sys.exit(status)
PYTHON

run_case() {
    local scenario="$1" expected="$2" status=0 commands="$fixture_dir:$PATH"
    shift 2
    : > "$fixture_dir/calls"
    rm -f "$fixture_dir/drained" "$fixture_dir/listed" "$fixture_dir/polls" "$fixture_dir/seed-stopped"
    rm -f "$fixture_dir/retried" "$fixture_dir/ready" "$fixture_dir/replacement" "$fixture_dir/replacement-drained"
    printf 'network_port = 6102\n  rpc_port = 6203 # rebound port\nrpc_port_backup = 6103\n' \
        > "$fixture_dir/config.toml"
    case "$scenario" in
        lookup_failed) rm "$fixture_dir/config.toml" ;;
        lookup_empty) printf 'network_port = 6102\n' > "$fixture_dir/config.toml" ;;
        lookup_invalid) printf 'rpc_port = 65536\n' > "$fixture_dir/config.toml" ;;
        no_timeout|ibd_*) commands="$fixture_dir/no-timeout" ;;
        *_timeout|delayed_restart_budget) commands="$fixture_dir/short-timeouts:$commands" ;;
    esac
    local -a runner=()
    if [[ "$1" == show-seed || "$1" == attach-seed ]]; then
        runner=(python3 "$fixture_dir/run-in-terminal.py")
    fi
    PATH="$commands" DRAIN_FIXTURE="$fixture_dir" DRAIN_CASE="$scenario" DRAIN_REAL_TIMEOUT="$real_timeout" \
        "${runner[@]}" bash "$fixture_dir/docker-setup" "$@" > "$fixture_dir/output" 2>&1 || status=$?
    [[ "$status" == "$expected" ]] || fail "$scenario returned $status, expected $expected"
}

fail() {
    printf 'FAIL %s\n' "$1" >&2
    cat "$fixture_dir/output" "$fixture_dir/calls" >&2
    exit 1
}

expect_calls() {
    local expected="$1" pattern="$2" actual
    actual="$(grep -Ec "$pattern" "$fixture_dir/calls" || true)"
    [[ "$actual" == "$expected" ]] || fail "$pattern ran $actual times, expected $expected"
}

expect_output() {
    grep -Fq "$1" "$fixture_dir/output" || fail "missing message: $1"
}

expect_timeout() {
    local count="$1" seconds="$2" command_pattern="$3"
    # GNU timeout versions report either a timeout (124) or SIGKILL (137).
    expect_calls "$count" "^timeout-result (124|137) --foreground -s KILL $seconds docker $command_pattern"
}

check_stop() {
    local scenario="$1" status="$2" inspects="$3" stops="$4" down="$5"
    shift 5
    run_case "$scenario" "$status" stop "$@"
    expect_calls "$inspects" '^container inspect '
    expect_calls "$stops" '^exec openswap-makerd maker-cli .* stop$'
    expect_calls "$down" '^compose down$'
    case "$scenario" in
        accepted_restart)
            expect_calls 2 '^exec openswap-makerd maker-cli .* send-ping$'
            expect_calls 1 '^exec openswap-makerd maker-cli -p 127.0.0.1:6303 stop$'
            expect_calls 1 '^update --restart=no maker-container-id$'
            expect_calls 0 '^update --restart=unless-stopped '
            expect_output 'makerd has exited.'
            ;;
        down_failed)
            expect_calls 1 '^update --restart=unless-stopped maker-container-id$'
            expect_calls 1 '^start maker-container-id$'
            ;;
        accepted_exit|transient) expect_output 'makerd has exited.' ;;
        deadline)
            expect_calls 0 '^sleep '
            expect_output 'makerd is still running after 65 minutes.'
            ;;
        deadline_unknown)
            expect_output "Cannot confirm makerd's state. Leaving the stack running."
            ;;
        delayed_restart)
            expect_calls 1 '^exec openswap-makerd maker-cli -p 127.0.0.1:6303 stop$'
            expect_output 'Asking the replacement to drain'
            expect_output 'makerd has exited.'
            ;;
        delayed_restart_lookup_timeout)
            expect_timeout 1 '[1-3]' 'exec openswap-makerd sed '
            expect_calls 1 '^update --restart=unless-stopped '
            ;;
        delayed_restart_unconfirmed|delayed_restart_expired|delayed_restart_after_lookup)
            expect_output 'Asking the replacement to drain'
            expect_output 'Could not confirm makerd accepted the drain. Leaving the stack running.'
            ;;
        delayed_restart_budget)
            expect_timeout 1 '([1-9]|1[0-9]|20)' 'exec openswap-makerd maker-cli -p 127.0.0.1:6303 stop$'
            expect_output 'Could not confirm makerd accepted the drain. Leaving the stack running.'
            ;;
        no_timeout) expect_output 'Graceful stop needs timeout' ;;
        initial_inspection_timeout|post_drain_inspection_timeout)
            expect_timeout 5 5 'container inspect '
            expect_output "Cannot confirm makerd's state. Leaving the stack running."
            ;;
        listing_timeout)
            expect_timeout 5 5 'container ls '
            expect_output "Cannot confirm makerd's state. Leaving the stack running."
            ;;
        lookup_timeout)
            expect_timeout 1 5 'exec openswap-makerd sed '
            expect_output "Cannot confirm makerd's RPC port. Leaving the stack running."
            ;;
        stop_timeout)
            expect_timeout 1 45 'exec openswap-makerd maker-cli '
            expect_output 'Could not confirm makerd accepted the drain. Leaving the stack running.'
            ;;
    esac
    printf 'PASS %s\n' "$scenario"
}

# Simulate a second command while a drain owns the lifecycle lock.
if command -v flock >/dev/null; then
    exec 8<"$fixture_dir"
    flock -n 8
    run_case overlapping_stop 1 stop
    expect_output 'Another OpenSwap lifecycle command is running.'
    expect_calls 0 '^container inspect |^compose down'
    exec 8<&-
else
    mkdir "$fixture_dir/.docker-lifecycle.lock"
    run_case overlapping_stop 1 stop
    expect_output 'Cannot acquire'
    expect_calls 0 '^container inspect |^compose down'
    rmdir "$fixture_dir/.docker-lifecycle.lock"
fi
run_case start_viewer 0 start
expect_calls 1 "^compose logs -f makerd-internal makerd"
run_case ibd_complete 0 start
expect_output 'Bitcoin Initial Block Download complete!'
[[ ! -d "$fixture_dir/.docker-lifecycle.lock" ]] || fail "IBD left a stale lock"
run_case ibd_stopped 1 start
expect_output 'bitcoind container stopped unexpectedly'
[[ ! -d "$fixture_dir/.docker-lifecycle.lock" ]] || fail "Stopped bitcoind left a stale lock"
run_case ibd_cancel 1 start
[[ ! -d "$fixture_dir/.docker-lifecycle.lock" ]] || fail "Cancelled IBD left a stale lock"
check_stop short_id 0 3 1 1
expect_calls 1 '^compose ps -aq makerd makerd-internal$'
check_stop changed_tor 0 2 1 1
expect_calls 1 '^compose ps -aq makerd makerd-internal$'
expect_calls 1 '^container ls -aq --filter id=maker-container-id$'
check_stop short_collision 1 2 0 0
expect_calls 0 '^update '
check_stop survived_down 1 2 1 1
expect_calls 1 '^update --restart=unless-stopped '
check_stop unknown_project 1 1 0 0
expect_calls 0 '^update '
check_stop other_project 0 1 0 1
expect_calls 0 '^update '
check_stop replacement_state_failed 1 2 1 0
expect_calls 1 '^update --restart=unless-stopped '
check_stop replacement_state_timeout 1 2 1 0
expect_timeout 1 5 'inspect -f .*State.Running.*openswap-makerd'
expect_calls 1 '^update --restart=unless-stopped '
check_stop replacement_exited 0 3 1 1
expect_output 'Replacement makerd exited during startup.'
check_stop policy_failed 1 1 0 0
expect_calls 0 '^update '
check_stop disable_failed 1 1 0 0
expect_calls 1 '^update --restart=unless-stopped '
check_stop restore_update 1 1 1 0
expect_calls 2 '^update --restart=unless-stopped '
expect_calls 1 '^inspect -f .*State.Running'
check_stop restore_inspect 1 1 1 0
expect_calls 2 '^inspect -f .*State.Running'
expect_calls 1 '^start maker-container-id$'
check_stop restore_start 1 1 1 0
expect_calls 2 '^start maker-container-id$'
check_stop restore_timeout 1 1 1 0
expect_timeout 3 5 'update --restart=unless-stopped '
expect_output "Could not restore makerd's restart policy"
check_stop initial_inspection_failed 1 5 0 0
check_stop post_drain_inspection_failed 1 6 1 0
check_stop unconfirmed_request 1 1 1 0
check_stop rejected_request 0 1 1 1
check_stop auth_failed 1 1 1 0
check_stop lookup_failed 1 1 0 0
check_stop lookup_empty 1 1 0 0
check_stop lookup_invalid 1 1 0 0
check_stop accepted_exit 0 2 1 1
check_stop down_failed 1 2 1 1
check_stop accepted_restart 0 3 2 1
check_stop delayed_restart 0 7 2 1
check_stop delayed_restart_unconfirmed 1 6 2 0
check_stop delayed_restart_expired 1 6 1 0
check_stop delayed_restart_budget 1 6 2 0
check_stop delayed_restart_lookup_timeout 1 6 1 0
check_stop delayed_restart_after_lookup 1 6 1 0
check_stop absent 0 1 0 1
check_stop stopped 0 1 0 1
check_stop immediate 0 0 0 1 --now
check_stop deadline 1 2 1 0
check_stop deadline_unknown 1 2 1 0
check_stop transient 0 12 1 1
check_stop no_timeout 1 1 0 0
check_stop initial_inspection_timeout 1 5 0 0
check_stop listing_timeout 1 5 0 0
check_stop lookup_timeout 1 1 0 0
check_stop stop_timeout 1 1 1 0
check_stop post_drain_inspection_timeout 1 6 1 0

run_case restart_immediate 0 restart --now
expect_calls 0 '^container inspect |^exec openswap-makerd maker-cli '
expect_calls 1 '^compose down$'
expect_calls 1 '^compose up -d$'
printf 'PASS restart_immediate\n'

run_case restart_unconfirmed 1 restart
expect_calls 1 '^exec openswap-makerd maker-cli .* stop$'
expect_calls 0 '^compose (down|up)( |$)'
printf 'PASS restart_unconfirmed\n'

for cmd in show-seed attach-seed; do
    run_case seed_immediate 0 "$cmd" --now
    expect_calls 0 '^container inspect |^exec openswap-makerd maker-cli '
    expect_calls 1 '^compose stop makerd$'
    expect_calls 1 "^compose -f .* -w openswap-maker $cmd$"
    expect_calls 1 '^compose up -d makerd$'
    printf 'PASS %s --now\n' "$cmd"
done

run_case seed_graceful 0 show-seed
expect_calls 2 '^container inspect '
expect_calls 1 '^exec openswap-makerd maker-cli .* stop$'
expect_calls 1 '^compose stop makerd$'
expect_calls 1 '^compose -f .* show-seed$'
expect_calls 1 '^compose up -d makerd$'
expect_calls 1 '^update --restart=unless-stopped maker-container-id$'
expect_calls 0 '^start maker-container-id$'
expect_output 'makerd has exited.'
printf 'PASS seed_graceful\n'

run_case seed_restarting 0 show-seed
expect_calls 1 '^compose ps -q --status running --status restarting makerd$'
expect_calls 1 '^exec openswap-makerd maker-cli .* stop$'
expect_calls 1 '^compose stop makerd$'
expect_calls 1 '^compose -f .* show-seed$'
expect_calls 1 '^compose up -d makerd$'
printf 'PASS seed_restarting\n'

run_case seed_unconfirmed 1 show-seed
expect_calls 1 '^exec openswap-makerd maker-cli .* stop$'
expect_calls 0 '^compose (stop|up|-f) '
printf 'PASS seed_unconfirmed\n'

run_case seed_cancel_drain 130 show-seed
expect_calls 1 '^exec openswap-makerd maker-cli .* stop$'
expect_calls 0 '^compose (stop|up|-f) '
expect_calls 1 '^update --restart=unless-stopped maker-container-id$'
expect_calls 1 '^start maker-container-id$'
expect_output 'Seed command cancelled.'
printf 'PASS seed_cancel_drain\n'

run_case seed_cancel_run 130 show-seed --now
expect_calls 1 '^compose stop makerd$'
expect_calls 1 '^compose -f .* show-seed$'
expect_calls 1 '^stop openswap-seed-'
expect_calls 1 '^rm -f openswap-seed-'
expect_calls 1 '^compose up -d makerd$'
printf 'PASS seed_cancel_run\n'
