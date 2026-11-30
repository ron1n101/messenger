#!/usr/bin/env bash
# Scenarios for the demo and for the experiments chapter.
#
#   scripts/scenario.sh dialog    - two clients and a server: X3DH, messages both ways
#   scripts/scenario.sh replay    - the same ciphertext delivered twice
#   scripts/scenario.sh tamper    - ciphertext modified in transit
#   scripts/scenario.sh reorder   - messages arrive in reverse order
#   scripts/scenario.sh all       - all four, one after another
#
# Every run gets a clean temporary database and its own server on $PORT (8765 by default);
# alice and bob read their commands from files. Logs go to
# scenario_logs/<name>/{server,alice,bob}.log, and the expected result is checked at the end.
# SCENARIO_LANG=en switches the client logs to English (Ukrainian by default).
#
# Needs: a built messenger_client (build/messenger_cli) and the server's environment
# (messenger_server/venv or ../venv with requirements.txt installed) - see messenger_client/README.md.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${CLI:-$ROOT/messenger_client/build/messenger_cli}"
PORT="${PORT:-8765}"
SERVER_URL="http://127.0.0.1:$PORT"
PASSWORD="demo-password-1"
LANGUAGE="${SCENARIO_LANG:-uk}"

if [[ -x "$ROOT/messenger_server/venv/bin/python" ]]; then
    PYTHON="$ROOT/messenger_server/venv/bin/python"
elif [[ -x "$ROOT/venv/bin/python" ]]; then
    PYTHON="$ROOT/venv/bin/python"
else
    PYTHON="${PYTHON:-python3}"
fi

usage() {
    sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

[[ $# -eq 1 ]] || usage
if [[ ! -x "$CLI" ]]; then
    echo "Client not found: $CLI (build messenger_client first)" >&2
    exit 2
fi

# ---------------------------------------------------------------- scenario commands

write_commands() {
    local name="$1" dir="$2"
    case "$name" in
    dialog)
        cat > "$dir/alice.cmds" <<'EOF'
/wait 1500
/chat bob
Привіт, Бобе! Це зашифроване повідомлення.
/wait 2500
Чудово, сесія працює в обидва боки.
/wait 2000
/quit
EOF
        cat > "$dir/bob.cmds" <<'EOF'
/wait 2800
/chat alice
Привіт, Алісо! Отримав і розшифрував.
/wait 4000
/quit
EOF
        ;;
    replay)
        cat > "$dir/alice.cmds" <<'EOF'
/wait 1500
/chat bob
Переказ 100 грн на картку
/wait 1000
/replay
/wait 1000
Нове повідомлення після атаки
/wait 2500
/quit
EOF
        cat > "$dir/bob.cmds" <<'EOF'
/wait 4500
/chat alice
Отримано лише один переказ.
/wait 2500
/quit
EOF
        ;;
    tamper)
        cat > "$dir/alice.cmds" <<'EOF'
/wait 1500
/chat bob
Перше повідомлення
/wait 1000
/tamper Сума: 100 грн
/wait 1000
Наступне повідомлення
/wait 2500
/quit
EOF
        cat > "$dir/bob.cmds" <<'EOF'
/wait 4500
/chat alice
Сесія не зламалась.
/wait 2500
/quit
EOF
        ;;
    reorder)
        cat > "$dir/alice.cmds" <<'EOF'
/wait 1500
/chat bob
/reorder Перше | Друге | Третє
/wait 1000
Четверте, вже у звичайному порядку
/wait 2500
/quit
EOF
        cat > "$dir/bob.cmds" <<'EOF'
/wait 3500
/chat alice
Усі чотири отримано.
/wait 2500
/quit
EOF
        ;;
    *)
        usage
        ;;
    esac
}

# ---------------------------------------------------------------- checks

FAILED=0
check() {
    local description="$1"; shift
    if "$@"; then
        printf '  [OK]    %s\n' "$description"
    else
        printf '  [FAIL]  %s\n' "$description"
        FAILED=1
    fi
}

# How many times a message with this text was decrypted successfully.
# Log tags are the same in both languages, the text sits between « and ».
decrypted_count() { grep -F '[decrypt]' "$1" | grep -cF "«$2»" || true; }
decrypted_once() { [[ "$(decrypted_count "$1" "$2")" -eq 1 ]]; }
never_decrypted() { [[ "$(decrypted_count "$1" "$2")" -eq 0 ]]; }
has_line() { grep -qF "$2" "$1"; }
server_never_saw() { ! grep -qF "$2" "$1"; }
has_line_re() { grep -qE "$2" "$1"; }

# Line number where a text got decrypted (to check the order).
decrypted_line() { grep -nF '[decrypt]' "$1" | grep -F "«$2»" | head -1 | cut -d: -f1; }
received_in_order() {
    local log="$1"; shift
    local previous=0 current
    for text in "$@"; do
        current="$(decrypted_line "$log" "$text")"
        [[ -n "$current" && "$current" -gt "$previous" ]] || return 1
        previous="$current"
    done
}

# The server relayed the very same ciphertext alice -> bob twice.
same_ciphertext_twice() {
    local first second
    first="$(grep -F 'alice -> bob' "$1" | sed -n '1s/.*ciphertext=//p')"
    second="$(grep -F 'alice -> bob' "$1" | sed -n '2s/.*ciphertext=//p')"
    [[ -n "$first" && "$first" == "$second" ]]
}

verify() {
    local name="$1" dir="$2"
    local alice="$dir/alice.log" bob="$dir/bob.log" server="$dir/server.log"
    echo
    echo "=== Checks: $name ==="
    case "$name" in
    dialog)
        check "Alice set up a session via X3DH (Bob's bundle from the server)" \
            has_line_re "$alice" "session with bob established|сесію з bob встановлено"
        check "Bob created his session from an incoming type 3 message" \
            has_line_re "$bob" "session with alice created|сесію з alice створено"
        check "Bob decrypted Alice's message" decrypted_once "$bob" "Привіт, Бобе! Це зашифроване повідомлення."
        check "Alice decrypted Bob's reply" decrypted_once "$alice" "Привіт, Алісо! Отримав і розшифрував."
        check "Alice's second message is already type 2 (Double Ratchet)" has_line "$bob" "(SignalMessage)"
        check "The server never saw the plaintext" server_never_saw "$server" "Привіт"
        ;;
    replay)
        check "The server relayed the same ciphertext twice" same_ciphertext_twice "$server"
        check "Bob accepted the transfer exactly once" decrypted_once "$bob" "Переказ 100 грн на картку"
        check "The replay was rejected as a duplicate" has_line "$bob" "SG_ERR_DUPLICATE_MESSAGE"
        check "The session still works after the attack" decrypted_once "$bob" "Нове повідомлення після атаки"
        check "Bob's reply reached Alice" decrypted_once "$alice" "Отримано лише один переказ."
        check "The server never saw the plaintext" server_never_saw "$server" "Переказ"
        ;;
    tamper)
        check "The first message was decrypted" decrypted_once "$bob" "Перше повідомлення"
        check "The modified message was rejected" has_line "$bob" "[REJECTED]"
        check "The modified text never reached Bob" never_decrypted "$bob" "Сума: 100 грн"
        check "The next message was decrypted" decrypted_once "$bob" "Наступне повідомлення"
        check "Bob's reply reached Alice" decrypted_once "$alice" "Сесія не зламалась."
        check "The server never saw the plaintext" server_never_saw "$server" "Сума"
        ;;
    reorder)
        check "Received in reverse order: Третє, Друге, Перше" \
            received_in_order "$bob" "Третє" "Друге" "Перше"
        check "Each one decrypted exactly once" \
            bash -c "$(declare -f decrypted_count decrypted_once); decrypted_once '$bob' 'Перше' && decrypted_once '$bob' 'Друге' && decrypted_once '$bob' 'Третє'"
        check "Nothing was rejected" bash -c "! grep -qF '[REJECTED]' '$bob'"
        check "The next message in normal order was decrypted too" \
            decrypted_once "$bob" "Четверте, вже у звичайному порядку"
        check "Bob's reply reached Alice" decrypted_once "$alice" "Усі чотири отримано."
        check "The server never saw the plaintext" server_never_saw "$server" "Третє"
        ;;
    esac
}

# ---------------------------------------------------------------- running

run_one() {
    local name="$1"
    local dir="$ROOT/scenario_logs/$name"
    rm -rf "$dir"
    mkdir -p "$dir"
    write_commands "$name" "$dir"

    echo
    echo "################ Scenario: $name ################"

    # Server with a clean database; a random JWT secret every run.
    local secret
    secret="$("$PYTHON" -c 'import secrets; print(secrets.token_hex(32))')"
    (
        cd "$ROOT/messenger_server"
        DATABASE_URL="sqlite+aiosqlite:///$dir/scenario.db" JWT_SECRET="$secret" \
            exec "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --log-level warning
    ) > "$dir/server.log" 2>&1 &
    local server_pid=$!
    trap "kill $server_pid 2>/dev/null || true" EXIT

    if ! "$PYTHON" - "$SERVER_URL/health" <<'EOF'
import sys, time, urllib.request
for _ in range(100):
    try:
        urllib.request.urlopen(sys.argv[1], timeout=1)
        sys.exit(0)
    except Exception:
        time.sleep(0.1)
sys.exit(1)
EOF
    then
        echo "The server didn't start, see $dir/server.log" >&2
        cat "$dir/server.log" >&2
        exit 1
    fi

    "$CLI" --server "$SERVER_URL" --user bob --password "$PASSWORD" --lab --lang "$LANGUAGE" < "$dir/bob.cmds" > "$dir/bob.log" 2>&1 &
    local bob_pid=$!
    "$CLI" --server "$SERVER_URL" --user alice --password "$PASSWORD" --lab --lang "$LANGUAGE" < "$dir/alice.cmds" > "$dir/alice.log" 2>&1 || true
    wait "$bob_pid" || true

    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    trap - EXIT

    echo "--- alice.log ---";  cat "$dir/alice.log"
    echo "--- bob.log ---";    cat "$dir/bob.log"
    echo "--- server.log (relay log) ---"; grep -F 'RELAY' "$dir/server.log" || true

    verify "$name" "$dir"
}

if [[ "$1" == "all" ]]; then
    for scenario in dialog replay tamper reorder; do
        run_one "$scenario"
    done
else
    run_one "$1"
fi

echo
if [[ $FAILED -eq 0 ]]; then
    echo "All checks passed. Logs: $ROOT/scenario_logs/"
else
    echo "Some checks failed. Logs: $ROOT/scenario_logs/"
    exit 1
fi
