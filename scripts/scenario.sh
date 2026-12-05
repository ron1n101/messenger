#!/usr/bin/env bash
# Scenarios for the demo and for the experiments chapter.
#
#   scripts/scenario.sh dialog    - two clients and a server: X3DH, messages both ways
#   scripts/scenario.sh replay    - the same ciphertext delivered twice
#   scripts/scenario.sh tamper    - ciphertext modified in transit
#   scripts/scenario.sh reorder   - messages arrive in reverse order
#   scripts/scenario.sh group     - a group of three; an outsider tries to add himself; dave is added later,
#                                  carol is removed, dave leaves, bob tries to remove the owner
#   scripts/scenario.sh all       - all five, one after another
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
    sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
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
    group)
        cat > "$dir/alice.cmds" <<'EOF'
/wait 1500
/newgroup Диплом bob carol
Всім привіт від Аліси!
/wait 7000
Друге повідомлення в групу.
/add dave
/wait 2500
Вітаємо Дейва в групі!
/wait 4000
/remove carol
/wait 1500
Після видалення Керол.
/wait 6500
/quit
EOF
        cat > "$dir/bob.cmds" <<'EOF'
/wait 19500
/group Диплом
/forgeremove alice
/wait 3500
/quit
EOF
        cat > "$dir/carol.cmds" <<'EOF'
/wait 4500
/group Диплом
Привіт від Керол!
/wait 19000
/quit
EOF
        cat > "$dir/dave.cmds" <<'EOF'
/wait 13500
/group Диплом
Привіт, я Дейв!
/wait 4500
/leave
/wait 3000
/quit
EOF
        # mallory.cmds is written while the scenario runs: she needs the real group id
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
    group)
        local carol="$dir/carol.log"
        check "Bob got Alice's group message" decrypted_once "$bob" "Всім привіт від Аліси!"
        check "Carol got Alice's group message" decrypted_once "$carol" "Всім привіт від Аліси!"
        check "Alice got Carol's reply to the group" decrypted_once "$alice" "Привіт від Керол!"
        check "Bob got Carol's reply to the group" decrypted_once "$bob" "Привіт від Керол!"
        check "The server relayed ordinary pairwise messages (alice -> bob, alice -> carol)" \
            bash -c "grep -qF 'alice -> bob' '$server' && grep -qF 'alice -> carol' '$server'"
        check "Mallory's forged member list was rejected by Bob" \
            has_line_re "$bob" "REJECTED.*(not a member|не є учасником)"
        check "Mallory's text never reached Bob" never_decrypted "$bob" "Мелорі тепер теж у групі"
        check "The group still works after the attempt" decrypted_once "$bob" "Друге повідомлення в групу."
        check "The server never saw the group name or the texts" \
            bash -c "! grep -qF 'Диплом' '$server' && ! grep -qF 'Керол' '$server'"
        local dave="$dir/dave.log"
        check "Dave learned about the group from Alice's membership update" \
            has_line_re "$dave" "alice (adds to|додає до) «Диплом»: dave"
        check "Dave got the message sent after he was added" decrypted_once "$dave" "Вітаємо Дейва в групі!"
        check "Dave didn't get the messages from before he joined" never_decrypted "$dave" "Всім привіт від Аліси!"
        check "Bob got Dave's message" decrypted_once "$bob" "Привіт, я Дейв!"
        check "Carol got Dave's message" decrypted_once "$carol" "Привіт, я Дейв!"
        check "Carol learned that Alice (the owner) removed her" \
            has_line_re "$carol" "alice (removes from|видаляє з) «Диплом»: carol"
        check "Bob got the message sent after the removal" decrypted_once "$bob" "Після видалення Керол."
        check "Carol never got the message sent after her removal" never_decrypted "$carol" "Після видалення Керол."
        check "Alice and Bob saw Dave leave" \
            bash -c "grep -qE 'dave (leaves|виходить з) «Диплом»' '$alice' && grep -qE 'dave (leaves|виходить з) «Диплом»' '$bob'"
        check "Bob's attempt to remove the owner was rejected" \
            has_line_re "$alice" "REJECTED.*(only the owner|лише творець)"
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

# alice, bob, carol and dave in the background; mallory joins later, once alice's log shows the group id.
run_group() {
    local dir="$1" pids=() who
    for who in bob carol dave alice; do
        "$CLI" --server "$SERVER_URL" --user "$who" --password "$PASSWORD" --lab --lang "$LANGUAGE" \
            < "$dir/$who.cmds" > "$dir/$who.log" 2>&1 &
        pids+=($!)
    done
    local id=""
    for _ in $(seq 1 100); do
        id="$(grep -oE 'id [0-9a-f-]{36}' "$dir/alice.log" 2>/dev/null | head -1 | cut -d' ' -f2 || true)"
        [[ -n "$id" ]] && break
        sleep 0.1
    done
    sleep 4
    cat > "$dir/mallory.cmds" <<EOF
/wait 1500
/chat bob
/forgegroup $id Диплом alice,bob,carol,mallory | Мелорі тепер теж у групі
/wait 2000
/quit
EOF
    "$CLI" --server "$SERVER_URL" --user mallory --password "$PASSWORD" --lab --lang "$LANGUAGE" \
        < "$dir/mallory.cmds" > "$dir/mallory.log" 2>&1 || true
    for pid in "${pids[@]}"; do wait "$pid" || true; done
}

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

    if [[ "$name" == "group" ]]; then
        run_group "$dir"
    else
        "$CLI" --server "$SERVER_URL" --user bob --password "$PASSWORD" --lab --lang "$LANGUAGE" < "$dir/bob.cmds" > "$dir/bob.log" 2>&1 &
        local bob_pid=$!
        "$CLI" --server "$SERVER_URL" --user alice --password "$PASSWORD" --lab --lang "$LANGUAGE" < "$dir/alice.cmds" > "$dir/alice.log" 2>&1 || true
        wait "$bob_pid" || true
    fi

    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    trap - EXIT

    for who in alice bob carol mallory; do
        if [[ -f "$dir/$who.log" ]]; then echo "--- $who.log ---"; cat "$dir/$who.log"; fi
    done
    echo "--- server.log (relay log) ---"; grep -F 'RELAY' "$dir/server.log" || true

    verify "$name" "$dir"
}

if [[ "$1" == "all" ]]; then
    for scenario in dialog replay tamper reorder group; do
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
