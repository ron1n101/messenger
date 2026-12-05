# Messenger client

C++17 client for the E2EE messenger: a crypto core on OpenSSL 3, the Signal Protocol
(libsignal-protocol-c: X3DH + Double Ratchet), networking on Qt 6, a desktop client `messenger_gui`
(Tirelys, built from the "Final design (MVP)" mockup) and a console client `messenger_cli`.

## What you need

```bash
sudo apt install build-essential cmake libssl-dev qt6-base-dev qt6-websockets-dev
git clone --recursive https://github.com/ron1n101/messenger   # --recursive pulls in libsignal
```

Without Qt only the crypto core and its tests are built (`messenger_cli` and `messenger_gui` are skipped).

## Build and test

```bash
cd messenger_client
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build          # 166 tests: crypto_tests (127) + net_tests (39)
```

Just the Alice/Bob conversation tests, step by step:

```bash
./build/tests/crypto_tests "[cipher]" -s
```

## Where things happen

| Step | File |
|---|---|
| key generation | `src/core/key_generation_service.cpp` |
| session setup (X3DH) | `src/core/session_establisher.cpp` - `session_builder_process_pre_key_bundle` |
| encrypt / decrypt (Double Ratchet) | `src/core/message_cipher.cpp` - `session_cipher_encrypt` / `session_cipher_decrypt_*` |
| AES-CBC, HMAC, SHA-512 for libsignal | `src/crypto/signal_bridge.cpp` → `src/crypto/*.cpp` (OpenSSL) |
| client/server JSON | `src/net/json_codec.cpp` |
| REST (sign up, key bundles) | `src/net/api_client.cpp` |
| WebSocket (messages) | `src/net/ws_client.cpp` |
| crypto core + network glue | `src/app/chat_engine.cpp` |
| Ukrainian / English strings | `src/app/i18n.h` |
| console client | `src/cli/` |
| desktop client | `src/gui/` |

## Desktop client

```bash
./build/messenger_gui                                   # default server http://127.0.0.1:8000
./build/messenger_gui --server http://192.168.0.10:8000 # a server on another machine
./build/messenger_gui --lang en                         # English UI (Ukrainian by default)
```

The language can also be switched on the login screen (УКР / ENG, top right) - it's remembered
for next time. The server address can be changed there too ("change" at the bottom).
Two clients on one machine are just two `messenger_gui` processes with different usernames.

What works: sign up (field checks, "name taken", "no connection", key generation), new chat by
username, X3DH on the first message, messages with "sent" / "delivered" ticks, reconnecting with
a countdown, "Not sent · Retry", chat search, the technical log (right column) and "About".
Groups: "+" -> "New group" (a name and the members, each one checked on the server). In the
right column: "+ Add" (any member), "remove" next to a member (only the group's owner) and
"Leave the group" (anyone; a group you left stays in the list, read-only); every
message goes to each member as a separate copy encrypted with their own session, the ticks are
for all members together, the right column lists the members and the pairwise sessions, and a
forged member list shows up as a rejected message. The "Groups" chip filters the chat list.
The window adapts to its size, down to 560x520 (three clients side by side on 1920x1080): the
right column slides over the chat (the (i) button), the "Chats" list shrinks to avatars, and in the
narrowest window there is one column - the list or the chat with "back". The list's edge can be
dragged (double-click collapses it); the width is remembered.
Everything that isn't there yet is marked "To be soon…" (password sign-in, calls, attachments,
Safety Number, settings).

| File | What's inside |
|---|---|
| `src/gui/login_window.cpp` | sign in / sign up window |
| `src/gui/chat_window.cpp` | chat window: menu, chat list, conversation, right column, log |
| `src/gui/chat_widgets.cpp` | chat list row, message bubble, pills |
| `src/gui/overlays.cpp` | "New chat", "New group" and "About" dialogs |
| `src/gui/theme.cpp` | colors, fonts, mockup icons (SVG paths), shared widgets |
| `src/gui/ascii_statue.cpp` | the "breathing" ASCII statue on the login screen |

Onest and JetBrains Mono fonts are under SIL OFL 1.1 (`src/gui/resources/fonts/*-OFL.txt`).

## Two clients by hand (console)

Three terminals. The server (see `messenger_server/README.md`):

```bash
cd messenger_server && source venv/bin/activate
rm -f dev.db            # client keys live in memory only - start every demo with a clean database
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The clients:

```bash
./build/messenger_cli --user bob   --password demo-password-1
./build/messenger_cli --user alice --password demo-password-1 --lang en
```

In Alice's client: `/chat bob`, then any line is a message to Bob. In Bob's: `/chat alice` and reply.
The server log (`RELAY` lines) only ever shows ciphertext.

Commands: `/chat <name>`, `/wait <ms>`, `/help`, `/quit`.
With `--lab` there are lab commands too: `/replay`, `/tamper <text>`, `/reorder <t1> | <t2> | <t3>`.

## Scenarios for the experiments

From the repository root, one command each (they start their own server with a clean database on port 8765):

```bash
scripts/scenario.sh dialog    # X3DH and messages both ways
scripts/scenario.sh replay    # the same ciphertext delivered twice
scripts/scenario.sh tamper    # one bit of the ciphertext flipped
scripts/scenario.sh reorder   # messages arrive in reverse order
scripts/scenario.sh all
SCENARIO_LANG=en scripts/scenario.sh all   # client logs in English
```

Logs end up in `scenario_logs/<scenario>/{alice,bob,server}.log`, and the expected result is
checked automatically at the end (`[OK]` / `[FAIL]`).

| Scenario | Conditions | Expected result |
|---|---|---|
| replay | the server (or someone on the wire) delivers the exact same ciphertext again | the second copy is rejected (`SG_ERR_DUPLICATE_MESSAGE`), the text is accepted exactly once, the session keeps working |
| tamper | one bit of the AES-CBC ciphertext is flipped | the message is rejected (MAC mismatch, `SG_ERR_INVALID_MESSAGE`), the modified text is never shown, later messages decrypt fine |
| reorder | three messages encrypted in order, delivered in reverse | all three decrypt, each exactly once; later messages too |
