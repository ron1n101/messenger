cmake_minimum_required(VERSION 3.20)
project(messenger_client_crypto LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)

set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
add_subdirectory(third_party/libsignal-protocol-c EXCLUDE_FROM_ALL)

add_library(crypto_core
    src/crypto/secure_memory.cpp
    src/crypto/keys.cpp
    src/crypto/diffie_helman.cpp
    src/crypto/signature.cpp
    src/crypto/helper.cpp
    src/crypto/kdf.cpp
    src/crypto/aead.cpp
    src/crypto/types.h
    src/crypto/aead_internal.h
    src/crypto/hmac.cpp
    src/crypto/hmac.h
    src/crypto/aes_cbc.cpp
    src/crypto/aes_cbc.h
    src/crypto/signal_bridge.cpp
    src/crypto/signal_bridge.h
    src/crypto/sha512.cpp
    src/crypto/sha512.h
    src/crypto/signal_context_manager.cpp
    src/crypto/signal_context_manager.h
    src/core/key_generation_service.cpp
    src/core/key_generation_service.h
    src/core/signal_ptr.h
    src/crypto/base64.h
    src/crypto/base64.cpp
    src/core/keybundle_adapter.cpp
    src/core/keybundle_adapter.h
    src/core/store/in_memory_identity_store.cpp
    src/core/store/in_memory_identity_store.h
    src/core/store/in_memory_session_store.cpp
    src/core/store/in_memory_session_store.h
    src/core/store/store_utils.h
    src/core/signal_exception.h
    src/core/protocol_store_context.cpp
    src/core/protocol_store_context.h
    src/core/session_establisher.cpp
    src/core/session_establisher.h
    src/core/store/in_memory_prekey_store.cpp
    src/core/store/in_memory_prekey_store.h
    src/core/message_cipher.cpp
    )
target_include_directories(crypto_core PUBLIC src third_party/libsignal-protocol-c/src)
target_link_libraries(crypto_core PUBLIC OpenSSL::Crypto signal-protocol-c)

# ---- Network, console client and GUI (need Qt 6: Core, Network, WebSockets, Widgets) ----
# Without Qt only the crypto core and its tests get built.
find_package(Qt6 6.4 QUIET COMPONENTS Core Network WebSockets Widgets)
if (Qt6_FOUND)
    message(STATUS "Qt ${Qt6_VERSION} found: building messenger_net, messenger_cli, messenger_gui and net_tests")
    add_library(messenger_net
        src/app/i18n.cpp
        src/app/i18n.h
        src/net/json_codec.cpp
        src/net/json_codec.h
        src/net/api_client.cpp
        src/net/api_client.h
        src/net/ws_client.cpp
        src/net/ws_client.h
        src/app/chat_engine.cpp
        src/app/chat_engine.h
        src/app/envelope.cpp
        src/app/envelope.h
        src/app/group_store.cpp
        src/app/group_store.h
    )
    set_target_properties(messenger_net PROPERTIES AUTOMOC ON)
    target_link_libraries(messenger_net PUBLIC crypto_core Qt6::Core Qt6::Network Qt6::WebSockets)

    add_executable(messenger_cli
        src/cli/main.cpp
        src/cli/command_runner.cpp
        src/cli/command_runner.h
    )
    set_target_properties(messenger_cli PROPERTIES AUTOMOC ON)
    target_link_libraries(messenger_cli PRIVATE messenger_net)

    # Desktop client (Qt Widgets comes with qt6-base-dev).
    add_library(messenger_gui_lib
        src/gui/theme.cpp
        src/gui/theme.h
        src/gui/widgets.cpp
        src/gui/widgets.h
        src/gui/ascii_statue.cpp
        src/gui/ascii_statue.h
        src/gui/chat_widgets.cpp
        src/gui/chat_widgets.h
        src/gui/overlays.cpp
        src/gui/overlays.h
        src/gui/login_window.cpp
        src/gui/login_window.h
        src/gui/chat_window.cpp
        src/gui/chat_window.h
        src/gui/resources/gui.qrc
    )
    set_target_properties(messenger_gui_lib PROPERTIES AUTOMOC ON AUTORCC ON)
    target_link_libraries(messenger_gui_lib PUBLIC messenger_net Qt6::Widgets)

    add_executable(messenger_gui src/gui/main.cpp)
    target_link_libraries(messenger_gui PRIVATE messenger_gui_lib)
else()
    message(STATUS "Qt6 (Core, Network, WebSockets, Widgets) not found: messenger_cli and messenger_gui are not built")
endif()

enable_testing()
add_subdirectory(tests)
add_subdirectory(bench)
