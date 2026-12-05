add_executable(crypto_tests
${CMAKE_SOURCE_DIR}/third_party/catch_amalgamated.cpp
test_keys.cpp
test_dh.cpp
test_signature.cpp
test_kdf.cpp
test_aead.cpp
test_hmac.cpp
test_secure_memory.cpp
test_aes_cbc.cpp
test_signal_link.cpp
test_signal_bridge.cpp
test_hmac_stream.cpp
test_sha512.cpp
test_signal_provider.cpp
test_signal_context_manager.cpp
test_key_generation_service.cpp
test_keybundle_adapter.cpp
test_in_memory_session_store.cpp
test_session_establisher.cpp
test_message_cipher.cpp
)

target_include_directories(crypto_tests PRIVATE ${CMAKE_SOURCE_DIR}/third_party)
target_link_libraries(crypto_tests PRIVATE crypto_core)

include(${CMAKE_SOURCE_DIR}/third_party/Catch.cmake)
catch_discover_tests(crypto_tests)

# Tests for the client/server JSON format (only built when Qt is found).
if (TARGET messenger_net)
    add_executable(net_tests
        ${CMAKE_SOURCE_DIR}/third_party/catch_amalgamated.cpp
        test_json_codec.cpp
        test_envelope.cpp
        test_group_store.cpp)
    target_include_directories(net_tests PRIVATE ${CMAKE_SOURCE_DIR}/third_party)
    target_link_libraries(net_tests PRIVATE messenger_net)
    catch_discover_tests(net_tests)
endif()
