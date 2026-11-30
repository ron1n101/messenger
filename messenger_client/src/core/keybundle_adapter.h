#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include "signal_protocol.h"
#include "curve.h"
#include "session_pre_key.h"
#include "core/key_generation_service.h"
#include "core/signal_ptr.h"

// All keys and signatures here are base64 strings, exactly as the server stores them.

// Signed prekey as the server sees it.
struct SignedPreKeyPayload
{
    uint32_t keyId;
    std::string publicKey;
    std::string signature;
};

// One-time prekey as the server sees it.
struct OneTimePreKeyPayload
{
    uint32_t keyId;
    std::string publicKey;
};

// Our keys for registration (client -> server).
struct RegisterKeysPayload
{
    std::string identityKeyPublic;
    uint32_t registrationId;
    SignedPreKeyPayload signedPreKey;
    std::vector<OneTimePreKeyPayload> oneTimePreKeys;
};

// The peer's bundle we need to start a session (server -> client).
struct PreKeyBundlePayload
{
    // may be missing when the peer ran out of one-time prekeys
    uint32_t registrationId = 0;
    int deviceId = 1;
    std::string identityKey;
    SignedPreKeyPayload signedPreKey;
    std::optional <OneTimePreKeyPayload> oneTimePreKey;
};

namespace KeyBundleAdapter {
    // Public key -> base64 (33 bytes -> 44 chars). Throws on nullptr.
    std::string encodePublicKey(const ec_public_key *key);

    // base64 -> public key. Throws if it's not base64 or not a valid key.
    SignalPtr<ec_public_key> decodePublicKey(const std::string &base64, signal_context *context);

    // Our keys -> registration payload. Public parts only!
    RegisterKeysPayload toRegisterPayload(const GeneratedIdentity &identity);

    // Server response -> libsignal bundle for session_builder.
    SignalPtr<session_pre_key_bundle> toSessionPreKeyBundle(const PreKeyBundlePayload &payload,
                                                            signal_context *context);
}