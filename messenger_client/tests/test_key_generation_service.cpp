#include "catch_amalgamated.hpp"
#include "core/key_generation_service.h"
#include "crypto/signal_context_manager.h"
#include "crypto/crypto_exception.h"
#include "crypto/types.h"

#include "curve.h"           // ec_public_key_serialize, curve_verify_signature

#include <memory>
#include <set>

namespace {
    using SignalBufferPtr = std::unique_ptr<signal_buffer, decltype(&signal_buffer_free)>;
    // For buffers with secrets: wipe before freeing.
    using SecretBufferPtr = std::unique_ptr<signal_buffer, decltype(&signal_buffer_bzero_free)>;

    // Shared app context.
    signal_context *appContext()
    {
        REQUIRE(SignalContextManager::instance().initialize());
        return SignalContextManager::instance().rawContext();
    }

    // Public key -> 33 bytes (0x05 + 32-byte Curve25519 key).
    Bytes serializePublicKey(const ec_public_key *key)
    {
        signal_buffer *raw = nullptr;
        REQUIRE(ec_public_key_serialize(&raw, key) == SG_SUCCESS);
        SignalBufferPtr buffer(raw, signal_buffer_free);
        const uint8_t *begin = signal_buffer_data(buffer.get());
        return Bytes(begin, begin + signal_buffer_len(buffer.get()));
    }

    // Is the signed prekey's public key really signed by this identity key?
    // The peer does exactly this check during X3DH.
    bool signedPreKeySignatureIsValid(const ratchet_identity_key_pair *identity,
                                      const session_signed_pre_key *signedPreKey)
    {
        const ec_key_pair *pair = session_signed_pre_key_get_key_pair(signedPreKey);
        const Bytes signedMessage = serializePublicKey(ec_key_pair_get_public(pair));

        // curve_verify_signature: 1 = valid, 0 = invalid, < 0 = error.
        return curve_verify_signature(ratchet_identity_key_pair_get_public(identity),
                                      signedMessage.data(), signedMessage.size(),
                                      session_signed_pre_key_get_signature(signedPreKey),
                                      session_signed_pre_key_get_signature_len(signedPreKey)) == 1;
    }
}

// =====================================================================
// 1. Identity key
// =====================================================================
TEST_CASE("Identity key pair is valid and survives serialization", "[keygen]")
{
    KeyGenerationService service(appContext());
    SignalPtr<ratchet_identity_key_pair> identity = service.generateIdentityKeyPair();
    REQUIRE(identity != nullptr);

    // Public key: 33 bytes, the first one is the key type 0x05 (Curve25519).
    const Bytes publicKey = serializePublicKey(ratchet_identity_key_pair_get_public(identity.get()));
    REQUIRE(publicKey.size() == 33);
    REQUIRE(publicKey[0] == 0x05);

    // Pair -> bytes -> pair, the way it would be saved to disk later.
    // The buffer holds the private key, so it's wiped when freed.
    signal_buffer *rawSerialized = nullptr;
    REQUIRE(ratchet_identity_key_pair_serialize(&rawSerialized, identity.get()) == SG_SUCCESS);
    SecretBufferPtr serialized(rawSerialized, signal_buffer_bzero_free);

    ratchet_identity_key_pair *rawRestored = nullptr;
    REQUIRE(ratchet_identity_key_pair_deserialize(&rawRestored,
                                                  signal_buffer_data(serialized.get()),
                                                  signal_buffer_len(serialized.get()),
                                                  appContext()) == SG_SUCCESS);
    SignalPtr<ratchet_identity_key_pair> restored(rawRestored);

    // The restored pair matches the original, both halves.
    REQUIRE(serializePublicKey(ratchet_identity_key_pair_get_public(restored.get())) == publicKey);
    REQUIRE(ec_private_key_compare(ratchet_identity_key_pair_get_private(identity.get()),
                                   ratchet_identity_key_pair_get_private(restored.get())) == 0);
}

TEST_CASE("Two identity key pairs are different", "[keygen]")
{
    KeyGenerationService service(appContext());
    SignalPtr<ratchet_identity_key_pair> first = service.generateIdentityKeyPair();
    SignalPtr<ratchet_identity_key_pair> second = service.generateIdentityKeyPair();

    REQUIRE(serializePublicKey(ratchet_identity_key_pair_get_public(first.get())) !=
            serializePublicKey(ratchet_identity_key_pair_get_public(second.get())));
}

// =====================================================================
// 2. Registration ID
// =====================================================================
TEST_CASE("Registration ID is in the allowed range", "[keygen]")
{
    KeyGenerationService service(appContext());
    std::set<uint32_t> seen;

    for (int attempt = 0; attempt < 20; ++attempt)
    {
        const uint32_t registrationId = service.generateRegistrationId();
        // libsignal's usual range: 1 to 16380.
        REQUIRE(registrationId >= 1);
        REQUIRE(registrationId <= 16380);
        seen.insert(registrationId);
    }

    // 20 random numbers out of 16380 can't all be the same.
    REQUIRE(seen.size() > 1);
}

// =====================================================================
// 3. One-time prekeys
// =====================================================================
TEST_CASE("One-time prekeys have sequential ids and unique keys", "[keygen]")
{
    KeyGenerationService service(appContext());
    const std::vector<SignalPtr<session_pre_key>> preKeys = service.generatePreKeys(1, 100);
    REQUIRE(preKeys.size() == 100);

    std::set<Bytes> publicKeys;
    for (size_t i = 0; i < preKeys.size(); ++i)
    {
        // ids are consecutive, starting at firstId = 1.
        REQUIRE(session_pre_key_get_id(preKeys[i].get()) == i + 1);

        const ec_key_pair *pair = session_pre_key_get_key_pair(preKeys[i].get());
        publicKeys.insert(serializePublicKey(ec_key_pair_get_public(pair)));
    }

    // All 100 public keys are different (a set only keeps unique values).
    REQUIRE(publicKeys.size() == 100);
}

TEST_CASE("Prekey ids wrap around after the maximum", "[keygen][edge]")
{
    KeyGenerationService service(appContext());

    // The max id is 0xFFFFFE. After that numbering wraps back to 1.
    const std::vector<SignalPtr<session_pre_key>> preKeys = service.generatePreKeys(0xFFFFFD, 3);
    REQUIRE(preKeys.size() == 3);
    REQUIRE(session_pre_key_get_id(preKeys[0].get()) == 0xFFFFFD);
    REQUIRE(session_pre_key_get_id(preKeys[1].get()) == 0xFFFFFE);
    REQUIRE(session_pre_key_get_id(preKeys[2].get()) == 1);
}

TEST_CASE("generatePreKeys rejects bad arguments", "[keygen][negative]")
{
    KeyGenerationService service(appContext());

    REQUIRE_THROWS_AS(service.generatePreKeys(1, 0), CryptoException);          // zero keys
    REQUIRE_THROWS_AS(service.generatePreKeys(0, 5), CryptoException);          // there's no id 0
    REQUIRE_THROWS_AS(service.generatePreKeys(0xFFFFFF, 5), CryptoException);   // above the max
}

// =====================================================================
// 4. Signed prekey
// =====================================================================
TEST_CASE("Signed prekey is signed by the identity key", "[keygen]")
{
    KeyGenerationService service(appContext());
    SignalPtr<ratchet_identity_key_pair> identity = service.generateIdentityKeyPair();
    SignalPtr<ratchet_identity_key_pair> stranger = service.generateIdentityKeyPair();

    SignalPtr<session_signed_pre_key> signedPreKey = service.generateSignedPreKey(identity.get(), 42);
    REQUIRE(signedPreKey != nullptr);

    REQUIRE(session_signed_pre_key_get_id(signedPreKey.get()) == 42);
    REQUIRE(session_signed_pre_key_get_signature_len(signedPreKey.get()) == 64);

    // Timestamp is in milliseconds; 1 700 000 000 000 ms is November 2023.
    REQUIRE(session_signed_pre_key_get_timestamp(signedPreKey.get()) > 1700000000000ULL);

    // The signature checks out with the owner's key and NOT with someone else's.
    REQUIRE(signedPreKeySignatureIsValid(identity.get(), signedPreKey.get()));
    REQUIRE_FALSE(signedPreKeySignatureIsValid(stranger.get(), signedPreKey.get()));
}

TEST_CASE("generateSignedPreKey rejects a null identity", "[keygen][negative]")
{
    KeyGenerationService service(appContext());
    REQUIRE_THROWS_AS(service.generateSignedPreKey(nullptr, 1), CryptoException);
}

// =====================================================================
// 5. Everything together
// =====================================================================
TEST_CASE("generateNewIdentity produces a complete key set", "[keygen]")
{
    KeyGenerationService service(appContext());
    const GeneratedIdentity identity = service.generateNewIdentity(10);

    REQUIRE(identity.identityKeyPair != nullptr);
    REQUIRE(identity.registrationId >= 1);
    REQUIRE(identity.signedPreKey != nullptr);
    REQUIRE(identity.oneTimePreKeys.size() == 10);

    // The signed prekey is signed by this set's own identity key.
    REQUIRE(signedPreKeySignatureIsValid(identity.identityKeyPair.get(), identity.signedPreKey.get()));
}

TEST_CASE("KeyGenerationService rejects a null context", "[keygen][negative]")
{
    REQUIRE_THROWS_AS(KeyGenerationService(nullptr), CryptoException);
}