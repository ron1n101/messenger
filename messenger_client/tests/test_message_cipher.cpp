#include "catch_amalgamated.hpp"
#include "core/message_cipher.h"
#include "core/session_establisher.h"
#include "core/protocol_store_context.h"
#include "core/signal_exception.h"
#include "core/key_generation_service.h"
#include "core/keybundle_adapter.h"
#include "core/store/in_memory_session_store.h"
#include "core/store/in_memory_identity_store.h"
#include "core/store/in_memory_prekey_store.h"
#include "crypto/signal_context_manager.h"
#include "crypto/crypto_exception.h"

#include <memory>
#include <string>

// A full Alice <-> Bob conversation through the real Signal Protocol:
// X3DH (session_builder) + Double Ratchet (session_cipher).

namespace {
    signal_context *appContext()
    {
        REQUIRE(SignalContextManager::instance().initialize());
        return SignalContextManager::instance().rawContext();
    }

    Bytes text(const std::string &value) { return Bytes(value.begin(), value.end()); }

    // One participant: keys + all four stores + store context + cipher.
    // Field order matters: everything the store context points to is declared BEFORE it,
    // so it gets destroyed AFTER it.
    struct Party
    {
        std::string name;
        GeneratedIdentity identity;
        InMemorySessionStore sessions;
        InMemoryPreKeyStore preKeys;
        std::unique_ptr<InMemoryIdentityStore> identities;
        std::unique_ptr<ProtocolStoreContext> stores;
        std::unique_ptr<MessageCipher> cipher;

        Party(const std::string &partyName, KeyGenerationService &generator, unsigned int preKeyCount)
            : name(partyName), identity(generator.generateNewIdentity(preKeyCount))
        {
            identities = std::make_unique<InMemoryIdentityStore>(identity.identityKeyPair.get(), identity.registrationId);
            stores = std::make_unique<ProtocolStoreContext>(appContext(), sessions, *identities, &preKeys);
            // Our prekeys go into the store - that's where session_cipher finds them on the receiving side.
            stores->savePreKeys(identity);
            cipher = std::make_unique<MessageCipher>(appContext(), *stores);
        }

        // The "server" response with this participant's bundle.
        PreKeyBundlePayload bundlePayload(bool withOneTimeKey) const
        {
            const RegisterKeysPayload uploaded = KeyBundleAdapter::toRegisterPayload(identity);
            PreKeyBundlePayload response;
            response.registrationId = uploaded.registrationId;
            response.identityKey = uploaded.identityKeyPublic;
            response.signedPreKey = uploaded.signedPreKey;
            if (withOneTimeKey)
            {
                response.oneTimePreKey = uploaded.oneTimePreKeys.front();
            }
            return response;
        }

        // X3DH: start a session with `other` using its bundle.
        void startSessionWith(const Party &other, bool withOneTimeKey = true)
        {
            SignalPtr<session_pre_key_bundle> bundle =
                KeyBundleAdapter::toSessionPreKeyBundle(other.bundlePayload(withOneTimeKey), appContext());
            SessionEstablisher establisher(appContext(), *stores);
            establisher.establishSession(other.name, 1, bundle.get());
        }

        EncryptedMessage send(const Party &to, const std::string &message)
        {
            return cipher->encrypt(to.name, 1, text(message));
        }

        std::string receive(const Party &from, const EncryptedMessage &message)
        {
            const Bytes plain = cipher->decrypt(from.name, 1, message);
            return std::string(plain.begin(), plain.end());
        }
    };
}

// =====================================================================
// 1. Prekey store
// =====================================================================
TEST_CASE("PreKey store follows the libsignal contracts", "[prekey_store]")
{
    InMemoryPreKeyStore preKeys;
    signal_protocol_pre_key_store store = preKeys.toPreKeyStore();
    REQUIRE(store.user_data == &preKeys);
    REQUIRE(store.destroy_func == nullptr);

    // Not found -> SG_ERR_INVALID_KEY_ID (not 0 like for sessions!).
    signal_buffer *record = nullptr;
    REQUIRE(store.load_pre_key(&record, 7, store.user_data) == SG_ERR_INVALID_KEY_ID);
    REQUIRE(record == nullptr);
    REQUIRE(store.contains_pre_key(7, store.user_data) == 0);

    Bytes data = {1, 2, 3};
    REQUIRE(store.store_pre_key(7, data.data(), data.size(), store.user_data) == SG_SUCCESS);
    REQUIRE(store.contains_pre_key(7, store.user_data) == 1);

    // Found -> SG_SUCCESS (0) and a new buffer.
    REQUIRE(store.load_pre_key(&record, 7, store.user_data) == SG_SUCCESS);
    std::unique_ptr<signal_buffer, decltype(&signal_buffer_bzero_free)> loaded(record, signal_buffer_bzero_free);
    REQUIRE(Bytes(signal_buffer_data(loaded.get()), signal_buffer_data(loaded.get()) + signal_buffer_len(loaded.get())) == data);

    REQUIRE(store.remove_pre_key(7, store.user_data) == SG_SUCCESS);
    REQUIRE(store.contains_pre_key(7, store.user_data) == 0);
    // Removing something that isn't there is also a success.
    REQUIRE(store.remove_pre_key(7, store.user_data) == SG_SUCCESS);
}

TEST_CASE("Signed prekeys are kept separately from one-time prekeys", "[prekey_store]")
{
    InMemoryPreKeyStore preKeys;
    signal_protocol_pre_key_store oneTime = preKeys.toPreKeyStore();
    signal_protocol_signed_pre_key_store signedStore = preKeys.toSignedPreKeyStore();
    REQUIRE(signedStore.user_data == &preKeys);

    Bytes data = {9};
    REQUIRE(signedStore.store_signed_pre_key(1, data.data(), data.size(), signedStore.user_data) == SG_SUCCESS);
    REQUIRE(signedStore.contains_signed_pre_key(1, signedStore.user_data) == 1);

    // Signed prekey #1 and one-time prekey #1 are DIFFERENT keys.
    REQUIRE(oneTime.contains_pre_key(1, oneTime.user_data) == 0);
    REQUIRE(preKeys.signedPreKeyCount() == 1);
    REQUIRE(preKeys.preKeyCount() == 0);
}

TEST_CASE("savePreKeys puts the generated keys into the store", "[prekey_store]")
{
    KeyGenerationService generator(appContext());
    Party bob("bob", generator, 5);
    REQUIRE(bob.preKeys.preKeyCount() == 5);
    REQUIRE(bob.preKeys.signedPreKeyCount() == 1);
}

// =====================================================================
// 2. Conversation
// =====================================================================
TEST_CASE("Alice and Bob exchange messages end-to-end", "[cipher]")
{
    KeyGenerationService generator(appContext());
    Party alice("alice", generator, 1);
    Party bob("bob", generator, 3);

    alice.startSessionWith(bob);

    // Alice's first message is special: a PreKeySignalMessage (type 3).
    const EncryptedMessage first = alice.send(bob, "Hi Bob!");
    REQUIRE(first.type == MessageCipher::kPreKeyMessage);
    REQUIRE(first.body != text("Hi Bob!"));

    // Bob has no session yet - decrypting the first message creates it.
    REQUIRE_FALSE(bob.stores->hasSession("alice", 1));
    REQUIRE(bob.receive(alice, first) == "Hi Bob!");
    REQUIRE(bob.stores->hasSession("alice", 1));

    // The one-time prekey Alice used is gone from Bob's store.
    REQUIRE(bob.preKeys.preKeyCount() == 2);

    // Bob's reply is already a normal message (type 2).
    const EncryptedMessage reply = bob.send(alice, "Hi Alice!");
    REQUIRE(reply.type == MessageCipher::kSignalMessage);
    REQUIRE(alice.receive(bob, reply) == "Hi Alice!");

    // After getting a reply, Alice switches to normal messages too.
    const EncryptedMessage next = alice.send(bob, "How are you?");
    REQUIRE(next.type == MessageCipher::kSignalMessage);
    REQUIRE(bob.receive(alice, next) == "How are you?");
}

TEST_CASE("Session works without a one-time prekey", "[cipher]")
{
    KeyGenerationService generator(appContext());
    Party alice("alice", generator, 1);
    Party bob("bob", generator, 1);

    alice.startSessionWith(bob, false);
    const EncryptedMessage first = alice.send(bob, "no one-time key");
    REQUIRE(bob.receive(alice, first) == "no one-time key");
    // Bob's one-time prekey wasn't touched.
    REQUIRE(bob.preKeys.preKeyCount() == 1);
}

TEST_CASE("Every message has a different ciphertext", "[cipher]")
{
    // Double Ratchet: every message is encrypted with a NEW key.
    KeyGenerationService generator(appContext());
    Party alice("alice", generator, 1);
    Party bob("bob", generator, 1);
    alice.startSessionWith(bob);

    const EncryptedMessage one = alice.send(bob, "same text");
    const EncryptedMessage two = alice.send(bob, "same text");
    REQUIRE(one.body != two.body);

    REQUIRE(bob.receive(alice, one) == "same text");
    REQUIRE(bob.receive(alice, two) == "same text");
}

TEST_CASE("Messages delivered out of order are still decrypted", "[cipher]")
{
    KeyGenerationService generator(appContext());
    Party alice("alice", generator, 1);
    Party bob("bob", generator, 1);
    alice.startSessionWith(bob);

    const EncryptedMessage first = alice.send(bob, "1");
    REQUIRE(bob.receive(alice, first) == "1");
    const EncryptedMessage reply = bob.send(alice, "ok");
    REQUIRE(alice.receive(bob, reply) == "ok");

    const EncryptedMessage second = alice.send(bob, "2");
    const EncryptedMessage third = alice.send(bob, "3");
    // The third one arrives before the second.
    REQUIRE(bob.receive(alice, third) == "3");
    REQUIRE(bob.receive(alice, second) == "2");
}

TEST_CASE("Replayed message is rejected", "[cipher][security]")
{
    KeyGenerationService generator(appContext());
    Party alice("alice", generator, 1);
    Party bob("bob", generator, 1);
    alice.startSessionWith(bob);

    const EncryptedMessage first = alice.send(bob, "1");
    REQUIRE(bob.receive(alice, first) == "1");
    const EncryptedMessage reply = bob.send(alice, "ok");
    REQUIRE(alice.receive(bob, reply) == "ok");

    const EncryptedMessage message = alice.send(bob, "pay 100");
    REQUIRE(bob.receive(alice, message) == "pay 100");

    // An attacker sends the same message again.
    try
    {
        bob.receive(alice, message);
        FAIL("replayed message must be rejected");
    }
    catch (const SignalException &error)
    {
        REQUIRE(error.code() == SG_ERR_DUPLICATE_MESSAGE);
    }
}

TEST_CASE("Tampered message is rejected", "[cipher][security]")
{
    KeyGenerationService generator(appContext());
    Party alice("alice", generator, 1);
    Party bob("bob", generator, 1);
    alice.startSessionWith(bob);

    const EncryptedMessage first = alice.send(bob, "1");
    REQUIRE(bob.receive(alice, first) == "1");
    const EncryptedMessage reply = bob.send(alice, "ok");
    REQUIRE(alice.receive(bob, reply) == "ok");

    EncryptedMessage tampered = alice.send(bob, "secret");
    // Flip a byte in the middle (inside the ciphertext); the MAC at the end won't match.
    tampered.body[tampered.body.size() / 2] ^= 0x01;
    REQUIRE_THROWS_AS(bob.receive(alice, tampered), SignalException);
}

TEST_CASE("Third party cannot decrypt", "[cipher][security]")
{
    KeyGenerationService generator(appContext());
    Party alice("alice", generator, 1);
    Party bob("bob", generator, 1);
    Party eve("eve", generator, 1);
    alice.startSessionWith(bob);

    const EncryptedMessage first = alice.send(bob, "for Bob only");
    // Eve got hold of the message (say, on the server), but she doesn't have the keys.
    REQUIRE_THROWS_AS(eve.receive(alice, first), SignalException);
    // Bob can read it.
    REQUIRE(bob.receive(alice, first) == "for Bob only");
}

TEST_CASE("MessageCipher rejects bad arguments", "[cipher][negative]")
{
    KeyGenerationService generator(appContext());
    Party alice("alice", generator, 1);
    Party bob("bob", generator, 1);

    // No session, no encryption.
    try
    {
        alice.send(bob, "too early");
        FAIL("encrypt without session must fail");
    }
    catch (const SignalException &error)
    {
        REQUIRE(error.code() == SG_ERR_NO_SESSION);
    }

    alice.startSessionWith(bob);
    REQUIRE_THROWS_AS(alice.cipher->encrypt("", 1, text("x")), CryptoException);

    EncryptedMessage unknownType;
    unknownType.type = 7;
    unknownType.body = text("whatever");
    REQUIRE_THROWS_AS(bob.cipher->decrypt("alice", 1, unknownType), CryptoException);

    EncryptedMessage empty;
    empty.type = MessageCipher::kSignalMessage;
    REQUIRE_THROWS_AS(bob.cipher->decrypt("alice", 1, empty), CryptoException);

    EncryptedMessage garbage;
    garbage.type = MessageCipher::kPreKeyMessage;
    garbage.body = text("definitely not protobuf");
    REQUIRE_THROWS_AS(bob.cipher->decrypt("alice", 1, garbage), SignalException);

    REQUIRE_THROWS_AS(MessageCipher(nullptr, *alice.stores), CryptoException);
}