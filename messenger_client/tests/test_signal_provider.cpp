#include "catch_amalgamated.hpp"
#include "crypto/signal_bridge.h"
#include "crypto/helper.h"   // bytesFromHex
#include "crypto/types.h"

// Public libsignal headers. They have extern "C" inside, so they can be
// included from C++ directly.
#include "curve.h"           // Curve25519 keys
#include "fingerprint.h"     // Safety Number
#include "hkdf.h"            // libsignal's own HKDF

#include <cstdlib>           // std::free
#include <cstring>           // std::memcmp
#include <memory>
#include <string>

namespace {
    // -----------------------------------------------------------------
    // RAII wrappers for libsignal objects,
    // so they get freed even if a REQUIRE fails in the middle of a test.
    // -----------------------------------------------------------------

    // signal_context is freed with signal_context_destroy.
    using SignalContextPtr = std::unique_ptr<signal_context, decltype(&signal_context_destroy)>;

    // Ref-counted objects (keys, fingerprint, hkdf_context).
    // SIGNAL_UNREF is a macro that calls signal_type_unref -
    // we call the function directly since a macro can't be a deleter.
    struct SignalUnref
    {
        void operator()(void *object) const
        {
            signal_type_unref(static_cast<signal_type_base *>(object));
        }
    };
    using EcPublicKeyPtr  = std::unique_ptr<ec_public_key, SignalUnref>;
    using EcKeyPairPtr    = std::unique_ptr<ec_key_pair, SignalUnref>;
    using FingerprintPtr  = std::unique_ptr<fingerprint, SignalUnref>;
    using HkdfContextPtr  = std::unique_ptr<hkdf_context, SignalUnref>;

    // The Safety Number generator has its own free function.
    using FingerprintGeneratorPtr =
        std::unique_ptr<fingerprint_generator, decltype(&fingerprint_generator_free)>;

    // Memory that libsignal malloc'ed is freed with free.
    struct CFree
    {
        void operator()(uint8_t *memory) const { std::free(memory); }
    };
    using CBytesPtr = std::unique_ptr<uint8_t, CFree>;

    // Creates a context and registers our provider in it.
    SignalContextPtr makeContextWithProvider()
    {
        signal_context *raw = nullptr;
        REQUIRE(signal_context_create(&raw, nullptr) == SG_SUCCESS);
        SignalContextPtr context(raw, signal_context_destroy);

        // provider is a local variable, which is fine:
        // signal_context_set_crypto_provider copies the struct (memcpy).
        signal_crypto_provider provider = SignalBridge::makeCryptoProvider();
        REQUIRE(signal_context_set_crypto_provider(context.get(), &provider) == SG_SUCCESS);

        return context;
    }
}

// =====================================================================
// 1. All fields are filled in
// =====================================================================
TEST_CASE("makeCryptoProvider fills every callback", "[provider]")
{
    const signal_crypto_provider provider = SignalBridge::makeCryptoProvider();

    // Check all 11 fields: libsignal itself only checks the 4 HMAC ones,
    // a missing SHA-512 or AES field would blow up much later.
    REQUIRE(provider.random_func != nullptr);

    REQUIRE(provider.hmac_sha256_init_func != nullptr);
    REQUIRE(provider.hmac_sha256_update_func != nullptr);
    REQUIRE(provider.hmac_sha256_final_func != nullptr);
    REQUIRE(provider.hmac_sha256_cleanup_func != nullptr);

    REQUIRE(provider.sha512_digest_init_func != nullptr);
    REQUIRE(provider.sha512_digest_update_func != nullptr);
    REQUIRE(provider.sha512_digest_final_func != nullptr);
    REQUIRE(provider.sha512_digest_cleanup_func != nullptr);

    REQUIRE(provider.encrypt_func != nullptr);
    REQUIRE(provider.decrypt_func != nullptr);

    // we don't need user_data
    REQUIRE(provider.user_data == nullptr);
}

// =====================================================================
// 2. libsignal accepts our provider and rejects an incomplete one
// =====================================================================
TEST_CASE("signal_context accepts our provider and rejects an incomplete one", "[provider]")
{
    // The full provider is accepted (REQUIRE is inside makeContextWithProvider).
    SignalContextPtr context = makeContextWithProvider();
    REQUIRE(context != nullptr);

    // A provider without HMAC init must be rejected.
    signal_crypto_provider broken = SignalBridge::makeCryptoProvider();
    broken.hmac_sha256_init_func = nullptr;
    REQUIRE(signal_context_set_crypto_provider(context.get(), &broken) == SG_ERR_INVAL);
}

// =====================================================================
// 3. libsignal's HKDF running on our HMAC = RFC 5869 Test Case 1
// =====================================================================
TEST_CASE("libsignal HKDF over our HMAC matches RFC 5869 TC1", "[provider][integration]")
{
    SignalContextPtr context = makeContextWithProvider();

    // Same vector as in test_kdf.cpp.
    const Bytes ikm(22, 0x0b);
    const Bytes salt = bytesFromHex("000102030405060708090a0b0c");
    const Bytes info = bytesFromHex("f0f1f2f3f4f5f6f7f8f9");
    const Bytes expectedOkm = bytesFromHex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    // Version 3 is the current protocol version.
    hkdf_context *rawHkdf = nullptr;
    REQUIRE(hkdf_create(&rawHkdf, 3, context.get()) == SG_SUCCESS);
    HkdfContextPtr hkdf(rawHkdf);

    // libsignal mallocs the output buffer and returns its length.
    uint8_t *rawOutput = nullptr;
    const ssize_t length = hkdf_derive_secrets(hkdf.get(), &rawOutput,
                                               ikm.data(), ikm.size(),
                                               salt.data(), salt.size(),
                                               info.data(), info.size(),
                                               42);
    CBytesPtr output(rawOutput);

    REQUIRE(length == 42);
    REQUIRE(Bytes(output.get(), output.get() + length) == expectedOkm);
}

// =====================================================================
// 4. libsignal's Safety Number running on our SHA-512 = reference value
// =====================================================================
TEST_CASE("libsignal fingerprint over our SHA-512 matches reference vector", "[provider][integration]")
{
    SignalContextPtr context = makeContextWithProvider();

    // Keys from libsignal's own tests/test_fingerprint.c.
    // 33 bytes: 0x05 is the key type (Curve25519), then 32 bytes of key.
    const Bytes aliceKeyBytes = bytesFromHex(
        "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868");
    const Bytes bobKeyBytes = bytesFromHex(
        "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b");
    const std::string expected = "300354477692869396892869876765458257569162576843440918079131";

    // Bytes -> libsignal key objects.
    ec_public_key *rawAliceKey = nullptr;
    REQUIRE(curve_decode_point(&rawAliceKey, aliceKeyBytes.data(), aliceKeyBytes.size(),
                               context.get()) == SG_SUCCESS);
    EcPublicKeyPtr aliceKey(rawAliceKey);

    ec_public_key *rawBobKey = nullptr;
    REQUIRE(curve_decode_point(&rawBobKey, bobKeyBytes.data(), bobKeyBytes.size(),
                               context.get()) == SG_SUCCESS);
    EcPublicKeyPtr bobKey(rawBobKey);

    // 5200 SHA-512 iterations (like Signal), format version 0.
    fingerprint_generator *rawGenerator = nullptr;
    REQUIRE(fingerprint_generator_create(&rawGenerator, 5200, 0, context.get()) == SG_SUCCESS);
    FingerprintGeneratorPtr generator(rawGenerator, fingerprint_generator_free);

    // Safety Number from Alice's side: her id and key, then Bob's.
    fingerprint *rawAliceFingerprint = nullptr;
    REQUIRE(fingerprint_generator_create_for(generator.get(),
                                             "+14152222222", aliceKey.get(),
                                             "+14153333333", bobKey.get(),
                                             &rawAliceFingerprint) == SG_SUCCESS);
    FingerprintPtr aliceFingerprint(rawAliceFingerprint);

    // From Bob's side the ids and keys swap places, and the 60 digits must match.
    fingerprint *rawBobFingerprint = nullptr;
    REQUIRE(fingerprint_generator_create_for(generator.get(),
                                             "+14153333333", bobKey.get(),
                                             "+14152222222", aliceKey.get(),
                                             &rawBobFingerprint) == SG_SUCCESS);
    FingerprintPtr bobFingerprint(rawBobFingerprint);

    // displayable is part of the fingerprint itself, no need to free it separately.
    const std::string aliceText =
        displayable_fingerprint_text(fingerprint_get_displayable(aliceFingerprint.get()));
    const std::string bobText =
        displayable_fingerprint_text(fingerprint_get_displayable(bobFingerprint.get()));

    REQUIRE(aliceText == expected);
    REQUIRE(bobText == expected);
}

// =====================================================================
// 5. Key generation on our random + shared secret
// =====================================================================
TEST_CASE("libsignal key generation uses our random and agreement works", "[provider][integration]")
{
    SignalContextPtr context = makeContextWithProvider();

    // curve_generate_key_pair calls our random callback for the private key.
    ec_key_pair *rawAlice = nullptr;
    REQUIRE(curve_generate_key_pair(context.get(), &rawAlice) == SG_SUCCESS);
    EcKeyPairPtr alice(rawAlice);

    ec_key_pair *rawBob = nullptr;
    REQUIRE(curve_generate_key_pair(context.get(), &rawBob) == SG_SUCCESS);
    EcKeyPairPtr bob(rawBob);

    // Two random keys can't be equal (compare returns 0 when they are).
    REQUIRE(ec_public_key_compare(ec_key_pair_get_public(alice.get()),
                                  ec_key_pair_get_public(bob.get())) != 0);

    // Diffie-Hellman: Alice's secret with Bob's public key must match
    // Bob's secret with Alice's public key.
    uint8_t *rawAliceShared = nullptr;
    const int aliceLength = curve_calculate_agreement(&rawAliceShared,
                                                      ec_key_pair_get_public(bob.get()),
                                                      ec_key_pair_get_private(alice.get()));
    CBytesPtr aliceShared(rawAliceShared);

    uint8_t *rawBobShared = nullptr;
    const int bobLength = curve_calculate_agreement(&rawBobShared,
                                                    ec_key_pair_get_public(alice.get()),
                                                    ec_key_pair_get_private(bob.get()));
    CBytesPtr bobShared(rawBobShared);

    REQUIRE(aliceLength == 32);
    REQUIRE(bobLength == 32);
    REQUIRE(std::memcmp(aliceShared.get(), bobShared.get(), 32) == 0);
}