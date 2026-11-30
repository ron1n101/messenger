#include "core/keybundle_adapter.h"
#include "crypto/base64.h"
#include "crypto/crypto_exception.h"
#include <memory>

namespace {
    using SignalBufferPtr = std::unique_ptr<signal_buffer, decltype(&signal_buffer_free)>;
}

std::string KeyBundleAdapter::encodePublicKey(const ec_public_key *key)
{
    // No key, nothing to encode.
    if (!key)
    {
        throw CryptoException ("encodePublicKey: key is null");
    }

    // Serialize to 33 bytes (0x05 type byte + 32-byte key).
    signal_buffer *raw = nullptr;
    if (ec_public_key_serialize(&raw, key) < 0)
    {
        throw CryptoException("encodePublicKey: serialize failed");
    }


    // signal_buffer frees itself through the wrapper.
    SignalBufferPtr buffer (raw, signal_buffer_free);

    // Buffer -> Bytes -> base64.
    return CryptoUtils::base64Encode(Bytes(signal_buffer_data(buffer.get()), signal_buffer_data(buffer.get()) + signal_buffer_len(buffer.get())));

}

SignalPtr<ec_public_key> KeyBundleAdapter::decodePublicKey(const std::string &base64, signal_context *context)
{
    // base64 -> bytes (throws on a broken string).
    const Bytes bytes = CryptoUtils::base64Decode(base64);

    // Bytes -> key. curve_decode_point checks the length and the 0x05 type byte for us.
    ec_public_key *raw = nullptr;
    if(curve_decode_point(&raw, bytes.data(), bytes.size(), context ) < 0)
    {
        throw CryptoException("decodePublicKey: invalid public key");
    }
    return SignalPtr<ec_public_key>(raw, SignalUnref());
}

RegisterKeysPayload KeyBundleAdapter::toRegisterPayload(const GeneratedIdentity &identity)
{
    // Both the identity key and the signed prekey are required.
    if (!identity.identityKeyPair || !identity.signedPreKey)
    {
        throw CryptoException("toRegisterPayload: identity is incomplete");
    }

    RegisterKeysPayload payload;

    // Identity key: only the public half goes to the server.
    payload.identityKeyPublic = encodePublicKey(ratchet_identity_key_pair_get_public(identity.identityKeyPair.get()));
    
    // Registration id is just copied.
    payload.registrationId = identity.registrationId;

    // Signed prekey: id, public key and signature.
    const session_signed_pre_key *signedPreKey = identity.signedPreKey.get();


    payload.signedPreKey.keyId = session_signed_pre_key_get_id(signedPreKey);
    payload.signedPreKey.publicKey = encodePublicKey(ec_key_pair_get_public(session_signed_pre_key_get_key_pair(signedPreKey)));

    // The signature is plain bytes (64 of them), not a key, so it goes straight to base64.
    const uint8_t *signature = session_signed_pre_key_get_signature(signedPreKey);
    payload.signedPreKey.signature = CryptoUtils::base64Encode(Bytes(signature, signature + session_signed_pre_key_get_signature_len(signedPreKey)));
    
    // One-time prekeys.
    payload.oneTimePreKeys.reserve(identity.oneTimePreKeys.size());

    for (const auto &preKey : identity.oneTimePreKeys)
    {
        OneTimePreKeyPayload item;
        item.keyId = session_pre_key_get_id(preKey.get());
        item.publicKey = encodePublicKey(ec_key_pair_get_public(session_pre_key_get_key_pair(preKey.get())));
        payload.oneTimePreKeys.push_back(item);
    }

    return payload;
}

SignalPtr<session_pre_key_bundle> KeyBundleAdapter::toSessionPreKeyBundle(
    const PreKeyBundlePayload &payload, signal_context *context)
{
    if (!context)
    {
        throw CryptoException("toSessionPreKeyBundle: context is null");
    }
    // Decode the required parts. Any bad field throws from decodePublicKey/base64Decode.
    SignalPtr<ec_public_key> identityKey = decodePublicKey(payload.identityKey, context);
    SignalPtr<ec_public_key> signedPreKey = decodePublicKey(payload.signedPreKey.publicKey, context);
    const Bytes signature = CryptoUtils::base64Decode(payload.signedPreKey.signature);

    // The one-time prekey is optional: the server may have run out of them.
    // Without it the pointer stays empty and the id is 0 - that's how libsignal knows.
    SignalPtr<ec_public_key> oneTimePreKey;
    uint32_t oneTimePreKeyId = 0;



    if (payload.oneTimePreKey)
    {
        oneTimePreKey = decodePublicKey(payload.oneTimePreKey ->publicKey, context);
        oneTimePreKeyId = payload.oneTimePreKey->keyId;
    }
    // Build the bundle. libsignal takes its own references to the keys,
    // so our wrappers can release theirs normally.
    session_pre_key_bundle *raw = nullptr;

    if (session_pre_key_bundle_create(&raw, payload.registrationId, payload.deviceId, oneTimePreKeyId, oneTimePreKey.get(),
                                      payload.signedPreKey.keyId, signedPreKey.get(),
                                      signature.data(), signature.size(),
                                      identityKey.get()) < 0)
    {
        throw CryptoException("toSessionPreKeyBundle: session_pre_key_bundle_create failed");
    }
    return SignalPtr<session_pre_key_bundle>(raw, SignalUnref());
}