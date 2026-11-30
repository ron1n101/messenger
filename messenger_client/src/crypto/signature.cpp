#include "signature.h"
#include "openssl_raii.h"
#include "openssl_error.h"
#include <openssl/evp.h>

using namespace CryptoInternal;

Bytes CryptoUtils::ed25519Sign(const Bytes &privateKey, const Bytes &message)
{
    // 1. Wrap the private key into an EVP_PKEY (Ed25519).
    
    EvpPkeyPtr privateKeyObj (EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, privateKey.data(), privateKey.size()));
    throwIfNull (privateKeyObj.get(), "EVP_PKEY_new_raw_private_key");

    // 2. Digest context (Ed25519 signs the message directly, no separate hash).

    EvpMdCtxPtr mdCtx (EVP_MD_CTX_new());
    throwIfNull (mdCtx.get(), "EVP_MD_CTX_new");

    // 3. Init for signing. The digest type is nullptr for Ed25519.
    throwIfFailed(EVP_DigestSignInit(mdCtx.get(), nullptr, nullptr, nullptr, privateKeyObj.get()), "EVP_DigestSignInit");

    // 4. First call: get the signature size.
    size_t signatureLen = 0;
    throwIfFailed(EVP_DigestSign(mdCtx.get(), nullptr, &signatureLen, message.data(), message.size()), "EVP_DigestSign (get signature length)");

    // 5. Second call: actually sign.
    Bytes signature (signatureLen);
    throwIfFailed(EVP_DigestSign(mdCtx.get(), signature.data(), &signatureLen, message.data(), message.size()), "EVP_DigestSign (sign message)");

    // 6. Done.
    signature.resize(signatureLen);
    return signature;
}

bool CryptoUtils::ed25519Verify(const Bytes &publicKey, const Bytes &message, const Bytes &signature)
{
    // 1. Wrap the public key into an EVP_PKEY.
    EvpPkeyPtr publicKeyObj (EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, publicKey.data(), publicKey.size()));
    throwIfNull (publicKeyObj.get(), "EVP_PKEY_new_raw_public_key");

    // 2. Digest context.
    EvpMdCtxPtr mdCtx(EVP_MD_CTX_new());
    throwIfNull (mdCtx.get(), "EVP_MD_CTX_new");

    // 3. Init for verifying.
    throwIfFailed(EVP_DigestVerifyInit(mdCtx.get(), nullptr, nullptr, nullptr, publicKeyObj.get()), "EVP_DigestVerifyInit");

    // 4. EVP_DigestVerify(mdCtx, signature.data(), signature.size(), message.data(), message.size())
    // EVP_DigestVerify has three outcomes: 1 = valid, 0 = signature doesn't match,
    // anything else = real error. A bad signature is a normal result (return false),
    // only a real error should throw, so throwIfFailed doesn't fit here.
    
    int ret = EVP_DigestVerify(mdCtx.get(), signature.data(), signature.size(), message.data(),  message.size());
    if (ret == 1)
    {
        return true;    // if sign correct
    }
    
    if (ret == 0)
    {
        return false;   // sign not correct
    }
    
    throwIfFailed(ret, "EVP_DigestVerify");
    return false;

}
