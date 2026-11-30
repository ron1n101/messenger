#include "diffie_helman.h"
#include "openssl/dh.h"
#include "openssl_raii.h"
#include "openssl_error.h"

using namespace CryptoInternal;

Bytes CryptoUtils::generateSharedSecret(const Bytes &privateKey, const Bytes &peerPublicKey)
{
    // 1. Wrap my private key into an EVP_PKEY (X25519).
    EvpPkeyPtr privateKeyObj(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, privateKey.data(), privateKey.size()));
    throwIfNull(privateKeyObj.get(), "EVP_PKEY_new_raw_private_key");




    // 2. Same for the peer's public key.
    EvpPkeyPtr peerPublicKeyObj(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peerPublicKey.data(), peerPublicKey.size()));
    throwIfNull(peerPublicKeyObj.get(), "EVP_PKEY_new_raw_public_key");




    // 3. Derive context for my key.
    EvpPkeyCtxPtr ctx_key(EVP_PKEY_CTX_new(privateKeyObj.get(), nullptr));
    throwIfNull(ctx_key.get(), "EVP_PKEY_CTX_new");




    // 4. Switch it into "derive" mode, i.e. compute a shared secret.
    //    (EVP_PKEY_derive_init)
    throwIfFailed(EVP_PKEY_derive_init(ctx_key.get()), "EVP_PKEY_derive_init");



    
    // 5. Tell it who the peer is.
    throwIfFailed(EVP_PKEY_derive_set_peer(ctx_key.get(), peerPublicKeyObj.get()), "EVP_PKEY_derive_set_peer");



    // 6. First call with a null buffer just returns the output size.
    size_t secretLen = 0;
    throwIfFailed(EVP_PKEY_derive(ctx_key.get(), nullptr, &secretLen ), "EVP_PKEY_derive (get length)");



    
    // 7. Second call does the real work.
    Bytes secret(secretLen);
    throwIfFailed(EVP_PKEY_derive(ctx_key.get(), secret.data(), &secretLen), "EVP_PKEY_derive");


    

    // 8. Done.
    return secret;
}