#include "hmac.h"
#include "crypto_exception.h"
#include "openssl_error.h"
#include "openssl_raii.h"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include <string>

using namespace CryptoInternal;

Bytes CryptoUtils::hmacSha256(const Bytes &key, const Bytes &data)
{
    // Fetch the HMAC implementation.
    EvpMacPtr mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
    throwIfNull(mac.get(), "EVP_HMAC_fetch");
    
    // New MAC context.
    EvpMacCtxPtr ctx (EVP_MAC_CTX_new(mac.get()));
    throwIfNull(ctx.get(), "EVP_MAC_CTX_new");

    // Tell HMAC which hash to use inside (SHA-256).
    //   OSSL_PARAM params[] = {
    //       OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, const_cast<char*>("SHA256"), 0),
    //       OSSL_PARAM_construct_end()
    //   };
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, const_cast<char*>("SHA256"), 0),
        OSSL_PARAM_construct_end()
    };


    // Init with the key.
    // Gotcha: with key == nullptr and length 0 EVP_MAC_init fails, but any non-null pointer works.
    // An empty key is allowed by the RFC, so we pass a dummy non-null pointer in that case.
    
    static const uint8_t kDummy = 0;
    const uint8_t *key_ptr = key.empty() ? &kDummy : key.data();
    throwIfFailed(EVP_MAC_init(ctx.get(), key_ptr, key.size(), params), "EVP_MAC_init");

    // Feed the data (an empty message is fine).

    if (!data.empty())
    {
        throwIfFailed(EVP_MAC_update(ctx.get(), data.data(), data.size()), "EVP_MAC_Update");
    }
    // Get the result out.
    //   Bytes out(kHmacSha256Len);
    //   size_t outLen = 0;
    //   EVP_MAC_final(ctx, out.data(), &outLen, out.size())
    // Should always be 32 bytes - throw if not.
    Bytes out(kHmacSha256Len);
    size_t outLen = 0;
     
    throwIfFailed(EVP_MAC_final(ctx.get(), out.data(), &outLen, out.size()), "EVP_MAC_final");
    if (outLen != kHmacSha256Len)
    {
        throw CryptoException ("EVP_MAC_final returned unexpected length: "+std::to_string(outLen));
    }
    return out;
}


CryptoUtils::HmacSha256::HmacSha256(const Bytes &key)
{
    EvpMacPtr mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
    throwIfNull(mac.get(), "EVP_MAC_fetch");
    m_ctx.reset(EVP_MAC_CTX_new(mac.get()));
    throwIfNull(m_ctx.get(), "EVP_MAC_CTX_new");
    OSSL_PARAM params[] = {
    OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, const_cast<char*>("SHA256"), 0),
    OSSL_PARAM_construct_end()
    };

    static const uint8_t kDummy = 0;
    const uint8_t *key_ptr = key.empty() ? &kDummy : key.data();
    throwIfFailed(EVP_MAC_init(m_ctx.get(), key_ptr, key.size(), params), "EVP_MAC_init");
}

void CryptoUtils::HmacSha256::update(const uint8_t *data, size_t len)
{
    if (m_finished) // after final we are dont update anything/ final is final
    {
        throw CryptoException("HmacSha256: update after final");
    }
    
    if (len == 0) // if len == 0, nothing changed (hmac - is allowed zero length)
    {
        return;
    }

    // if length is available, but data is not exist
    if(data == nullptr)
    {
        throw CryptoException("HmacSha256: null data");
    }

    throwIfFailed(EVP_MAC_update(m_ctx.get(), data, len), "EVP_MAC_update");
}

Bytes CryptoUtils::HmacSha256::final()
{
    if (m_finished)
    {
        throw CryptoException("HmacSha256: final call has been twice");
    }

    Bytes mac(kHmacSha256Len);
    size_t macLen = 0;
     
    throwIfFailed(EVP_MAC_final(m_ctx.get(), mac.data(), &macLen, mac.size()), "EVP_MAC_final");
    if (macLen != kHmacSha256Len)
    {
        throw CryptoException ("EVP_MAC_final returned unexpected length: "+std::to_string(macLen));
    }

    m_finished = true;
    return mac;
}

bool CryptoUtils::hmacSha256Verify(const Bytes &key, const Bytes &data, const Bytes &expectedMac)
{

    // Wrong length -> not our MAC. The tag length isn't a secret, so returning early is fine.
    if(expectedMac.size() != kHmacSha256Len)
    {
        return false;
    }
    // 2) Bytes actual = hmacSha256(key, data);
    Bytes actual = hmacSha256(key, data);
    // 3) return CRYPTO_memcmp(actual.data(), expectedMac.data(), kHmacSha256Len) == 0;
    // Constant-time compare (CRYPTO_memcmp): a plain == would stop at the first differing byte
    // and leak through timing how much of the MAC was right.
    return CRYPTO_memcmp(actual.data(), expectedMac.data(), kHmacSha256Len) == 0;
}   