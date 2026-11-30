#include "sha512.h"
#include "crypto_exception.h"
#include "openssl_error.h"
#include <openssl/evp.h>
#include <string>

using namespace CryptoInternal;

CryptoUtils::Sha512::Sha512()
{
    
    // Fetch SHA-512 from the default provider.
    m_md.reset(EVP_MD_fetch(nullptr, "SHA512", nullptr));
    throwIfNull(m_md.get(), "EVP_MD_fetch");


    // Digest context.
    m_ctx.reset(EVP_MD_CTX_new());
    // Get it ready for the first message.
    throwIfNull(m_ctx.get(), "EVP_MD_CTX_new");
    restart();
}


void CryptoUtils::Sha512::restart()
{
    // Reset the context so the next digest starts clean.
    throwIfFailed(EVP_DigestInit_ex(m_ctx.get(), m_md.get(), nullptr), "EVP_DigestInit_ex");
}

void CryptoUtils::Sha512::update(const uint8_t *data, size_t len)
{
    if (len == 0)
    {
        return;
    }
    if (data == nullptr)
    {
        throw CryptoException("SHA-512: data is null");
    }
    throwIfFailed(EVP_DigestUpdate(m_ctx.get(), data, len), "EVP_DigestUpdate");
}

Bytes CryptoUtils::Sha512::final()
{
    // Room for the result.
    Bytes digest (kSha512Len);
    unsigned int digestLen = 0;
    
    // Finish and read the digest.
    throwIfFailed(EVP_DigestFinal_ex(m_ctx.get(), digest.data(), &digestLen), "EVP_DigestFinal_ex");
    
    // Sanity check the length.
    if (digestLen != kSha512Len)
    {
        // throw CryptoException(std::to_string(digestLen));
        throw CryptoException("SHA-512: unexpected digest length: " + std::to_string(digestLen));
    }
    // Ready for the next one.
    restart();

    return digest;
}

Bytes CryptoUtils::sha512(const Bytes &data)
{
    CryptoUtils::Sha512 hasher;
    hasher.update(data.data(), data.size());
    return hasher.final();
}