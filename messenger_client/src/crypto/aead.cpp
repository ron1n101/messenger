#include "aead.h"
#include "aead_internal.h"
#include "keys.h"
#include "secure_memory.h"
#include "openssl_raii.h"
#include "openssl_error.h"
#include <openssl/evp.h>
#include <utility>

using namespace CryptoInternal;

namespace {
    constexpr size_t kKeyLen = 32;
    constexpr size_t kIvLen = 12;
    constexpr size_t kTagLen = 16;
}


CryptoUtils::AeadCipherText CryptoInternal::aesGcmEncryptWithIv(
    const Bytes &key, const Bytes &iv, const Bytes &plainText, const Bytes &aad
)
{
    // Check key and IV sizes first, before OpenSSL gets anything.
    if (key.size() != kKeyLen) {
        throw CryptoException("Invalid key length");
    }

    if (iv.size() != kIvLen) {
        throw CryptoException("Invalid IV length");
    }
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    throwIfNull(ctx.get(), "Create EVP_CIPHER_CTX_new");

    // Init happens in three calls: pick the cipher, set the IV length, then give it key + IV.
    throwIfFailed(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "Created (EVP_AES_256_GCM) EV_EncryptInit_ex");
    
    throwIfFailed(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, kIvLen, nullptr), "Created (set aead, ivlen)EVP_CIPHER_CTX_ctrl failed");
    
    throwIfFailed(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()), "Created: (init key and IV) EVP_EncryptInit_ex failed");
    // The IV length has to be set before the IV itself, that's why it's split up like this.

    // AAD goes through EncryptUpdate with out == nullptr - that's how OpenSSL tells AAD apart from data.

    
    // alternative way (for small aad)
    // Need to write for large aad code. At now, i coded only for small aad. (To improve)
    if (!aad.empty())
    {
        int aadWritten = 0;
        throwIfFailed(EVP_EncryptUpdate(ctx.get(), nullptr, &aadWritten, aad.data(), static_cast<int>(aad.size())), "EVP_EncryptUpdate failed");
    }
    
    
    // Encrypt. EncryptUpdate takes int lengths, so huge inputs are rejected above (INT_MAX check).
    Bytes cipherText(plainText.size() + EVP_MAX_BLOCK_LENGTH); // GCM doesn't pad, but a bit of extra room costs nothing
    int written = 0;
    if(!plainText.empty())
    {
        throwIfFailed(EVP_EncryptUpdate(ctx.get(), cipherText.data(), &written, plainText.data(), static_cast<int>(plainText.size())), "EVP_EncryptUpdate failed");
    }
    
    // Final is required even though GCM writes 0 bytes here.
    // throwIfFailed(EVP_EncryptFinal_ex(ctx.get(), cipherText.data(), nullptr), "EVP_EncryptFinal_ex failed");
    int finalWritten = 0;   // bytes written by Final
    throwIfFailed(EVP_EncryptFinal_ex(ctx.get(), cipherText.data() + written, &finalWritten), "EVP_EncryptFinal_ex failed"); // Final continues right after what Update wrote
    cipherText.resize(static_cast<size_t> (written + finalWritten)); // trim the spare room

    // The tag is only available after Final.
    Bytes tag(kTagLen); // 16 bytes for AES-GCM
    throwIfFailed(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, kTagLen, tag.data()), "EVP_CIPHER_CTX_ctrl failed"); 
    return CryptoUtils::AeadCipherText{iv, std::move(cipherText), std::move(tag)}; // move, no need to copy the buffers
}

CryptoUtils::AeadCipherText CryptoUtils::aesGcmEncrypt(const Bytes &key, const Bytes &plainText, const Bytes &aad)
{
    // 1) iv = secureRandomBytes(kIvLen)
    // generate a fresh random IV and encrypt with it
    Bytes iv = secureRandomBytes(kIvLen);
    return aesGcmEncryptWithIv(key, iv, plainText, aad);
}

Bytes CryptoUtils::aesGcmDecrypt(const Bytes &key, const AeadCipherText &cipherText, const Bytes &aad)
{
    
    // Same checks as in encrypt, plus the tag length.
    if (key.size() != kKeyLen)
    {
        throw CryptoException ("Invalid key length");
    }
    else if (cipherText.iv.size() != kIvLen)
    {
        throw CryptoException ("Invalid IV Length");
    }
    else if (cipherText.tag.size() != kTagLen)
    {
        throw CryptoException ("Invalid tag length");
    }

    // Context, init and AAD - same as encrypt, just the Decrypt* functions.
    EvpCipherCtxPtr ctx (EVP_CIPHER_CTX_new());
    throwIfNull(ctx.get(), "EVP_CIPHER_CTX_new failed");

    throwIfFailed(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "EVP_DecryptInit_ex failed");
    throwIfFailed(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, kIvLen, nullptr), "EVP_CIPHER_CTX_ctrl failed");
    throwIfFailed(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), cipherText.iv.data()), "EVP_DecryptInit_ex failed");

    if (!aad.empty())
    {
        int aadWritten = 0;
        throwIfFailed(EVP_DecryptUpdate(ctx.get(), nullptr, &aadWritten, aad.data(), static_cast<int>(aad.size())), "EVP_DecryptUpdate failed");
    }
    Bytes plainText(cipherText.cipherText.size() + EVP_MAX_BLOCK_LENGTH); // same spare room as in encrypt
    WipeOut guard(plainText); // wipes the buffer on any exit, including throw
    int written = 0;
    
    if (!cipherText.cipherText.empty())
    {
        throwIfFailed(EVP_DecryptUpdate(ctx.get(), plainText.data(), &written, cipherText.cipherText.data(), static_cast<int>(cipherText.cipherText.size())), "EVP_DecryptUpdate failed");
    }
    // The expected tag must be set before Final.
    // ctrl() wants a non-const void*, but it only reads the tag, so the const_cast is safe.
    throwIfFailed(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, kTagLen, const_cast<uint8_t*>(cipherText.tag.data())), "EVP_CIPHER_CTX_ctrl failed");
    
    // Final <= 0 means the tag didn't match: the data or the tag was tampered with.
    // In that case we never return the plaintext - the guard above wipes it and we throw.

    int finalWritten = 0;
    int ret = EVP_DecryptFinal_ex(ctx.get(), plainText.data() + written, &finalWritten);
    if (ret <= 0)
    {
        
        throw CryptoException ("Decryption failed: tag mismatch or corrupted ciphertext");
    }
    plainText.resize(static_cast<size_t>(written + finalWritten)); // trim the spare room
    guard.disarm();
    return plainText;
}
