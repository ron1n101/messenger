#include "base64.h"
#include "crypto_exception.h"
#include <openssl/evp.h>
#include <climits>

namespace {
    bool isBase64Char (char c)
    {
        return (c >= 'A' && c <= 'Z')
            || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9')
            || c == '+'
            || c == '/';
    }
}

std::string CryptoUtils::base64Encode(const Bytes &data)
{
        // Empty input -> empty string.
    if (data.empty())
    {
        return std::string();
    }
    

    // EVP_EncodeBlock takes an int length. The output is ~4/3 of the input, so keep a margin.
    if (data.size() > INT_MAX / 2)
    {
        throw CryptoException ("Base64Encode: Input too large");
    }

    // Output size: 4 chars per 3 bytes (rounded up) + 1 for the '\0' EncodeBlock writes.
    std::string out (4 * (data.size() + 2) / 3 + 1, '\0');


    // Encode. EncodeBlock works with unsigned char*, hence the casts.
    const int written = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(&out [0]), data.data(), static_cast<int>(data.size()));

    // Negative result means failure; otherwise drop the trailing '\0'.
    if (written < 0)
    {
        throw CryptoException ("Base64Encode: EVP_EncodeBlock");
    }
    else{
        out.resize(written);
        return out;
    }
}

Bytes CryptoUtils::base64Decode(const std::string &text)
{
    // Empty string -> empty bytes.
    if (text.empty())
    {
        return {};
    }

    // Valid base64 always comes in groups of 4 chars.

    if (text.size() % 4 != 0)
    {
        throw CryptoException ("base64Decode: length is not a multiple of 4");
    }

    // Same int limit as in encode.
    if (text.size () > INT_MAX)
    {
        throw CryptoException ("base64Decode: input too large");
    }

    // Count the '=' padding at the end (0, 1 or 2).
    size_t padding = 0;
    if (text[text.size() - 1] == '=')
    {
        padding++;
    }
    if (text[text.size() - 2] == '=')
    {
        padding ++;
    }

    // Everything before the padding must be from the alphabet.
    // This rejects spaces, newlines and '=' in the middle.
    //        CryptoException("base64Decode: invalid character");
    for (size_t i = 0; i < text.size() - padding; i++)
    {
        if(!isBase64Char(text[i]))
        {
            throw CryptoException ("base64Decode: invalid character");
        }

    }

    // Every 4 chars decode to at most 3 bytes.
    Bytes out (text.size() / 4 * 3);

    // DecodeBlock counts the padding as zero bytes, so we cut those off afterwards.
    const int written = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(text.data()), static_cast<int>(text.size()));
    if (written < 0 )
    {
        throw (CryptoException ("base64Decode: EVP_DecodeBlock failed"));
    }

    // EVP_DecodeBlock includes bytes corresponding to trailing '=' in written.
    out.resize(static_cast<size_t>(written) - padding);
    return out;
}