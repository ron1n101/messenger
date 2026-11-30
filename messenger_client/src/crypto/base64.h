#pragma once
#include <string>
#include "types.h"

namespace CryptoUtils
{
    // Bytes -> base64 string (RFC 4648, no line breaks).
    std::string base64Encode (const Bytes &input);


    // base64 string -> bytes. Strict: length must be a multiple of 4, alphabet chars only,
    // '=' only at the end (at most two). Anything else throws CryptoException.
    Bytes base64Decode (const std::string &input);


}