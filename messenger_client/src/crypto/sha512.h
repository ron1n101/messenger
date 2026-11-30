#pragma once
#include "types.h"
#include "openssl_raii.h"

namespace CryptoUtils
{
    constexpr size_t kSha512Len = 64;

    Bytes sha512(const Bytes &data);

    class Sha512
    {
        public:
            Sha512();
            // update() can be called many times, each with the next chunk of data.
            void update(const uint8_t *data, size_t len);
            // Returns the 64-byte digest and resets for the next one.
            Bytes final();
        
        private:
            void restart(); // start over from scratch

            CryptoInternal::EvpMdPtr m_md;  // kept so restart() can re-init with the same algorithm
            CryptoInternal::EvpMdCtxPtr m_ctx; 
    };
}