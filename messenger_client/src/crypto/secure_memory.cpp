#include "secure_memory.h"
#include <openssl/crypto.h>
#include <utility>

// Overwrite memory with zeros in a way the compiler can't optimize away.
void CryptoUtils::secureZero(void *ptr, size_t len)
{
    if (ptr == nullptr || len == 0)
    {
        return;
    }
    OPENSSL_cleanse(ptr, len);
}

void CryptoUtils::secureZero(Bytes &data)
{
    secureZero(data.data(), data.size());
}


// Secure Buffer
SecureBuffer::SecureBuffer(size_t size)
: m_data(std::make_unique<uint8_t[]>(size)), m_size(size) {}


SecureBuffer::~SecureBuffer()
{
    // Wipe the secret before the memory goes back.
    CryptoUtils::secureZero(m_data.get(), m_size);
    // unique_ptr frees it after this.
}

SecureBuffer::SecureBuffer(SecureBuffer &&other) noexcept
    : m_data(std::move(other.m_data)),
      m_size(other.m_size)
{
    // other's pointer is already empty after the move, reset its size too
    other.m_size = 0;
}

SecureBuffer &SecureBuffer::operator=(SecureBuffer &&other) noexcept
{
    // self-assignment
    if(this == &other) return *this;

    // wipe the old secret we're about to drop
    CryptoUtils::secureZero(m_data.get(), m_size);
    m_data = std::move(other.m_data);
    m_size = other.m_size;

    // take over other's buffer
    other.m_size = 0;
    return *this;
}

uint8_t *SecureBuffer::data()             { return m_data.get(); }
const uint8_t *SecureBuffer::data() const { return m_data.get(); }
size_t SecureBuffer::size() const         { return m_size; }
bool SecureBuffer::empty() const          { return m_size == 0; }