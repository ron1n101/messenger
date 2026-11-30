#include "core/store/in_memory_prekey_store.h"
#include "crypto/secure_memory.h"
#include <new>


// destructor
InMemoryPreKeyStore::~InMemoryPreKeyStore()
{
    wipeAll(m_preKeys);
    wipeAll(m_signedPreKey);
}

// wipe every stored key

void InMemoryPreKeyStore::wipeAll(std::map<uint32_t, Bytes> &keys)
{
    for (auto &entry : keys)
    {
        CryptoUtils::secureZero(entry.second);
    }
}


// callbacks for one-time prekeys
signal_protocol_pre_key_store InMemoryPreKeyStore::toPreKeyStore()
{
    signal_protocol_pre_key_store store {};
    store.load_pre_key = &loadPreKey;
    store.store_pre_key = &storePreKey;
    store.contains_pre_key = &containsPreKey;
    store.remove_pre_key = &removePreKey;
    store.destroy_func = nullptr;
    store.user_data = this;
    return store;
}

// callbacks for signed prekeys
signal_protocol_signed_pre_key_store InMemoryPreKeyStore::toSignedPreKeyStore()
{
    signal_protocol_signed_pre_key_store store {};
    store.load_signed_pre_key = &loadSignedPreKey;
    store.store_signed_pre_key = &storeSignedPreKey;
    store.contains_signed_pre_key = &containsSignedPreKey;
    store.remove_signed_pre_key = &removeSignedPreKey;
    store.destroy_func = nullptr;
    store.user_data = this;
    return store;
}

// helpers
int InMemoryPreKeyStore::loadFrom(std::map<uint32_t, Bytes> &keys, signal_buffer **record, uint32_t id)
{
    // look up by id
    auto it = keys.find(id);

    // not found -> SG_ERR_INVALID_KEY_ID, that's what libsignal expects here
    if( it == keys.end())
    {
        return SG_ERR_INVALID_KEY_ID;
    }

    // found: hand out a fresh copy
    signal_buffer *buffer = signal_buffer_create(it->second.data(), it->second.size());
    if (buffer == nullptr)
    {
        return SG_ERR_NOMEM;
    }

    // libsignal owns the buffer now
    *record = buffer;
    return SG_SUCCESS;
}

int InMemoryPreKeyStore::storeInto(std::map <uint32_t, Bytes> &keys, uint32_t id, const uint8_t *record, size_t record_len)
{
    try
    {
    // same id again: wipe the old record before overwriting it
        auto it  = keys.find(id);
        if (it != keys.end())
        {
            CryptoUtils::secureZero(it->second);
        }
    // store our own copy
        keys[id] = Bytes(record, record + record_len);
        return SG_SUCCESS;
    }
    catch(const std::bad_alloc &)
    {
        return SG_ERR_NOMEM;
    }
    
}

int InMemoryPreKeyStore::removeFrom(std::map <uint32_t, Bytes> &keys, uint32_t id)
{
    auto it = keys.find(id);
    if (it != keys.end())
    {
        CryptoUtils::secureZero(it->second);
        keys.erase(it);
    }
    return SG_SUCCESS;
}




// callbacks: get the object from user_data and call the helper with the right map
int InMemoryPreKeyStore::loadPreKey (signal_buffer **record, uint32_t pre_key_id, void *user_data)
{
    return loadFrom(static_cast<InMemoryPreKeyStore *> (user_data)->m_preKeys, record, pre_key_id);
}

int InMemoryPreKeyStore::storePreKey (uint32_t pre_key_id, uint8_t *record, size_t record_len, void *user_data)
{
    return storeInto(static_cast<InMemoryPreKeyStore *> (user_data)->m_preKeys, pre_key_id, record, record_len);
}

int InMemoryPreKeyStore::containsPreKey (uint32_t pre_key_id, void *user_data)
{
    return static_cast<InMemoryPreKeyStore *> (user_data)->m_preKeys.count(pre_key_id) > 0 ? 1 : 0;
}

int InMemoryPreKeyStore::removePreKey (uint32_t pre_key_id, void *user_data)
{
    return removeFrom(static_cast<InMemoryPreKeyStore *> (user_data)->m_preKeys, pre_key_id);
}




int InMemoryPreKeyStore::loadSignedPreKey (signal_buffer **record, uint32_t signed_pre_key_id, void *user_data)
{
    return loadFrom(static_cast<InMemoryPreKeyStore *> (user_data)->m_signedPreKey, record, signed_pre_key_id);
}

int InMemoryPreKeyStore::storeSignedPreKey (uint32_t signed_pre_key_id, uint8_t *record, size_t record_len, void *user_data)
{
    return storeInto(static_cast<InMemoryPreKeyStore *> (user_data)->m_signedPreKey, signed_pre_key_id, record, record_len);
}
int InMemoryPreKeyStore::containsSignedPreKey (uint32_t signed_pre_key_id, void *user_data)
{
    return static_cast<InMemoryPreKeyStore *> (user_data)->m_signedPreKey.count(signed_pre_key_id) > 0 ? 1 : 0;
}

int InMemoryPreKeyStore::removeSignedPreKey (uint32_t signed_pre_key_id, void *user_data)
{
    return removeFrom(static_cast<InMemoryPreKeyStore *> (user_data)->m_signedPreKey, signed_pre_key_id);
}
