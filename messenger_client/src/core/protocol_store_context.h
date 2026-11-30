#pragma once
#include <string>
#include "signal_protocol.h"
#include "core/store/in_memory_session_store.h"
#include "core/store/in_memory_identity_store.h"
#include "core/store/in_memory_prekey_store.h"
#include "core/key_generation_service.h"

class ProtocolStoreContext
{

public:
    ProtocolStoreContext(signal_context *context, InMemorySessionStore &sessions, InMemoryIdentityStore &identities, InMemoryPreKeyStore *preKeys = nullptr);
    ~ProtocolStoreContext();

    ProtocolStoreContext (const ProtocolStoreContext &) = delete;

    // not copy-assignable either
    ProtocolStoreContext &operator = (const ProtocolStoreContext &) = delete;

    // raw pointer for libsignal calls
    signal_protocol_store_context * get() const { return m_storeContext; }

    // stores our signed prekey and one-time prekeys
    void savePreKeys (const GeneratedIdentity &identity);

    // do we have a session with this peer?
    bool hasSession (const std::string &contactName, int deviceId) const;

private:
    signal_protocol_store_context *m_storeContext = nullptr;
    bool m_hasPreKeyStore = false;
};