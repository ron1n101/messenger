#include "core/session_establisher.h"
#include "core/signal_exception.h"
#include "session_builder.h"
#include <memory>


// deleter for session_builder
namespace{
    struct SessionBuilderFree
    {
        void operator () (session_builder *builder) const{
            session_builder_free(builder);
        }
    };
}

SessionEstablisher::SessionEstablisher(signal_context *context, ProtocolStoreContext &stores)
    : m_context(context), m_stores(stores)
{
    if (m_context == nullptr)
    {
        throw CryptoException ("SessionEstablisher: context is null");
    }
}

void SessionEstablisher::establishSession(const std::string &contactName, int deviceId, session_pre_key_bundle *bundle)
{
    // argument checks
    if (bundle == nullptr)
    {
        throw CryptoException("establishSession: pre-key bundle is null");
    }

    if (contactName.empty())
    {
        throw CryptoException("establishSession: contact name is empty");
    }

    // peer address
    signal_protocol_address address {};
    address.name = contactName.c_str();
    address.name_len = contactName.size();
    address.device_id = deviceId;

    // session builder for this peer
    session_builder *raw = nullptr;
    int result = session_builder_create(&raw, m_stores.get(), &address, m_context);
    if (result < 0)
    {
        throw SignalException ("session_builder_create failed", result);
    }
    // wrap it
    std::unique_ptr<session_builder, SessionBuilderFree> builder (raw);

    // X3DH happens here: verify the signed prekey, do the DH math, store the new session
    result = session_builder_process_pre_key_bundle (builder.get(), bundle);
    if (result < 0)
    {
        throw SignalException("session_builder_process_pre_key_bundle failed", result);
    }
}

