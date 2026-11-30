#include "core/store/in_memory_session_store.h"
#include <new>

signal_protocol_session_store InMemorySessionStore::toSignalStore()
{
    // start from an empty struct
    signal_protocol_session_store store{};

    // callback pointers
    store.load_session_func = &loadSession;
    store.get_sub_device_sessions_func = &getSubDeviceSessions;
    store.store_session_func = &storeSession;
    store.contains_session_func = &containsSession;
    store.delete_session_func = &deleteSession;
    store.delete_all_sessions_func = &deleteAllSession;

    store.destroy_func = nullptr;
    
    // libsignal passes this back to every callback
    store.user_data = this;
    return store;

}


int InMemorySessionStore::loadSession(signal_buffer **record, signal_buffer **, const signal_protocol_address *address, void *user_data)
{
    // our object
    auto *self = static_cast<InMemorySessionStore *> (user_data);

    // look up the address
    auto it = self->m_sessions.find(toAddressKey(address));

    // not found -> 0
    if (it == self->m_sessions.end())
    {
        return 0;
    }

    // found: copy the bytes into a new buffer
    signal_buffer *buffer = signal_buffer_create(it->second.data(), it->second.size());

    if(buffer == nullptr)
    {
        return SG_ERR_NOMEM;
    }

    // hand it over and report "found"
    *record = buffer;
    return 1;
}

int InMemorySessionStore::getSubDeviceSessions(signal_int_list **sessions, const char *name, size_t name_len, void *user_data)
{
    // our object
    auto *self = static_cast<InMemorySessionStore *> (user_data);

    // empty list of device ids
    signal_int_list *list = signal_int_list_alloc();
    if (list == nullptr)
    {
        return SG_ERR_NOMEM;
    }
    // the name we're looking for
    const std::string wanted(name, name_len);

    // collect device ids of all sessions with that name
    for (const auto &entry : self->m_sessions)
    {
        if (entry.first.first == wanted && entry.first.second != 1)
        {
            signal_int_list_push_back(list, entry.first.second);
        }
    }

    // hand over the list, return the count
    *sessions = list;
    return static_cast<int>(signal_int_list_size(list));
}

int InMemorySessionStore::storeSession(const signal_protocol_address *address, uint8_t *record, size_t record_len, uint8_t *, size_t , void *user_data)
{
    // our object
    auto *self = static_cast<InMemorySessionStore *> (user_data);

    try
    {   // store our own copy
        self->m_sessions[toAddressKey(address)] = Bytes(record, record + record_len);
        return 0;
    }

    catch(std::bad_alloc &)
    {
        return SG_ERR_NOMEM;
    }
}

int InMemorySessionStore::containsSession(const signal_protocol_address *address, void *user_data)
{
    auto *self = static_cast<InMemorySessionStore*> (user_data);
    
    // 1 if we have it, 0 if not
    return self->m_sessions.count(toAddressKey(address)) > 0 ? 1 : 0;
}

int InMemorySessionStore::deleteSession(const signal_protocol_address *address, void *user_data)
{
    auto *self = static_cast<InMemorySessionStore*> (user_data);
    return self->m_sessions.erase(toAddressKey(address));
}

int InMemorySessionStore::deleteAllSession(const char *name, size_t name_len, void *user_data)
{
    auto *self = static_cast<InMemorySessionStore*> (user_data);

    const std::string wanted(name, name_len);
    int deleted = 0;

    for (auto it = self->m_sessions.begin(); it != self->m_sessions.end(); )
    {
        if (it->first.first == wanted)
        {
            it = self->m_sessions.erase(it);
            ++deleted;
        }
        else{
            ++it;
        }
    }
    return deleted;
}


