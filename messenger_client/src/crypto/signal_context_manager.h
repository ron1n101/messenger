#pragma once
#include <cstddef>
#include <mutex>
#include "signal_protocol.h"


class SignalContextManager
{
public:
    // The only instance (Meyers singleton).
    static SignalContextManager &instance();

    // Not copyable.
    
    SignalContextManager (const SignalContextManager &) = delete;
    
    SignalContextManager  &operator = (const SignalContextManager &) = delete;
    
    // Creates the context and sets up the provider, locking and logging.
    // Safe to call twice: the second call does nothing and returns true.
    // Returns false if something fails (no context is created then).
    bool initialize();

    // Destroys the context. Safe to call more than once.
    void shutdown();

    bool isInitialized() const;

    // Context for libsignal calls; nullptr if not initialized.
    signal_context *rawContext() const;

private:
    // Private constructor: only instance() can create the object.
    SignalContextManager() = default;
    ~SignalContextManager();

    // Static callbacks for libsignal (it has no idea about `this`, we pass it as user_data).
    // Signatures come from signal_context_set_locking_functions / signal_context_set_log_function.
    static void lockFunc(void *user_data);
    static void unlockFunc(void *user_data);
    static void logFunc(int level, const char *message, size_t len, void *user_data);

    signal_context *m_context = nullptr;

    // recursive mutex for libsignal (it may lock several times on one thread)
    std::recursive_mutex m_libraryMutex;
    
    // plain mutex for our own methods
    mutable std::mutex m_stateMutex;
};