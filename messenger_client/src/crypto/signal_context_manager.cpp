#include "signal_context_manager.h"
#include "signal_bridge.h"
#include <iostream>
#include <memory>
#include <string>

// =====================================================================
// Singleton
// =====================================================================
SignalContextManager &SignalContextManager::instance()
{
    // Created on first use (Meyers singleton).
    static SignalContextManager manager;
    return manager;
}

SignalContextManager::~SignalContextManager()
{
    // The context is destroyed automatically when the program exits.
    shutdown();
}

// =====================================================================
// Creating and destroying the context
// =====================================================================
bool SignalContextManager::initialize()
{
    // Two threads calling initialize() at once must not create two contexts.
    std::lock_guard<std::mutex> guard(m_stateMutex);

    // Already created - nothing to do, so calling it twice is safe.
    if (m_context != nullptr)
    {
        return true;
    }

    // Create the context. Passing `this` as user_data so lockFunc/unlockFunc
    // can find our mutex.
    signal_context *raw = nullptr;
    if (signal_context_create(&raw, this) != SG_SUCCESS)
    {
        return false;
    }

    // Temporary owner: if any step below fails, the context gets destroyed on return false.
    std::unique_ptr<signal_context, decltype(&signal_context_destroy)> ctx(raw, signal_context_destroy);

    // Plug in our OpenSSL-based crypto provider.
    signal_crypto_provider provider = SignalBridge::makeCryptoProvider();
    if (signal_context_set_crypto_provider(ctx.get(), &provider) != SG_SUCCESS)
    {
        return false;
    }

    // Locking callbacks (our static methods).
    if (signal_context_set_locking_functions(ctx.get(), lockFunc, unlockFunc) != SG_SUCCESS)
    {
        return false;
    }


    // Logging callback.

    
    if(signal_context_set_log_function(ctx.get(), logFunc) != SG_SUCCESS)
    {
        return false;
    }

    // All good - take the context out of the temporary owner.
    m_context = ctx.release();
    return true;
}

void SignalContextManager::shutdown()
{
    // Same mutex as in initialize().
    std::lock_guard<std::mutex> guard(m_stateMutex);

    // Destroy it and reset the pointer, so a second shutdown() doesn't free it twice
    // and rawContext() returns nullptr instead of a dangling pointer.
    if (m_context != nullptr)
    {
        signal_context_destroy(m_context);
        m_context = nullptr;

    }
}

bool SignalContextManager::isInitialized() const
{
    std::lock_guard<std::mutex> guard(m_stateMutex);
    return m_context != nullptr;
}

signal_context *SignalContextManager::rawContext() const
{
    std::lock_guard<std::mutex> guard (m_stateMutex);
    return m_context;
}

// =====================================================================
// Callbacks for libsignal
// =====================================================================
void SignalContextManager::lockFunc(void *user_data)
{
    // user_data is our manager, see initialize().
    static_cast<SignalContextManager *>(user_data)->m_libraryMutex.lock();
}

void SignalContextManager::unlockFunc(void *user_data)
{
    static_cast<SignalContextManager *> (user_data) ->m_libraryMutex.unlock();
}

void SignalContextManager::logFunc(int level, const char *message, size_t len, void *)
{
    // Only errors and warnings are printed.
    if (level > SG_LOG_WARNING) return;

    // message isn't null-terminated, so build the string from (message, len).
    const char *prefix = (level == SG_LOG_ERROR) ? "ERROR: " : "WARNING: ";
    std::cerr << "[libsignal] " << prefix << std::string(message, len) << '\n';
}