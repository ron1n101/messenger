#include "catch_amalgamated.hpp"
#include "crypto/signal_context_manager.h"
#include "curve.h"

#include <memory>
#include <type_traits>

namespace {
    // libsignal key pairs are freed with signal_type_unref.
    struct SignalUnref
    {
        void operator()(void *object) const
        {
            signal_type_unref(static_cast<signal_type_base *>(object));
        }
    };
    using EcKeyPairPtr = std::unique_ptr<ec_key_pair, SignalUnref>;
}

// Every test calls initialize() itself: ctest runs each test in its own process,
// so we can't count on a previous test having done it.

TEST_CASE("SignalContextManager is a singleton", "[context_manager]")
{
    // instance() always returns the same object.
    REQUIRE(&SignalContextManager::instance() == &SignalContextManager::instance());

    // not copyable - checked at compile time
    static_assert(!std::is_copy_constructible_v<SignalContextManager>);
    static_assert(!std::is_copy_assignable_v<SignalContextManager>);
}

TEST_CASE("SignalContextManager initialize is idempotent", "[context_manager]")
{
    SignalContextManager &manager = SignalContextManager::instance();

    REQUIRE(manager.initialize());
    REQUIRE(manager.isInitialized());
    signal_context *first = manager.rawContext();
    REQUIRE(first != nullptr);

    // calling it again doesn't create a new context
    REQUIRE(manager.initialize());
    REQUIRE(manager.rawContext() == first);

    manager.shutdown();
}

TEST_CASE("SignalContextManager context has our crypto provider", "[context_manager]")
{
    SignalContextManager &manager = SignalContextManager::instance();
    REQUIRE(manager.initialize());

    // Generating keys calls our random callback. Without a registered provider
    // libsignal would hit an assert.
    ec_key_pair *raw = nullptr;
    REQUIRE(curve_generate_key_pair(manager.rawContext(), &raw) == SG_SUCCESS);
    EcKeyPairPtr keyPair(raw);
    REQUIRE(keyPair != nullptr);

    // free the key BEFORE shutdown, it belongs to this context
    keyPair.reset();
    manager.shutdown();
}

TEST_CASE("SignalContextManager shutdown is safe and allows re-initialization", "[context_manager]")
{
    SignalContextManager &manager = SignalContextManager::instance();
    REQUIRE(manager.initialize());

    manager.shutdown();
    REQUIRE_FALSE(manager.isInitialized());
    REQUIRE(manager.rawContext() == nullptr);

    // a second shutdown is harmless
    REQUIRE_NOTHROW(manager.shutdown());

    // and we can initialize again afterwards
    REQUIRE(manager.initialize());
    REQUIRE(manager.rawContext() != nullptr);

    manager.shutdown();
}