#include "catch_amalgamated.hpp"
#include "crypto/secure_memory.h"
#include <type_traits>
#include <utility>

// secureZero(Bytes&) wipes everything and keeps the size
TEST_CASE("secureZero wipes the whole vector", "[secure]")
{
    Bytes data(32, 0xAB);
    CryptoUtils::secureZero(data);

    REQUIRE(data.size() == 32);
    for (const auto byte : data)
    {
        REQUIRE(byte == 0);
    }
}

// empty / null input must not crash
TEST_CASE("secureZero is safe for empty input", "[secure][edge]")
{
    CryptoUtils::secureZero(nullptr, 0);
    Bytes data;
    CryptoUtils::secureZero(data);

    // nothing to check really - the point is that the calls above didn't crash (ASan does the rest)
    REQUIRE(true);
}

// a new buffer is all zeros
TEST_CASE("SecureBuffer starts zero-initialized", "[secure]")
{
    SecureBuffer buf(32);
    REQUIRE(buf.size() == 32);
    REQUIRE_FALSE(buf.empty());
    for (size_t index = 0; index < buf.size(); ++index)
    {
        REQUIRE(buf.data()[index] == 0);
    }
}

// write and read back through data()
TEST_CASE("SecureBuffer stores and returns bytes", "[secure]")
{
    SecureBuffer buf(4);
    for (size_t index = 0; index < buf.size(); ++index)
    {
        buf.data()[index] = static_cast<uint8_t>(index + 1);
    }

    for (size_t index = 0; index < buf.size(); ++index)
    {
        REQUIRE(buf.data()[index] == index + 1);
    }
}

// move constructor
TEST_CASE("SecureBuffer move constructor transfers ownership", "[secure]")
{
    SecureBuffer a(8);
    a.data()[0] = 0x42;
    SecureBuffer b(std::move(a));

    REQUIRE(b.size() == 8);
    REQUIRE(b.data()[0] == 0x42);
    REQUIRE(a.size() == 0);
    REQUIRE(a.empty());
    REQUIRE(a.data() == nullptr);
}

// move assignment (and self-assignment)
TEST_CASE("SecureBuffer move assignment transfers ownership", "[secure]")
{
    SecureBuffer a(8);
    SecureBuffer b(16);
    a.data()[0] = 0x11;
    b.data()[0] = 0x22;

    b = std::move(a);

    REQUIRE(b.size() == 8);
    REQUIRE(b.data()[0] == 0x11);
    REQUIRE(a.size() == 0);
    REQUIRE(a.empty());
    REQUIRE(a.data() == nullptr);

    SECTION("self-assignment keeps the data")
    {
        SecureBuffer c(4);
        c.data()[0] = 0x33;
        SecureBuffer &ref = c;   // through a reference so the compiler doesn't warn about self-move
        c = std::move(ref);

        REQUIRE(c.size() == 4);
        REQUIRE(c.data()[0] == 0x33);
    }
}

// type traits, checked at compile time
TEST_CASE("SecureBuffer cannot be copied but can be moved", "[secure]")
{
    static_assert(!std::is_copy_constructible_v<SecureBuffer>);
    static_assert(!std::is_copy_assignable_v<SecureBuffer>);
    static_assert(std::is_nothrow_move_constructible_v<SecureBuffer>);
    static_assert(std::is_nothrow_move_assignable_v<SecureBuffer>);
    REQUIRE(true);   // if this file compiled, the test passed
}

// zero size is valid
TEST_CASE("SecureBuffer of size zero is valid", "[secure][edge]")
{
    SecureBuffer buf(0);
    REQUIRE(buf.size() == 0);
    REQUIRE(buf.empty());
}