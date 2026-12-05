#include "catch_amalgamated.hpp"
#include "app/group_store.h"
#include <stdexcept>

// Who may speak for a group (src/app/group_store.h).
// Run only these:  ./build/tests/net_tests "[groups]"
//
// In every test we are bob. The group "Диплом" is alice, bob and carol.

namespace {
    using V = GroupStore::Verdict;

    GroupInfo diploma(QStringList members = {"alice", "bob", "carol"})
    {
        return GroupInfo {"5f0c2a7e-1111-4b4b-9c9c-000000000001", "Диплом", members, "alice"};
    }
}

TEST_CASE("create: we come first, then the others, without duplicates", "[groups]")
{
    GroupStore store("bob");
    const GroupInfo group = store.create("Диплом", {"alice", "bob", "carol", "alice", ""});
    CHECK_FALSE(group.id.isEmpty());
    CHECK(group.name == "Диплом");
    CHECK(group.members == QStringList {"bob", "alice", "carol"});
}

TEST_CASE("create: every group gets its own id and is stored", "[groups]")
{
    GroupStore store("bob");
    const GroupInfo first = store.create("A", {"alice"});
    const GroupInfo second = store.create("B", {"alice"});
    CHECK(first.id != second.id);
    REQUIRE(store.find(first.id).has_value());
    CHECK(*store.find(first.id) == first);
    CHECK(store.all().size() == 2);
}

TEST_CASE("create: a group of just us is refused", "[groups]")
{
    GroupStore store("bob");
    CHECK_THROWS_AS(store.create("Solo", {}), std::invalid_argument);
    CHECK_THROWS_AS(store.create("Solo", {"bob", ""}), std::invalid_argument);
    CHECK(store.all().isEmpty());
}

TEST_CASE("find: unknown id", "[groups]")
{
    GroupStore store("bob");
    CHECK_FALSE(store.find("no-such-group").has_value());
}

TEST_CASE("accept: first message about a new group from a member", "[groups]")
{
    GroupStore store("bob");
    CHECK(store.accept("alice", diploma()) == V::Created);
    REQUIRE(store.find(diploma().id).has_value());
    CHECK(*store.find(diploma().id) == diploma());
}

TEST_CASE("accept: the sender is not in the group they describe", "[groups]")
{
    GroupStore store("bob");
    // mallory sends a group of alice, bob, carol - but she is not in it herself
    CHECK(store.accept("mallory", diploma()) == V::NotAMember);
    CHECK_FALSE(store.find(diploma().id).has_value());
}

TEST_CASE("accept: a group we are not in", "[groups]")
{
    GroupStore store("bob");
    CHECK(store.accept("alice", diploma({"alice", "carol"})) == V::NotForMe);
    CHECK_FALSE(store.find(diploma().id).has_value());
}

TEST_CASE("accept: a stranger can't add himself to a group we already know", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    // mallory knows the group id and sends a member list with herself in it
    CHECK(store.accept("mallory", diploma({"alice", "bob", "carol", "mallory"})) == V::NotAMember);
    // nothing changed
    CHECK(store.find(diploma().id)->members == QStringList {"alice", "bob", "carol"});
}

TEST_CASE("accept: the same group again", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    CHECK(store.accept("carol", diploma()) == V::Accepted);
    // the order of members doesn't matter
    CHECK(store.accept("carol", diploma({"carol", "bob", "alice"})) == V::Accepted);
}

TEST_CASE("accept: a member adds someone", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    CHECK(store.accept("carol", diploma({"alice", "bob", "carol", "dave"})) == V::Updated);
    CHECK(store.find(diploma().id)->members.contains("dave"));
}

TEST_CASE("accept: an old member list doesn't drop anyone", "[groups]")
{
    // carol added dave; bob's next message still carries the list without him
    GroupStore store("alice");
    REQUIRE(store.accept("carol", diploma({"alice", "bob", "carol", "dave"})) == V::Created);
    CHECK(store.accept("bob", diploma()) == V::Accepted);
    CHECK(store.find(diploma().id)->members == QStringList({"alice", "bob", "carol", "dave"}));
}

TEST_CASE("accept: lists are merged, never cut", "[groups]")
{
    // bob hasn't heard about dave yet, but adds erin himself
    GroupStore store("alice");
    REQUIRE(store.accept("carol", diploma({"alice", "bob", "carol", "dave"})) == V::Created);
    CHECK(store.accept("bob", diploma({"alice", "bob", "carol", "erin"})) == V::Updated);
    CHECK(store.find(diploma().id)->members == QStringList({"alice", "bob", "carol", "dave", "erin"}));
}

TEST_CASE("addMembers: we add people to a group", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    const auto updated = store.addMembers(diploma().id, {"dave", " erin ", "carol", "bob", "", "dave"});
    REQUIRE(updated.has_value());
    CHECK(updated->members == QStringList({"alice", "bob", "carol", "dave", "erin"}));
    CHECK(store.find(diploma().id) == updated);
}

TEST_CASE("addMembers: nobody new, or an unknown group", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    CHECK_FALSE(store.addMembers(diploma().id, {"alice", "carol"}).has_value());
    CHECK_FALSE(store.addMembers("no-such-group", {"dave"}).has_value());
    CHECK(store.find(diploma().id)->members == diploma().members);
}

TEST_CASE("accept: a member renames the group", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    GroupInfo renamed = diploma();
    renamed.name = "Диплом 2026";
    CHECK(store.accept("alice", renamed) == V::Updated);
    CHECK(store.find(diploma().id)->name == "Диплом 2026");
}

TEST_CASE("isAccepted: which verdicts mean 'show the message'", "[groups]")
{
    CHECK(isAccepted(V::Created));
    CHECK(isAccepted(V::Accepted));
    CHECK(isAccepted(V::Updated));
    CHECK_FALSE(isAccepted(V::NotAMember));
    CHECK_FALSE(isAccepted(V::NotForMe));
}
// ---- removing people and leaving ----------------------------------------------------------

namespace {
    GroupEvent removes(QStringList who) { return GroupEvent {GroupEvent::Type::Remove, who}; }
    GroupEvent leaves(QString who) { return GroupEvent {GroupEvent::Type::Leave, {who}}; }
    GroupEvent adds(QStringList who) { return GroupEvent {GroupEvent::Type::Add, who}; }
}

TEST_CASE("create: we are the owner", "[groups]")
{
    GroupStore store("alice");
    CHECK(store.create("Диплом", {"bob"}).owner == "alice");
}

TEST_CASE("remove: the owner removes a member, and an old list doesn't bring him back", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    CHECK(store.accept("alice", diploma(), removes({"carol"})) == V::Updated);
    CHECK(store.find(diploma().id)->members == QStringList({"alice", "bob"}));
    // a message with an older list that still has carol in it
    CHECK(store.accept("alice", diploma()) == V::Accepted);
    CHECK_FALSE(store.find(diploma().id)->members.contains("carol"));
    // and carol herself can't speak for the group any more
    CHECK(store.accept("carol", diploma()) == V::NotAMember);
}

TEST_CASE("remove: only the owner may remove", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    CHECK(store.accept("carol", diploma(), removes({"alice"})) == V::NotTheOwner);
    CHECK(store.accept("alice", diploma(), removes({"alice"})) == V::NotTheOwner);  // he leaves instead
    CHECK(store.find(diploma().id)->members == diploma().members);
}

TEST_CASE("leave: a member leaves, but nobody can leave for someone else", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    CHECK(store.accept("alice", diploma(), GroupEvent {GroupEvent::Type::Leave, {"carol"}}) == V::NotTheOwner);
    CHECK(store.accept("carol", diploma(), leaves("carol")) == V::Updated);
    CHECK(store.find(diploma().id)->members == QStringList({"alice", "bob"}));
    CHECK(store.accept("carol", diploma()) == V::NotAMember);
}

TEST_CASE("add: an explicit add brings back someone who left", "[groups]")
{
    GroupStore store("bob");
    REQUIRE(store.accept("alice", diploma()) == V::Created);
    REQUIRE(store.accept("carol", diploma(), leaves("carol")) == V::Updated);
    CHECK(store.accept("alice", diploma(), adds({"carol"})) == V::Updated);
    CHECK(store.find(diploma().id)->members.contains("carol"));
}

TEST_CASE("our own changes: remove (owner only), leave, and after leaving we're out", "[groups]")
{
    GroupStore alice("alice");
    const GroupInfo group = alice.create("Диплом", {"bob", "carol"});
    CHECK_FALSE(alice.removeMember(group.id, "alice").has_value());
    CHECK_FALSE(alice.removeMember(group.id, "dave").has_value());
    REQUIRE(alice.removeMember(group.id, "carol").has_value());
    CHECK(alice.find(group.id)->members == QStringList({"alice", "bob"}));

    GroupStore bob("bob");
    REQUIRE(bob.accept("alice", diploma()) == V::Created);
    CHECK_FALSE(bob.removeMember(diploma().id, "carol").has_value());  // bob isn't the owner
    REQUIRE(bob.leave(diploma().id).has_value());
    CHECK_FALSE(bob.find(diploma().id)->members.contains("bob"));
    CHECK(bob.accept("alice", diploma()) == V::NotForMe);              // we're out
    CHECK(bob.accept("alice", diploma(), adds({"bob"})) == V::Updated); // until someone adds us back
}
