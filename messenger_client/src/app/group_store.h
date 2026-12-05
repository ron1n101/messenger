#pragma once
#include <QHash>
#include <QSet>
#include <QList>
#include <QString>
#include <QStringList>
#include <optional>
#include "app/envelope.h"

// The groups this client knows about, and the rule for who may speak for a group.
//
// The server knows nothing about groups (see envelope.h), so every client keeps its own copy
// and decides by itself whether to believe a group description that arrived in a message.
// That decision is accept(): it is what stops a stranger from writing into our group or
// adding himself to it.

class GroupStore
{
public:
    // What accept() decided about a group description that came with a message.
    enum class Verdict
    {
        Created,     // a group we didn't know yet: stored
        Accepted,    // a group we know, nothing changed
        Updated,     // a group we know, a member renamed it or added someone: stored
        NotAMember,  // the sender is not a member: REJECT the message
        NotForMe,    // we are not in the member list (or left it): REJECT the message
        NotTheOwner, // someone but the owner tries to remove people: REJECT the message
    };

    // self: our own username (the user this client is logged in as).
    explicit GroupStore(QString self);

    // A new group made by us: a fresh uuid, members = we + `others`, owner = we
    // (we always come first, no duplicates, empty names skipped).
    // Throws std::invalid_argument if nobody is left besides us.
    GroupInfo create(const QString &name, const QStringList &others);

    std::optional<GroupInfo> find(const QString &id) const;
    QList<GroupInfo> all() const;

    // Our own changes. Each returns the group after the change, or nothing if it isn't allowed
    // or changes nothing.
    // Anyone in the group adds people (names already there and empty names are skipped).
    std::optional<GroupInfo> addMembers(const QString &id, const QStringList &names);
    // Only the owner removes, and not himself.
    std::optional<GroupInfo> removeMember(const QString &id, const QString &member);
    // Anyone leaves; the group stays in the store, without us.
    std::optional<GroupInfo> leave(const QString &id);

    // `sender` (the authenticated sender of the message, from the pairwise session) sends us
    // `info`, maybe with a membership `event`. Decide whether to believe it, and remember it if we do.
    //
    // Without an event the list can only grow: the stored one becomes the union of what we had and
    // what came, because a list without someone is just an old one (the sender hasn't heard about
    // the newest member yet). People leave the list only through an event - "leave" from the person
    // himself or "remove" from the owner - and after that an old list doesn't bring them back;
    // only an explicit "add" does.
    Verdict accept(const QString &sender, const GroupInfo &info,
                   const std::optional<GroupEvent> &event = std::nullopt);

private:
    QString m_self;
    QHash<QString, GroupInfo> m_groups;  // group id -> group
    QHash<QString, QSet<QString>> m_gone; // group id -> who was removed or left
};

// Created, Accepted and Updated mean "show the message"; the other two mean "reject it".
inline bool isAccepted(GroupStore::Verdict verdict)
{
    return verdict == GroupStore::Verdict::Created || verdict == GroupStore::Verdict::Accepted
           || verdict == GroupStore::Verdict::Updated;
}