#pragma once
#include <QHash>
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
        NotForMe,    // we are not in the member list: REJECT the message
    };

    // self: our own username (the user this client is logged in as).
    explicit GroupStore(QString self);

    // A new group made by us: a fresh uuid, members = we + `others`
    // (we always come first, no duplicates, empty names skipped).
    // Throws std::invalid_argument if nobody is left besides us.
    GroupInfo create(const QString &name, const QStringList &others);

    std::optional<GroupInfo> find(const QString &id) const;
    QList<GroupInfo> all() const;

    // We add people to a group we're in: names already there, our own name and empty names are
    // skipped. Returns the updated group, or nothing if the group is unknown or nobody is new.
    std::optional<GroupInfo> addMembers(const QString &id, const QStringList &names);

    // `sender` (the authenticated sender of the message, from the pairwise session) sends us
    // `info`. Decide whether to believe it, and remember it if we do.
    //
    // Members can only be added, never dropped: the stored list becomes the union of what we had
    // and what came. A list without someone is just an old one (the sender hasn't heard about the
    // new member yet) - the message is fine, the list stays as it is. Removing people would need
    // an admin and versioned lists, which this model doesn't have.
    Verdict accept(const QString &sender, const GroupInfo &info);

private:
    QString m_self;
    QHash<QString, GroupInfo> m_groups;  // group id -> group
};

// Created, Accepted and Updated mean "show the message"; the other two mean "reject it".
inline bool isAccepted(GroupStore::Verdict verdict)
{
    return verdict == GroupStore::Verdict::Created || verdict == GroupStore::Verdict::Accepted
           || verdict == GroupStore::Verdict::Updated;
}