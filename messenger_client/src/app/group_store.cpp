#include "app/group_store.h"
#include <QSet>
#include <QUuid>
#include <stdexcept>

GroupStore::GroupStore (QString self) : m_self(std::move(self)) {}

GroupInfo GroupStore::create(const QString &name, const QStringList &others)
{
    // create the group of members, first of all, staring from himself
    QStringList members {m_self};

    // add other members without duplicates or empty
    for (const QString &other : others)
    {
        if (!other.isEmpty())
        {
            if (!members.contains(other))
            {
                members.append(other);
            }
        }
    }

    // if group create with himself - exception
    if (members.size() < 2)
    {
        throw std::invalid_argument("for creation the group, need 2 more members");
    }

    // collect GroupInfo with new uuid, save and return
    GroupInfo group{QUuid::createUuid().toString(QUuid::WithoutBraces), name, members, m_self};
    m_groups.insert(group.id, group);
    return group;
}


std::optional<GroupInfo> GroupStore::find(const QString &id) const
{
    // find the group
    const auto it = m_groups.constFind(id);
    if (it == m_groups.constEnd()) {return std::nullopt;}
    return *it;
}

QList <GroupInfo> GroupStore::all() const
{
    return m_groups.values();
}

GroupStore::Verdict GroupStore::accept(const QString &sender, const GroupInfo &info,
                                       const std::optional<GroupEvent> &event)
{
    using Type = GroupEvent::Type;
    const auto known = m_groups.find(info.id);

    // ---- a group we don't know yet: believe the list if we and the sender are in it ----
    if (known == m_groups.end())
    {
        if (!info.members.contains(m_self) || (event && event->type != Type::Add))
        {
            return Verdict::NotForMe;  // not ours, or news about a group we were never in
        }
        if (!info.members.contains(sender))
        {
            return Verdict::NotAMember;
        }
        GroupInfo stored = info;
        if (stored.owner.isEmpty())
        {
            stored.owner = stored.members.first();
        }
        m_groups.insert(stored.id, stored);
        return Verdict::Created;
    }

    // ---- a group we know: only its current members speak for it (strangers, removed, left) ----
    if (!known->members.contains(sender))
    {
        return Verdict::NotAMember;
    }
    QSet<QString> &gone = m_gone[info.id];
    GroupInfo updated = *known;

    if (!event || event->type == Type::Add)
    {
        if (event)
        {
            // an explicit "add": the people are welcome again, even if they were removed or left
            for (const QString &member : event->members) gone.remove(member);
        }
        const bool weAreBack = event && event->members.contains(m_self);
        if (!known->members.contains(m_self) && !weAreBack)
        {
            return Verdict::NotForMe;  // we left or were removed
        }
        // lists only grow (an older list just lacks the newest members),
        // but nobody who was removed or left comes back without an explicit "add"
        for (const QString &member : info.members)
        {
            if (!gone.contains(member) && !updated.members.contains(member))
            {
                updated.members.append(member);
            }
        }
        updated.name = info.name;
    }
    else
    {
        if (event->type == Type::Leave && event->members != QStringList {sender})
        {
            return Verdict::NotTheOwner;  // "leave" is only for yourself
        }
        if (event->type == Type::Remove && (sender != known->owner || event->members.contains(sender)))
        {
            return Verdict::NotTheOwner;  // only the owner removes, and not himself (he leaves)
        }
        for (const QString &member : event->members)
        {
            updated.members.removeAll(member);
            gone.insert(member);
        }
    }

    if (updated == *known)
    {
        return Verdict::Accepted;
    }
    *known = updated;
    return Verdict::Updated;
}

std::optional<GroupInfo> GroupStore::addMembers(const QString &id, const QStringList &names)
{
    const auto known = m_groups.find(id);
    if (known == m_groups.end() || !known->members.contains(m_self))
    {
        return std::nullopt;
    }
    GroupInfo updated = *known;
    for (const QString &raw : names)
    {
        const QString name = raw.trimmed();
        if (!name.isEmpty() && !updated.members.contains(name))
        {
            updated.members.append(name);
            m_gone[id].remove(name);
        }
    }
    if (updated.members.size() == known->members.size())
    {
        return std::nullopt;
    }
    *known = updated;
    return updated;
}

std::optional<GroupInfo> GroupStore::removeMember(const QString &id, const QString &member)
{
    const auto known = m_groups.find(id);
    if (known == m_groups.end() || known->owner != m_self || member == m_self || !known->members.contains(member))
    {
        return std::nullopt;
    }
    known->members.removeAll(member);
    m_gone[id].insert(member);
    return *known;
}

std::optional<GroupInfo> GroupStore::leave(const QString &id)
{
    const auto known = m_groups.find(id);
    if (known == m_groups.end() || !known->members.contains(m_self))
    {
        return std::nullopt;
    }
    known->members.removeAll(m_self);
    m_gone[id].insert(m_self);
    return *known;
}
