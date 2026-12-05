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
    GroupInfo group{QUuid::createUuid().toString(QUuid::WithoutBraces), name, members};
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

GroupStore::Verdict GroupStore::accept(const QString &sender, const GroupInfo &info)
{
    // if message not for me
    if(!info.members.contains(m_self))
    {
        return Verdict::NotForMe;
    }

    // if sender send the message to group, but he not a member of this group
    if (!info.members.contains(sender))
    {
        return Verdict::NotAMember;
    }

    // group new
    const auto known = m_groups.constFind(info.id);
    if (known == m_groups.constEnd())
    {
        m_groups.insert(info.id, info);
        return Verdict::Created;
    }

    // sender doenst exist in saved list
    if (!known->members.contains(sender))
    {
        return Verdict::NotAMember;
    }
    // compare and solve accepted or updated

    // members are only added: keep ours in their order, append the ones that are new
    GroupInfo merged = *known;
    for (const QString &member : info.members)
    {
        if (!merged.members.contains(member))
        {
            merged.members.append(member);
        }
    }
    merged.name = info.name;
    if (merged == *known)
    {
        return Verdict::Accepted;
    }
    m_groups.insert(info.id, merged);
    return Verdict::Updated;
}

std::optional<GroupInfo> GroupStore::addMembers(const QString &id, const QStringList &names)
{
    const auto known = m_groups.find(id);
    if (known == m_groups.end())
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
        }
    }
    if (updated.members.size() == known->members.size())
    {
        return std::nullopt;
    }
    *known = updated;
    return updated;
}