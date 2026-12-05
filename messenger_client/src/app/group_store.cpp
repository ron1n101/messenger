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

    const QSet<QString> before(known->members.begin(), known->members.end());
    const QSet<QString> after(info.members.begin(), info.members.end());
    if (before == after && known->name == info.name)
    {
        return Verdict::Accepted;
    }
    else
    {
        m_groups.insert(info.id, info);
        return Verdict::Updated;
    }
}