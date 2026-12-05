#include "app/envelope.h"
#include "net/json_codec.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

Bytes EnvelopeCodec::encode (const Envelope &envelope)
{
    // object with verion and text
    QJsonObject json {{"v", kVersion}, {"text", envelope.text}};

    if (envelope.group)
    {
        // add json key "group"
        json.insert("group", QJsonObject{
            {"id", envelope.group->id},
            {"name", envelope.group->name},
            {"members", QJsonArray::fromStringList(envelope.group->members)},
            {"owner", envelope.group->owner}
        });
        if (envelope.event)
        {
            static const char *kTypes[] = {"add", "remove", "leave"};
            json.insert("event", QJsonObject{
                {"type", kTypes[static_cast<int>(envelope.event->type)]},
                {"members", QJsonArray::fromStringList(envelope.event->members)}
            });
        }
    }

    // convert to compact JSON bytes
    const QByteArray raw = QJsonDocument (json).toJson(QJsonDocument::Compact);
    return Bytes (raw.begin(), raw.end());
}

Envelope EnvelopeCodec::decode(const Bytes &plaintext)
{
    // convert Bytes to QByteArray
    const QByteArray raw (reinterpret_cast<const char *>(plaintext.data()), static_cast<int> (plaintext.size()));
    
    // convert QByteArray to QJsonDocument
    const QJsonDocument document = QJsonDocument::fromJson(raw);

    // it is the old format?
    if(!document.isObject() || !document.object().contains("v"))
    {
            return Envelope {QString::fromUtf8(raw), std::nullopt};
    }
    // taking the object and checking text
    const QJsonObject json = document.object();
    if (!json.value("text").isString())
    {
        throw ProtocolFormatError("envelope: no text");
    }
    Envelope envelope {json.value("text").toString(), std::nullopt};

    // if text in "group" - dissasembly and check
    if (json.contains("group"))
    {
        const QJsonObject group = json.value("group").toObject();

        GroupInfo info;
        info.id = group.value("id").toString();
        info.name = group.value("name").toString();
        if(info.id.isEmpty())
        {
            throw ProtocolFormatError("envelope: group without id");
        }
        for (const QJsonValue &member : group.value("members").toArray())
        {
            if (!member.isString() || member.toString().isEmpty())
            {
                throw ProtocolFormatError ("envelope: empty members");
            }
            else
            {
                info.members.append(member.toString());
            }
        }
        if (info.members.size() < 2)
        {
            throw ProtocolFormatError ("envelope: need 2 more members for create the group");
        }
        // older messages have no owner: then it's whoever created the list (always first)
        info.owner = group.value("owner").toString();
        if (info.owner.isEmpty())
        {
            info.owner = info.members.first();
        }
        envelope.group = info;

        if (json.contains("event"))
        {
            const QJsonObject event = json.value("event").toObject();
            const QString type = event.value("type").toString();
            GroupEvent parsed;
            if (type == "add") parsed.type = GroupEvent::Type::Add;
            else if (type == "remove") parsed.type = GroupEvent::Type::Remove;
            else if (type == "leave") parsed.type = GroupEvent::Type::Leave;
            else throw ProtocolFormatError("envelope: unknown group event");
            for (const QJsonValue &member : event.value("members").toArray())
            {
                if (!member.isString() || member.toString().isEmpty())
                {
                    throw ProtocolFormatError("envelope: empty name in a group event");
                }
                parsed.members.append(member.toString());
            }
            if (parsed.members.isEmpty())
            {
                throw ProtocolFormatError("envelope: group event without members");
            }
            envelope.event = parsed;
        }
    }
    else if (json.contains("event"))
    {
        throw ProtocolFormatError("envelope: group event without a group");
    }

    return envelope;
}