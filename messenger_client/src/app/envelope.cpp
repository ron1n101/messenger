#include "app/envelope.h"
#include "net/json_codec.h"
#include "QJsonArray"
#include "QJsonDocument"
#include "QJsonObject"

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
            {"members", QJsonArray::fromStringList(envelope.group->members)}
        });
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
        envelope.group = info;
    }

    return envelope;
}