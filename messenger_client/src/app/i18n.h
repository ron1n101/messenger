#pragma once
#include <QString>

// Tiny two-language helper. Every user-visible string is written as a Ukrainian/English
// pair right where it's used, e.g. I18n::t("Вхід", "Sign in"). Ukrainian is the default.
// No .ts/.qm files and no lrelease step - easier to build anywhere.
namespace I18n
{
    enum class Language { Ukrainian, English };

    Language language();
    void setLanguage(Language language);

    // "uk" / "en" <-> Language. Anything unknown falls back to Ukrainian.
    QString code();
    Language fromCode(const QString &code);

    inline QString t(const char *uk, const char *en)
    {
        return QString::fromUtf8(language() == Language::English ? en : uk);
    }
}
