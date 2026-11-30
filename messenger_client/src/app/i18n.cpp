#include "app/i18n.h"
#include <atomic>

namespace {
    std::atomic<I18n::Language> g_language {I18n::Language::Ukrainian};
}

I18n::Language I18n::language()
{
    return g_language.load();
}

void I18n::setLanguage(Language language)
{
    g_language.store(language);
}

QString I18n::code()
{
    return language() == Language::English ? QStringLiteral("en") : QStringLiteral("uk");
}

I18n::Language I18n::fromCode(const QString &code)
{
    return code.trimmed().toLower().startsWith(QLatin1String("en")) ? Language::English : Language::Ukrainian;
}
