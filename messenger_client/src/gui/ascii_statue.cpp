#include "gui/ascii_statue.h"
#include "gui/theme.h"
#include <QFile>
#include <QPainter>
#include <QPainterPath>
#include <QTextStream>
#include <cmath>

namespace {
    const char kRamp[] = " .:-=+*#%@";
    constexpr double kPeriod = 5.2;
    constexpr int kCell = 7; // px: 7px font with 7px line height, like the mockup
}

AsciiStatue::AsciiStatue(QWidget *parent) : QWidget(parent)
{
    QFile file(":/art/statue.txt");
    if (file.open(QIODevice::ReadOnly | QIODevice::Text))
    {
        QTextStream stream(&file);
        while (!stream.atEnd())
        {
            const QString row = stream.readLine().trimmed();
            if (row.isEmpty())
            {
                continue;
            }
            QVector<float> values;
            values.reserve(row.size());
            for (const QChar c : row)
            {
                bool ok = false;
                const int value = QString(c).toInt(&ok, 36); // digits 0-9 and letters a-z: 0..35
                values.push_back(ok ? static_cast<float>(value) / 35.0f : 0.0f);
            }
            m_grid.push_back(values);
        }
    }
    setAttribute(Qt::WA_OpaquePaintEvent);
    m_timer.setInterval(70);
    connect(&m_timer, &QTimer::timeout, this, qOverload<>(&QWidget::update));
}

void AsciiStatue::showEvent(QShowEvent *)
{
    if (!m_clock.isValid())
    {
        m_clock.start();
    }
    m_timer.start();
}

void AsciiStatue::hideEvent(QHideEvent *)
{
    m_timer.stop();
}

QString AsciiStatue::frame(double t) const
{
    if (m_grid.isEmpty())
    {
        return QString();
    }
    const int h = m_grid.size();
    const int w = m_grid.first().size();
    const double ph = (t / kPeriod) * M_PI * 2;
    const double breath = (1 - std::cos(ph)) / 2;
    const double scale = 1 + 0.03 * breath;
    const double cx = w * 0.68, cy = h * 0.42;
    const long f = static_cast<long>(std::floor(t * 12));

    QString out;
    out.reserve((w + 1) * h);
    for (int y = 0; y < h; ++y)
    {
        const int sy = static_cast<int>(std::lround(cy + (y - cy) / scale));
        const QVector<float> *row = (sy >= 0 && sy < h) ? &m_grid.at(sy) : nullptr;
        const double wave = 1 + 0.2 * std::sin(ph - (static_cast<double>(y) / h) * 3.4);
        for (int x = 0; x < w; ++x)
        {
            const int sx = static_cast<int>(std::lround(cx + (x - cx) / scale));
            double v = (row && sx >= 0 && sx < row->size()) ? row->at(sx) : 0.0;
            if (v > 0.02)
            {
                double noise = std::sin(x * 12.9898 + y * 78.233 + f * 37.719) * 43758.5453;
                noise -= std::floor(noise);
                v = v * (0.8 + 0.34 * breath) * wave + (noise - 0.5) * 0.07;
            }
            const int index = v <= 0 ? 0 : std::min(9, static_cast<int>(std::floor(v * 10)));
            out.append(QLatin1Char(kRamp[index]));
        }
        out.append('\n');
    }
    return out;
}

void AsciiStatue::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    // Black panel with rounded right corners (the right half of the login card).
    QPainterPath shape;
    const QRectF area = rect();
    const qreal r = m_cornerRadius;
    shape.moveTo(area.topLeft());
    shape.lineTo(area.right() - r, area.top());
    shape.quadTo(area.topRight(), QPointF(area.right(), area.top() + r));
    shape.lineTo(area.right(), area.bottom() - r);
    shape.quadTo(area.bottomRight(), QPointF(area.right() - r, area.bottom()));
    shape.lineTo(area.bottomLeft());
    shape.closeSubpath();
    painter.fillPath(shape, Qt::black);
    if (m_grid.isEmpty())
    {
        return;
    }

    // Cell size: 7px like the mockup, smaller if the window is too short for the statue.
    const int rows = m_grid.size();
    const int columns = m_grid.first().size();
    const int cell = qBound(3, qMin(height() / rows, static_cast<int>(width() / (columns * 0.62))), kCell);
    QFont font = Theme::mono(cell);
    font.setLetterSpacing(QFont::AbsoluteSpacing, 0);
    painter.setFont(font);
    painter.setPen(Qt::white);
    painter.setClipPath(shape);

    const double seconds = m_clock.isValid() ? m_clock.elapsed() / 1000.0 : 0.0;
    const QStringList lines = frame(seconds).split('\n');
    const qreal charWidth = QFontMetricsF(font).horizontalAdvance(QLatin1Char('#'));
    const qreal left = (width() - columns * charWidth) / 2;
    const qreal top = (height() - rows * cell) / 2.0;
    for (int y = 0; y < rows && y < lines.size(); ++y)
    {
        painter.drawText(QPointF(left, top + (y + 1) * cell - 1), lines.at(y));
    }
}
