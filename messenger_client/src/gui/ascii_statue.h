#pragma once
#include <QElapsedTimer>
#include <QTimer>
#include <QVector>
#include <QWidget>

// The "breathing" ASCII statue from the login mockup. Same algorithm as the mockup's JS:
// each cell's brightness maps to one of " .:-=+*#%@", with a slow 5.2 s breathing cycle.
class AsciiStatue : public QWidget
{
public:
    explicit AsciiStatue(QWidget *parent = nullptr);
    void setCornerRadius(int radius) { m_cornerRadius = radius; update(); }

protected:
    void paintEvent(QPaintEvent *) override;
    void showEvent(QShowEvent *) override;
    void hideEvent(QHideEvent *) override;

private:
    QString frame(double seconds) const;

    QVector<QVector<float>> m_grid; // brightness 0..1, rows top to bottom
    QElapsedTimer m_clock;
    QTimer m_timer;
    int m_cornerRadius = 0;
};
