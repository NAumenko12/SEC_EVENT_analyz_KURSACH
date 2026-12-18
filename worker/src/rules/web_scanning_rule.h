#pragma once
#include "window_rule.h"

using namespace std;

// WEB_SCANNING, много разных путей сайта с одного IP
class WebScanningRule : public WindowRule{
protected:
    bool Accepts(const Event& event) const override;
    string Key(const Event& event) const override;
    string Value(const Event& event) const override;
    string Describe(const string& key, int count, const Rule& settings) const override;
};
