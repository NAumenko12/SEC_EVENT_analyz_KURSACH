#pragma once
#include "window_rule.h"

using namespace std;

// PORT_SCAN, много разных TCP-портов одного узла с одного адреса
class PortScanRule : public WindowRule{
protected:
    bool Accepts(const Event& event) const override;
    string Key(const Event& event) const override;
    string Value(const Event& event) const override;
    string Describe(const string& key, int count, const Rule& settings) const override;
};
