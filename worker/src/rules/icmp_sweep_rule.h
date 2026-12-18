#pragma once
#include "window_rule.h"

using namespace std;

// ICMP_SWEEP, ping многих адресов с одного источника
class IcmpSweepRule : public WindowRule{
protected:
    bool Accepts(const Event& event) const override;
    string Key(const Event& event) const override;
    string Value(const Event& event) const override;
    string Describe(const string& key, int count, const Rule& settings) const override;
};
