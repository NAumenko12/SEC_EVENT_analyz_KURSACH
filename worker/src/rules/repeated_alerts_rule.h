#pragma once
#include "window_rule.h"

using namespace std;

// REPEATED_SURICATA_ALERTS, серия срабатываний Suricata с одного IP
class RepeatedAlertsRule : public WindowRule{
protected:
    bool Accepts(const Event& event) const override;
    string Key(const Event& event) const override;
    string Describe(const string& key, int count, const Rule& settings) const override;
};
