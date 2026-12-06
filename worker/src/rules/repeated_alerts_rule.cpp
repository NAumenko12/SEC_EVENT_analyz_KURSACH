#include "repeated_alerts_rule.h"

bool RepeatedAlertsRule::Accepts(const Event& event) const{
    return event.Type() == "ids_alert" && !event.SourceIp().empty();
}

string RepeatedAlertsRule::Key(const Event& event) const{
    return event.SourceIp();
}

string RepeatedAlertsRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Срабатываний Suricata с адреса " + key + " за " + to_string(settings.WindowSeconds()) + " с: " +
           to_string(count) + " (порог " + to_string(settings.Threshold()) + ")";
}
