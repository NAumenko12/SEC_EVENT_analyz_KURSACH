#include "critical_alert_rule.h"

bool CriticalAlertRule::Accepts(const Event& event) const{
    return event.Type() == "ids_alert" && event.Detail("alert_severity") == "1";
}

string CriticalAlertRule::Key(const Event& event) const{
    string source = event.SourceIp().empty() ? " (адрес источника не указан)" : " с адреса " + event.SourceIp();
    return "«" + event.Detail("signature") + "»" + source;
}

string CriticalAlertRule::Describe(const string& key, int count, const Rule&) const{
    return "Suricata отметила срабатывание уровня 1 (наивысшего) " + key + ". Записей: " + to_string(count);
}
