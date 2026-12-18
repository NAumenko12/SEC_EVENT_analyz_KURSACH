#include "port_scan_rule.h"

// считаем только SYN, то есть попытки подключения
bool PortScanRule::Accepts(const Event& event) const{
    return event.Detail("syn") == "1" && event.DestinationPort() >= 0;
}

string PortScanRule::Key(const Event& event) const{
    return event.SourceIp() + " → " + event.DestinationIp();
}

string PortScanRule::Value(const Event& event) const{
    return to_string(event.DestinationPort());
}

string PortScanRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Разных TCP-портов, к которым были попытки подключения " + key + " за " +
           to_string(settings.WindowSeconds()) + " с: " + to_string(count) + " (порог " + to_string(settings.Threshold()) + ")";
}
