#include "horizontal_scan_rule.h"

bool HorizontalScanRule::Accepts(const Event& event) const{
    return event.Detail("syn") == "1" && event.DestinationPort() >= 0;
}

string HorizontalScanRule::Key(const Event& event) const{
    return event.SourceIp() + " → TCP-порт " + to_string(event.DestinationPort());
}

// считаем разные адреса назначения
string HorizontalScanRule::Value(const Event& event) const{
    return event.DestinationIp();
}

string HorizontalScanRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Разных узлов, к которым были попытки подключения " + key + " за " +
           to_string(settings.WindowSeconds()) + " с: " + to_string(count) + " (порог " + to_string(settings.Threshold()) + ")";
}
