#include "web_scanning_rule.h"

bool WebScanningRule::Accepts(const Event& event) const{
    return event.Type() == "web_request" && !event.SourceIp().empty() && !event.Detail("path").empty();
}

string WebScanningRule::Key(const Event& event) const{
    return event.SourceIp();
}

// считаем разные пути, повтор одного пути не увеличивает счёт
string WebScanningRule::Value(const Event& event) const{
    return event.Detail("path");
}

string WebScanningRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Разных путей, запрошенных с адреса " + key + " за " + to_string(settings.WindowSeconds()) +
           " с: " + to_string(count) + " (порог " + to_string(settings.Threshold()) + ")";
}
