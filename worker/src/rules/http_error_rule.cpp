#include "http_error_rule.h"

bool HttpErrorRule::Accepts(const Event& event) const{
    string status = event.Detail("status");
    return event.Type() == "web_request" && !event.SourceIp().empty() && !status.empty() && stoi(status) >= 400;
}

string HttpErrorRule::Key(const Event& event) const{
    return event.SourceIp();
}

string HttpErrorRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Ответов с кодом 400 и выше для адреса " + key + " за " + to_string(settings.WindowSeconds()) +
           " с: " + to_string(count) + " (порог " + to_string(settings.Threshold()) + ")";
}
