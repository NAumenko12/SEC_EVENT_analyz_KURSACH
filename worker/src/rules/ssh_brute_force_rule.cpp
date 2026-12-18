#include "ssh_brute_force_rule.h"

// считаем неудачные входы и входы под несуществующим именем
bool SshBruteForceRule::Accepts(const Event& event) const{
    bool isFailure = event.Type() == "failed_ssh_login" || event.Type() == "invalid_user_login";
    return isFailure && !event.SourceIp().empty();
}

string SshBruteForceRule::Key(const Event& event) const{
    return event.SourceIp();
}

string SshBruteForceRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Неудачных входов по SSH с адреса " + key + " за " + to_string(settings.WindowSeconds()) +
           " с: " + to_string(count) + " (порог " + to_string(settings.Threshold()) + ")";
}
