#include "icmp_sweep_rule.h"

// ICMP тип 8 это Echo-запрос (ping)
bool IcmpSweepRule::Accepts(const Event& event) const{
    return event.Protocol() == "icmp" && event.Detail("icmp_type") == "8";
}

string IcmpSweepRule::Key(const Event& event) const{
    return event.SourceIp();
}

string IcmpSweepRule::Value(const Event& event) const{
    return event.DestinationIp();
}

string IcmpSweepRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Разных адресов, которым " + key + " отправил ICMP Echo-запрос, за " +
           to_string(settings.WindowSeconds()) + " с: " + to_string(count) + " (порог " + to_string(settings.Threshold()) + ")";
}
