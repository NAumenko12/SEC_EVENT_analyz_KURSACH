#include "syn_flood_rule.h"

bool SynFloodRule::Accepts(const Event& event) const{
    return event.Detail("syn") == "1" && event.DestinationPort() >= 0;
}

// группируем по цели, а не по источнику, источники могут быть подделаны
string SynFloodRule::Key(const Event& event) const{
    return event.DestinationIp() + ":" + to_string(event.DestinationPort());
}

string SynFloodRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Пакетов TCP SYN на " + key + " за " + to_string(settings.WindowSeconds()) + " с: " +
           to_string(count) + " (порог " + to_string(settings.Threshold()) + "). Это превышение порога, а не подтверждённый отказ в обслуживании";
}
