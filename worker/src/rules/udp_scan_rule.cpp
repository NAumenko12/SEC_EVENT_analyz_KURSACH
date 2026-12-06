#include "udp_scan_rule.h"
#include <map>

UdpScanRule::UdpScanRule() : replyDelay(5 * 1000000LL){}

vector<const Event*> UdpScanRule::Select(const vector<Event>& events) const{
    map<string, vector<long long>> replies;
    for (size_t i = 0; i < events.size(); ++i){
        if (Accepts(events[i])){
            string request = events[i].Detail("udp_source") + " " + events[i].Detail("udp_target") + " " + events[i].Detail("udp_port");
            replies[request].push_back(events[i].Moment());
        }
    }
    vector<const Event*> selected;
    for (size_t i = 0; i < events.size(); ++i){
        if (events[i].Protocol() != "udp" || events[i].DestinationPort() < 0){
            continue;
        }
        string request = events[i].SourceIp() + " " + events[i].DestinationIp() + " " + to_string(events[i].DestinationPort());
        auto found = replies.find(request);
        if (found == replies.end()){
            continue;
        }
        for (long long answered : found->second){
            long long delay = answered - events[i].Moment();
            if (delay >= 0 && delay <= replyDelay){
                selected.push_back(&events[i]);
                break;
            }
        }
    }
    return selected;
}

bool UdpScanRule::Accepts(const Event& event) const{
    return event.Protocol() == "icmp" && !event.Detail("udp_port").empty() &&
           event.Detail("udp_target") == event.SourceIp() && event.Detail("udp_source") == event.DestinationIp();
}

string UdpScanRule::Key(const Event& event) const{
    return event.SourceIp() + " → " + event.DestinationIp();
}

string UdpScanRule::Value(const Event& event) const{
    return to_string(event.DestinationPort());
}

string UdpScanRule::Describe(const string& key, int count, const Rule& settings) const{
    return "Закрытых UDP-портов (ответ ICMP «порт недоступен») при запросах " + key + " за " +
           to_string(settings.WindowSeconds()) + " с: " + to_string(count) + " (порог " + to_string(settings.Threshold()) + ")";
}
