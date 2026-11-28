#include "DetectionEngine.h"

#include <algorithm>
#include <map>
#include <set>
#include <utility>

using namespace std;

vector<size_t> DetectionEngine::findHostWindow(const vector<NormalizedEvent>& events, vector<size_t>& indexes, chrono::seconds window) const {
    sort(indexes.begin(), indexes.end(), [&events](size_t first, size_t second) {
        return events[first].occurredAt < events[second].occurredAt;
    });
    map<string, size_t> hostCounts;
    size_t left = 0;
    size_t bestLeft = 0;
    size_t bestRight = 0;
    size_t bestCount = 0;
    for (size_t right = 0; right < indexes.size(); ++right) {
        const auto& event = events[indexes[right]];
        ++hostCounts[*event.destinationIp];
        while (event.occurredAt - events[indexes[left]].occurredAt > window) {
            const auto& address = *events[indexes[left++]].destinationIp;
            if (--hostCounts[address] == 0) {
                hostCounts.erase(address);
            }
        }
        if (hostCounts.size() > bestCount) {
            bestCount = hostCounts.size();
            bestLeft = left;
            bestRight = right;
        }
    }
    vector<size_t> related;
    set<string> seen;
    for (size_t index = bestLeft; bestCount != 0 && index <= bestRight; ++index) {
        if (seen.insert(*events[indexes[index]].destinationIp).second) {
            related.push_back(indexes[index]);
        }
    }
    return related;
}

vector<FindingCandidate> DetectionEngine::detectHostSweep(const vector<NormalizedEvent>& events, const DetectionRule& rule) const {
    const bool icmp = rule.code == "ICMP_SWEEP";
    map<pair<string, uint16_t>, vector<size_t>> groups;
    for (size_t index = 0; index < events.size(); ++index) {
        const auto& event = events[index];
        if (event.eventType != "network_packet" || !event.sourceIp || !event.destinationIp) {
            continue;
        }
        if (icmp && event.icmpEchoRequest) {
            groups[{*event.sourceIp, 0}].push_back(index);
        } else if (!icmp && event.tcpSyn && event.destinationPort) {
            groups[{*event.sourceIp, *event.destinationPort}].push_back(index);
        }
    }
    vector<FindingCandidate> findings;
    const size_t threshold = rule.thresholdValue;
    for (auto& [group, indexes] : groups) {
        auto related = findHostWindow(events, indexes, chrono::seconds(rule.timeWindowSeconds));
        if (related.size() < threshold) {
            continue;
        }
        const string target = icmp ? "запросы ICMP Echo" : "TCP SYN на порт " + to_string(group.second);
        const string description = "Адрес " + group.first + " отправил " + target + " на " +
            to_string(related.size()) + " разных узлов за " + to_string(rule.timeWindowSeconds) + " секунд.";
        findings.push_back({
            rule.id, rule.severity, icmp ? "Возможный поиск устройств по ICMP" : "Возможное горизонтальное сканирование",
            description, group.first, nullopt, nullopt, events[related.front()].occurredAt,
            events[related.back()].occurredAt, rule.recommendation, move(related),
        });
    }
    return findings;
}
