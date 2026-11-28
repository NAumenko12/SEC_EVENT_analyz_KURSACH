#include "DetectionEngine.h"

#include <algorithm>
#include <map>
#include <set>
#include <utility>

using namespace std;

vector<size_t> DetectionEngine::findPortWindow(const vector<NormalizedEvent>& events, vector<size_t>& indexes, chrono::seconds window) const {
    sort(indexes.begin(), indexes.end(), [&events](size_t a, size_t b) {
        return events[a].occurredAt < events[b].occurredAt;
    });
    map<uint16_t, size_t> ports;
    size_t left = 0;
    size_t bestLeft = 0;
    size_t bestRight = 0;
    size_t bestCount = 0;
    for (size_t right = 0; right < indexes.size(); ++right) {
        const auto& event = events[indexes[right]];
        ++ports[*event.destinationPort];
        while (event.occurredAt - events[indexes[left]].occurredAt > window) {
            const uint16_t port = *events[indexes[left++]].destinationPort;
            if (--ports[port] == 0) {
                ports.erase(port);
            }
        }
        if (ports.size() > bestCount) {
            bestCount = ports.size();
            bestLeft = left;
            bestRight = right;
        }
    }
    vector<size_t> related;
    set<uint16_t> seen;
    for (size_t index = bestLeft; bestCount != 0 && index <= bestRight; ++index) {
        if (seen.insert(*events[indexes[index]].destinationPort).second) {
            related.push_back(indexes[index]);
        }
    }
    return related;
}

vector<FindingCandidate> DetectionEngine::detectPortScan(const vector<NormalizedEvent>& events, const DetectionRule& rule) const {
    map<pair<string, string>, vector<size_t>> groups;
    for (size_t index = 0; index < events.size(); ++index) {
        const auto& event = events[index];
        if (event.eventType == "network_packet" && event.tcpSyn && event.sourceIp && event.destinationIp && event.destinationPort) {
            groups[{*event.sourceIp, *event.destinationIp}].push_back(index);
        }
    }
    vector<FindingCandidate> findings;
    const size_t threshold = rule.thresholdValue;
    for (auto& [hosts, indexes] : groups) {
        auto related = findPortWindow(events, indexes, chrono::seconds(rule.timeWindowSeconds));
        if (related.size() < threshold) {
            continue;
        }
        findings.push_back({
            rule.id,
            rule.severity,
            "Возможное сканирование портов",
            "Обнаружены TCP SYN к " + to_string(related.size()) + " разным портам " + hosts.second + " за " + to_string(rule.timeWindowSeconds) + " секунд.",
            hosts.first,
            hosts.second,
            nullopt,
            events[related.front()].occurredAt,
            events[related.back()].occurredAt,
            rule.recommendation,
            move(related),
        });
    }
    return findings;
}
