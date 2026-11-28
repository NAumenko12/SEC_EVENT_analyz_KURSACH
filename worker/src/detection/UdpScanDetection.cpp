#include "DetectionEngine.h"

#include <algorithm>
#include <map>
#include <tuple>
#include <utility>

using namespace std;

vector<FindingCandidate> DetectionEngine::detectUdpScan(const vector<NormalizedEvent>& events, const DetectionRule& rule) const {
    vector<size_t> order;
    for (size_t index = 0; index < events.size(); ++index) {
        if (events[index].eventType == "network_packet") {
            order.push_back(index);
        }
    }
    stable_sort(order.begin(), order.end(), [&events](size_t first, size_t second) {
        return events[first].occurredAt < events[second].occurredAt;
    });

    // Сопоставляем заголовок UDP внутри ICMP с ранее виденным запросом.
    using Flow = tuple<string, string, uint16_t, uint16_t>;
    map<Flow, size_t> pending;
    map<size_t, size_t> replies;
    map<pair<string, string>, vector<size_t>> groups;
    for (size_t index : order) {
        const auto& event = events[index];
        if (event.protocol == "UDP" && event.sourceIp && event.destinationIp && event.sourcePort && event.destinationPort) {
            pending[{*event.sourceIp, *event.destinationIp, *event.sourcePort, *event.destinationPort}] = index;
        } else if (event.protocol == "ICMP" && event.quotedSourceIp && event.quotedDestinationIp &&
            event.quotedSourcePort && event.quotedDestinationPort && event.destinationIp == event.quotedSourceIp) {
            const Flow key{*event.quotedSourceIp, *event.quotedDestinationIp, *event.quotedSourcePort, *event.quotedDestinationPort};
            const auto request = pending.find(key);
            if (request != pending.end() && event.occurredAt - events[request->second].occurredAt <= chrono::seconds(5)) {
                groups[{*event.quotedSourceIp, *event.quotedDestinationIp}].push_back(request->second);
                replies[request->second] = index;
                pending.erase(request);
            }
        }
    }

    vector<FindingCandidate> findings;
    const size_t threshold = rule.thresholdValue;
    for (auto& [hosts, indexes] : groups) {
        const auto requests = findPortWindow(events, indexes, chrono::seconds(rule.timeWindowSeconds));
        if (requests.size() < threshold) {
            continue;
        }
        vector<size_t> evidence;
        const auto firstSeen = events[requests.front()].occurredAt;
        auto lastSeen = firstSeen;
        for (size_t index : requests) {
            const size_t reply = replies.at(index);
            evidence.push_back(index);
            evidence.push_back(reply);
            lastSeen = max(lastSeen, events[reply].occurredAt);
        }
        const string description = "На " + to_string(requests.size()) + " разных UDP-портов узла " + hosts.second +
            " за " + to_string(rule.timeWindowSeconds) + " секунд получены ответы ICMP «порт недоступен».";
        findings.push_back({
            rule.id, rule.severity, "Возможное UDP-сканирование", description, hosts.first, hosts.second,
            nullopt, firstSeen, lastSeen, rule.recommendation, move(evidence),
        });
    }
    return findings;
}
