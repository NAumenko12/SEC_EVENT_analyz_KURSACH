#include "DetectionEngine.h"

#include <map>
#include <utility>

using namespace std;

vector<FindingCandidate> DetectionEngine::detectSynFlood(const vector<NormalizedEvent>& events, const DetectionRule& rule) const {
    map<pair<string, uint16_t>, vector<size_t>> eventsByTarget;
    for (size_t index = 0; index < events.size(); ++index) {
        const auto& event = events[index];
        if (event.eventType != "network_packet" || !event.tcpSyn || !event.destinationIp || !event.destinationPort) {
            continue;
        }
        const auto target = make_pair(*event.destinationIp, *event.destinationPort);
        eventsByTarget[target].push_back(index);
    }

    vector<FindingCandidate> findings;
    const size_t threshold = rule.thresholdValue;
    const auto window = chrono::seconds(rule.timeWindowSeconds);
    for (auto& [target, indexes] : eventsByTarget) {
        auto related = findBusiestWindow(events, indexes, window);
        if (related.size() < threshold) {
            continue;
        }

        const auto& [address, port] = target;
        const string description = "На " + address + ", порт " + to_string(port) + ", пришло " + to_string(related.size()) +
            " пакетов TCP SYN за " + to_string(rule.timeWindowSeconds) + " секунд. Это всплеск трафика, а не подтверждение атаки.";
        findings.push_back({
            rule.id,
            rule.severity,
            "Возможный SYN-флуд",
            description,
            nullopt,
            address,
            nullopt,
            events[related.front()].occurredAt,
            events[related.back()].occurredAt,
            rule.recommendation,
            move(related),
        });
    }
    return findings;
}
