#include "DetectionEngine.h"

#include <map>
#include <utility>

using namespace std;

vector<FindingCandidate> DetectionEngine::detectSuricataAlerts(const vector<NormalizedEvent>& events, const DetectionRule& rule) const {
    const bool critical = rule.code == "CRITICAL_SURICATA_ALERT";
    vector<FindingCandidate> findings;
    map<string, vector<size_t>> byAddress;
    for (size_t index = 0; index < events.size(); ++index) {
        const auto& event = events[index];
        if (event.eventType != "ids_alert") {
            continue;
        }
        if (critical && event.alertSeverity == 1) {
            findings.push_back({
                rule.id, rule.severity, "Критическое срабатывание Suricata", event.message,
                event.sourceIp, event.destinationIp, nullopt, event.occurredAt, event.occurredAt,
                rule.recommendation, {index},
            });
        } else if (!critical && event.sourceIp) {
            byAddress[*event.sourceIp].push_back(index);
        }
    }
    const size_t threshold = rule.thresholdValue;
    for (auto& [address, indexes] : byAddress) {
        auto related = findBusiestWindow(events, indexes, chrono::seconds(rule.timeWindowSeconds));
        if (related.size() < threshold) {
            continue;
        }
        const string description = "Suricata отметила " + to_string(related.size()) + " событий с адреса " +
            address + " за " + to_string(rule.timeWindowSeconds) + " секунд.";
        findings.push_back({
            rule.id, rule.severity, "Серия срабатываний Suricata", description, address, nullopt,
            nullopt, events[related.front()].occurredAt, events[related.back()].occurredAt,
            rule.recommendation, move(related),
        });
    }
    return findings;
}
