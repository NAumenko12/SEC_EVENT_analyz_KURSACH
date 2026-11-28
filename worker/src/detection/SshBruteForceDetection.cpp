#include "DetectionEngine.h"

#include <map>
#include <string>
#include <utility>

using namespace std;

bool DetectionEngine::isFailedSshLogin(const NormalizedEvent& event) const {
    return event.sourceIp.has_value() && (event.eventType == "failed_ssh_login" || event.eventType == "invalid_user_login");
}

vector<FindingCandidate> DetectionEngine::detectSshBruteForce(const vector<NormalizedEvent>& events, const DetectionRule& rule) const {
    map<string, vector<size_t>> eventsByAddress;
    for (size_t index = 0; index < events.size(); ++index) {
        if (isFailedSshLogin(events[index])) {
            eventsByAddress[events[index].sourceIp.value()].push_back(index);
        }
    }
    vector<FindingCandidate> findings;
    const auto window = chrono::seconds(rule.timeWindowSeconds);
    const size_t threshold = rule.thresholdValue;
    for (auto& [sourceIp, indexes] : eventsByAddress) {
        auto relatedEvents = findBusiestWindow(events, indexes, window);
        if (relatedEvents.size() < threshold) {
            continue;
        }
        const string description = "Обнаружено " + to_string(relatedEvents.size()) + " неудачных попыток SSH-входа с адреса " + sourceIp + " за " + to_string(rule.timeWindowSeconds) + " секунд";
        findings.push_back(FindingCandidate{
            rule.id,
            rule.severity,
            "Возможный перебор пароля SSH",
            description,
            sourceIp,
            nullopt,
            nullopt,
            events[relatedEvents.front()].occurredAt,
            events[relatedEvents.back()].occurredAt,
            rule.recommendation,
            move(relatedEvents),
        });
    }
    return findings;
}
