#include "DetectionEngine.h"

#include <algorithm>
#include <utility>

using namespace std;

vector<FindingCandidate> DetectionEngine::analyze(const vector<NormalizedEvent>& events, const vector<DetectionRule>& rules) const {
    vector<FindingCandidate> findings;
    for (const DetectionRule& rule : rules) {
        vector<FindingCandidate> found = applyRule(events, rule);
        for (FindingCandidate& finding : found) {
            findings.push_back(move(finding));
        }
    }
    return findings;
}

vector<FindingCandidate> DetectionEngine::applyRule(const vector<NormalizedEvent>& events, const DetectionRule& rule) const {
    if (rule.thresholdValue <= 0) {
        return {};
    }
    // Для критического alert достаточно одной записи, окно времени не нужно.
    if (rule.code == "CRITICAL_SURICATA_ALERT") {
        return detectSuricataAlerts(events, rule);
    }
    if (rule.timeWindowSeconds <= 0) {
        return {};
    }
    if (rule.code == "SSH_BRUTE_FORCE") {
        return detectSshBruteForce(events, rule);
    }
    if (rule.code == "PORT_SCAN") {
        return detectPortScan(events, rule);
    }
    if (rule.code == "SYN_FLOOD") {
        return detectSynFlood(events, rule);
    }
    if (rule.code == "HORIZONTAL_SCAN" || rule.code == "ICMP_SWEEP") {
        return detectHostSweep(events, rule);
    }
    if (rule.code == "UDP_SCAN") {
        return detectUdpScan(events, rule);
    }
    if (rule.code == "REPEATED_SURICATA_ALERTS") {
        return detectSuricataAlerts(events, rule);
    }
    return {};
}

vector<size_t> DetectionEngine::findBusiestWindow(const vector<NormalizedEvent>& events, vector<size_t>& indexes, chrono::seconds window) const {
    sort(indexes.begin(), indexes.end(), [&events](size_t first, size_t second) {
        return events[first].occurredAt < events[second].occurredAt;
    });

    size_t left = 0;
    size_t bestStart = 0;
    size_t bestSize = 0;
    for (size_t right = 0; right < indexes.size(); ++right) {
        while (events[indexes[right]].occurredAt - events[indexes[left]].occurredAt > window) {
            ++left;
        }
        const size_t count = right - left + 1;
        if (count > bestSize) {
            bestStart = left;
            bestSize = count;
        }
    }
    return vector<size_t>(indexes.begin() + bestStart, indexes.begin() + bestStart + bestSize);
}
