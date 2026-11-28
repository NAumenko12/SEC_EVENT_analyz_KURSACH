#pragma once

#include "Detection.h"
#include "NormalizedEvent.h"

#include <vector>

using namespace std;

class DetectionEngine {
public:
    vector<FindingCandidate> analyze(const vector<NormalizedEvent>& events, const vector<DetectionRule>& rules) const;

private:
    vector<FindingCandidate> applyRule(const vector<NormalizedEvent>& events, const DetectionRule& rule) const;
    bool isFailedSshLogin(const NormalizedEvent& event) const;
    vector<FindingCandidate> detectSshBruteForce(const vector<NormalizedEvent>& events, const DetectionRule& rule) const;
    vector<FindingCandidate> detectPortScan(const vector<NormalizedEvent>& events, const DetectionRule& rule) const;
    vector<FindingCandidate> detectSynFlood(const vector<NormalizedEvent>& events, const DetectionRule& rule) const;
    vector<FindingCandidate> detectHostSweep(const vector<NormalizedEvent>& events, const DetectionRule& rule) const;
    vector<FindingCandidate> detectUdpScan(const vector<NormalizedEvent>& events, const DetectionRule& rule) const;
    vector<FindingCandidate> detectSuricataAlerts(const vector<NormalizedEvent>& events, const DetectionRule& rule) const;
    vector<size_t> findPortWindow(const vector<NormalizedEvent>& events, vector<size_t>& indexes, chrono::seconds window) const;
    vector<size_t> findHostWindow(const vector<NormalizedEvent>& events, vector<size_t>& indexes, chrono::seconds window) const;
    vector<size_t> findBusiestWindow(const vector<NormalizedEvent>& events, vector<size_t>& indexes, chrono::seconds window) const;
};
