#include "detection/DetectionEngine.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

using namespace std;

NormalizedEvent failedLogin(const string& sourceIp, chrono::system_clock::time_point occurredAt) {
    NormalizedEvent event;
    event.occurredAt = occurredAt;
    event.eventType = "failed_ssh_login";
    event.outcome = "failure";
    event.sourceIp = sourceIp;
    event.message = "Неудачный SSH-вход";
    event.rawEvent = "test";
    return event;
}

int main() {
    const auto start = chrono::system_clock::time_point{};
    const vector<NormalizedEvent> events{
        failedLogin("192.0.2.10", start),
        failedLogin("192.0.2.10", start + chrono::seconds(30)),
        failedLogin("192.0.2.20", start + chrono::seconds(35)),
        failedLogin("192.0.2.10", start + chrono::seconds(60)),
        failedLogin("192.0.2.10", start + chrono::seconds(300)),
    };
    const DetectionRule rule{
        7,
        "SSH_BRUTE_FORCE",
        "high",
        "Possible SSH Brute Force",
        "Много неудачных попыток входа по SSH",
        3,
        120,
        "Проверить источник соединений",
    };

    const auto findings = DetectionEngine{}.analyze(
        events,
        { rule });
    assert(findings.size() == 1);
    assert(findings.front().ruleId == 7);
    assert(findings.front().sourceIp == "192.0.2.10");
    assert(findings.front().eventIndexes.size() == 3);
    assert(findings.front().firstSeen == start);
    assert(findings.front().lastSeen == start + chrono::seconds(60));

    cout << "DetectionEngine: все проверки пройдены\n";
}
