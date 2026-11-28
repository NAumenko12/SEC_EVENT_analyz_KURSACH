#include "detection/DetectionEngine.h"
#include "logs/TextLogReader.h"
#include "suricata/SuricataParser.h"

#include <cassert>
#include <iostream>

using namespace std;

int main() {
    SuricataParser parser;
    const auto result = parseTextLog("examples/demo-eve.jsonl", parser);
    assert(result.processedRecords == 5);
    assert(result.events.size() == 5);
    assert(result.events.front().severity == "critical");
    assert(result.events.front().sourceIp == "192.0.2.10");
    assert(result.events.front().destinationPort == 443);
    assert(!parser.parseLine(R"({"event_type":"flow","timestamp":"2026-11-28T12:00:00Z"})", 1));

    const auto first = parser.parseLine(R"({"event_type":"alert","timestamp":"2026-11-28T15:00:00.100000+0300","alert":{"severity":1,"signature":"Тест"}})", 1);
    assert(first && first->occurredAt == result.events.front().occurredAt);
    bool rejected = false;
    try {
        parser.parseLine("{broken}", 7);
    } catch (const SuricataReadError& error) {
        rejected = string(error.what()).find("7") != string::npos;
    }
    assert(rejected);

    const DetectionRule critical{1, "CRITICAL_SURICATA_ALERT", "critical", "", "", 1, 0, nullopt};
    const DetectionRule repeated{2, "REPEATED_SURICATA_ALERTS", "high", "", "", 5, 60, nullopt};
    DetectionEngine engine;
    const auto findings = engine.analyze(result.events, {critical, repeated});
    assert(findings.size() == 2);
    assert(findings[0].eventIndexes.size() == 1);
    assert(findings[1].eventIndexes.size() == 5);
    assert(engine.analyze({result.events[0], result.events[1]}, {repeated}).empty());
    cout << "Suricata: формат, время и два правила проверены\n";
}
