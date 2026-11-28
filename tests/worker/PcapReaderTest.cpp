#include "detection/DetectionEngine.h"
#include "pcap/PcapReader.h"

#include <cassert>
#include <iostream>

using namespace std;

void testScans(const PcapReader& reader, const DetectionEngine& engine, const char* filename) {
    const auto capture = reader.read(filename);
    assert(capture.events.size() == 37);
    assert(capture.events.back().captureTruncated);
    const DetectionRule horizontal{3, "HORIZONTAL_SCAN", "medium", "", "", 15, 30, nullopt};
    const DetectionRule icmp{4, "ICMP_SWEEP", "medium", "", "", 10, 30, nullopt};
    const DetectionRule udp{5, "UDP_SCAN", "medium", "", "", 5, 30, nullopt};
    const auto findings = engine.analyze(capture.events, {horizontal, icmp, udp});
    assert(findings.size() == 3);
    assert(findings[0].eventIndexes.size() == 15);
    assert(findings[1].eventIndexes.size() == 10);
    assert(findings[2].eventIndexes.size() == 10);
    for (size_t i = 0; i < findings[2].eventIndexes.size(); i += 2) {
        const auto& request = capture.events[findings[2].eventIndexes[i]];
        const auto& reply = capture.events[findings[2].eventIndexes[i + 1]];
        assert(request.protocol == "UDP" && reply.protocol == "ICMP");
        assert(request.destinationPort == reply.quotedDestinationPort);
    }
    auto requestsOnly = capture.events;
    for (auto& event : requestsOnly) {
        event.quotedSourceIp.reset();
    }
    assert(engine.analyze(requestsOnly, {udp}).empty());
    assert(engine.analyze(vector<NormalizedEvent>(14, capture.events.front()), {horizontal}).empty());
}

int main(int argc, char** argv) {
    assert(argc == 4);
    const PcapReader reader;
    const auto capture = reader.read(argv[1]);
    assert(capture.processedRecords == 53);
    assert(capture.events.size() == 53);
    const auto& first = capture.events.front();
    assert(first.sourceIp == "192.0.2.10");
    assert(first.destinationIp == "198.51.100.20");
    assert(first.sourcePort == 53000);
    assert(first.destinationPort == 1000);
    assert(first.tcpSyn);
    assert(first.sourceLineNumber == 1);

    const DetectionRule rule{1, "PORT_SCAN", "high", "Сканирование", "", 20, 30, nullopt};
    const DetectionEngine engine;
    const auto findings = engine.analyze(capture.events, {rule});
    assert(findings.size() == 1);
    assert(findings.front().eventIndexes.size() == 20);
    assert(engine.analyze({first, first, first}, {rule}).empty());
    auto differentTargets = capture.events;
    differentTargets.front().destinationIp = "198.51.100.21";
    differentTargets.erase(differentTargets.begin() + 20, differentTargets.end());
    assert(engine.analyze(differentTargets, {rule}).empty());

    const DetectionRule floodRule{2, "SYN_FLOOD", "medium", "SYN-флуд", "", 30, 10, nullopt};
    const auto floodFindings = engine.analyze(capture.events, {floodRule});
    assert(floodFindings.size() == 1);
    assert(floodFindings.front().eventIndexes.size() == 33);
    assert(floodFindings.front().destinationIp == "198.51.100.20");
    assert(engine.analyze(vector<NormalizedEvent>(capture.events.begin(), capture.events.begin() + 20), {floodRule}).empty());

    vector<NormalizedEvent> spacedPackets(30, first);
    for (size_t index = 0; index < spacedPackets.size(); ++index) {
        spacedPackets[index].occurredAt += chrono::seconds(index);
    }
    assert(engine.analyze(spacedPackets, {floodRule}).empty());
    for (auto& packet : spacedPackets) {
        packet.occurredAt = first.occurredAt;
        packet.tcpSyn = false;
    }
    assert(engine.analyze(spacedPackets, {floodRule}).empty());

    bool brokenRejected = false;
    try {
        reader.read(argv[2]);
    } catch (const PcapReadError&) {
        brokenRejected = true;
    }
    assert(brokenRejected);
    testScans(reader, engine, argv[3]);
    cout << "PCAP: пять правил, обрезанные пакеты и повреждённый файл проверены\n";
}
