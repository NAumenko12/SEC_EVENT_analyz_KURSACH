#include <iostream>
#include "parsers/suricata_parser.h"
#include "rules/detector.h"
#include "parse_tools.h"
#include "../check.h"

using namespace std;

string Alert(const string& time, const string& source, int severity){
    return "{\"timestamp\":\"" + time + "\",\"event_type\":\"alert\",\"src_ip\":\"" + source +
           "\",\"dest_ip\":\"198.51.100.20\",\"src_port\":40000,\"dest_port\":22,\"proto\":\"TCP\"," +
           "\"alert\":{\"severity\":" + to_string(severity) + ",\"signature\":\"Тест\"}}\n";
}

vector<NewFinding> SuricataFindings(const string& log){
    ParseResult result = ParseWith(SuricataParser(), WriteTemp("sea_eve.jsonl", log));
    vector<Rule> rules = {Rule(10, "CRITICAL_SURICATA_ALERT", 1, 0), Rule(11, "REPEATED_SURICATA_ALERTS", 5, 60)};
    return Detector().Run(rules, result.Events());
}

string Alerts(int count, int step, const string& source, int severity){
    string log;
    for (int i = 0; i < count; ++i){
        string second = string(i * step < 10 ? "0" : "") + to_string(i * step % 60);
        string minute = to_string(10 + i * step / 60);
        log += Alert("2026-12-01T10:" + minute + ":" + second + "Z", source, severity);
    }
    return log;
}

void TestSuricataParser(){
    ParseResult demo = ParseWith(SuricataParser(), "examples/demo-eve.jsonl");
    const vector<Event>& events = demo.Events();
    Check(demo.Records() == 5 && events.size() == 5, "demo-eve.jsonl: 5 записей, 5 событий");
    Check(events[0].Type() == "ids_alert" && events[0].Severity() == "critical" && events[1].Severity() == "high",
          "уровень 1 — критический, уровень 2 — высокий");
    Check(events[0].OccurredAt() == "2026-11-28T12:00:00.100000Z", "время с долями секунды: " + events[0].OccurredAt());
    Check(events[0].SourceIp() == "192.0.2.10" && events[0].SourcePort() == 53000, "источник");
    Check(events[0].DestinationIp() == "198.51.100.20" && events[0].DestinationPort() == 443, "назначение");
    Check(events[0].Protocol() == "tcp" && events[0].Message() == "Учебное критическое срабатывание", "протокол и сигнатура");
    string log = string("{\"timestamp\":\"2026-12-01T10:00:00+0000\",\"event_type\":\"flow\"}\n") +
                 "мусор\n[1, 2]\n" +
                 "{\"timestamp\":\"2026-12-01T13:00:00+03:00\",\"event_type\":\"alert\",\"src_ip\":\"2001:db8::5\"," +
                 "\"src_port\":70000,\"dest_ip\":\"not-ip\",\"proto\":\"GRE\",\"alert\":{\"severity\":3,\"signature\":\"A\\u0000B\"}}\n" +
                 "{\"timestamp\":\"2026-12-01T10:00:00Z\",\"event_type\":\"alert\",\"alert\":{\"severity\":1}}\n" +
                 "{\"timestamp\":\"2026-13-01T10:00:00Z\",\"event_type\":\"alert\",\"alert\":{\"severity\":1,\"signature\":\"X\"}}\n" +
                 "{\"timestamp\":\"2026-12-01T10:00:00\",\"event_type\":\"alert\",\"alert\":{\"severity\":4,\"signature\":\"Y\"}}\n";
    ParseResult other = ParseWith(SuricataParser(), WriteTemp("sea_eve_other.jsonl", log));
    Check(other.Records() == 7 && other.Events().size() == 2, "7 записей: flow, мусор и неполные alert событий не дают");
    const Event& first = other.Events()[0];
    Check(first.OccurredAt() == "2026-12-01T10:00:00Z" && first.SourceIp() == "2001:db8::5", "пояс +03:00 и адрес IPv6");
    Check(first.SourcePort() == -1 && first.DestinationIp().empty() && first.Protocol().empty(), "порт 70000, «not-ip» и GRE отброшены");
    Check(first.Message() == "A" && first.Severity() == "medium", "сигнатура обрезана на нулевом символе, уровень 3 — средний");
    Check(other.Events()[1].Severity() == "low" && other.Events()[1].LineNumber() == 7, "время без пояса — UTC, уровень 4 — низкий");
}

void TestSuricataRules(){
    vector<NewFinding> demo = SuricataFindings(ReadFile("examples/demo-eve.jsonl"));
    Check(demo.size() == 2 && CountRule(demo, 10) == 1 && CountRule(demo, 11) == 1, "demo-eve.jsonl: 2 находки");
    for (size_t i = 0; i < demo.size(); ++i){
        size_t expected = demo[i].RuleId() == 10 ? 1 : 5;
        Check(demo[i].Lines().size() == expected && demo[i].SourceIp() == "192.0.2.10", demo[i].Description());
    }
    Check(SuricataFindings(Alerts(4, 1, "10.0.0.1", 2)).empty(), "4 срабатывания уровня 2: находок нет");
    Check(CountRule(SuricataFindings(Alerts(5, 14, "10.0.0.1", 2)), 11) == 1, "5 срабатываний за 56 с: серия");
    Check(CountRule(SuricataFindings(Alerts(5, 15, "10.0.0.1", 2)), 11) == 0, "5 срабатываний за 60 с: не серия");
    Check(CountRule(SuricataFindings(Alerts(5, 1, "", 2)), 11) == 0, "без адреса источника серия не считается");
    vector<NewFinding> critical = SuricataFindings(Alerts(3, 1, "10.0.0.1", 1) + Alerts(1, 1, "10.0.0.2", 1));
    Check(CountRule(critical, 10) == 2, "критические срабатывания: по находке на сигнатуру и адрес");
}

int main(){
    try{
        TestSuricataParser();
        TestSuricataRules();
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}
