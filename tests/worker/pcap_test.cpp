#include <iostream>
#include "parsers/parse_error.h"
#include "parsers/pcap_parser.h"
#include "rules/detector.h"
#include "pcap_writer.h"
#include "parse_tools.h"
#include "../check.h"

using namespace std;

vector<Rule> PcapRules(){
    return {Rule(5, "PORT_SCAN", 20, 30), Rule(6, "HORIZONTAL_SCAN", 15, 30), Rule(7, "ICMP_SWEEP", 10, 30),
            Rule(8, "UDP_SCAN", 5, 30), Rule(9, "SYN_FLOOD", 30, 10)};
}

ParseResult ParsePcap(const PcapWriter& writer){
    return ParseWith(PcapParser(), WriteTemp("sea_capture.pcap", writer.Data()));
}

string PcapError(const string& data){
    try{
        ParseWith(PcapParser(), WriteTemp("sea_bad.pcap", data));
    } catch (const ParseError& error){
        return error.what();
    }
    return "";
}

PcapWriter SynCapture(){
    PcapWriter writer;
    for (int i = 0; i < 53; ++i){
        string syn = writer.Syn(i < 20 ? 1000 + i : 1000);
        writer.Add(writer.Ipv4(writer.Address(192, 0, 2, 10), writer.Address(198, 51, 100, 20), 6, syn),
                   1700000000 + i / 4);
    }
    return writer;
}

PcapWriter ScanCapture(int replyDelay){
    PcapWriter writer;
    string source = writer.Address(192, 0, 2, 10);
    string target = writer.Address(198, 51, 100, 20);
    for (int i = 0; i < 15; ++i){
        writer.Add(writer.Ipv4(source, writer.Address(198, 51, 100, 20 + i), 6, writer.Syn(22)), 1700000000);
    }
    writer.Add(writer.Ipv4(source, target, 6, writer.Syn(22)), 1700000000);
    for (int i = 0; i < 10; ++i){
        writer.Add(writer.Ipv4(source, writer.Address(203, 0, 113, 20 + i), 1, writer.Icmp(8, 0, "")), 1700000000);
    }
    for (int i = 0; i < 5; ++i){
        string request = writer.Ipv4(source, target, 17, writer.Udp(1200 + i));
        writer.Add(request, 1700000000);
        writer.Add(writer.Ipv4(target, source, 1, writer.Icmp(3, 3, request)), 1700000000 + replyDelay);
    }
    writer.Add(writer.Ipv4(source, target, 17, writer.Udp(1300)), 1700000000, true);
    return writer;
}

void TestPcapParser(){
    ParseResult result = ParsePcap(SynCapture());
    const vector<Event>& events = result.Events();
    Check(result.Records() == 53 && events.size() == 53, "53 пакета — 53 события");
    Check(events[0].Type() == "network_packet" && events[0].Protocol() == "tcp", "тип события и протокол");
    Check(events[0].SourceIp() == "192.0.2.10" && events[0].SourcePort() == 53000, "источник");
    Check(events[0].DestinationIp() == "198.51.100.20" && events[0].DestinationPort() == 1000, "назначение");
    Check(events[0].Detail("syn") == "1" && events[0].OccurredAt() == "2023-11-14T22:13:20Z", "флаг SYN и время пакета");
    Check(events[0].Message() == "TCP 192.0.2.10:53000 → 198.51.100.20:1000 [SYN]", "сообщение: " + events[0].Message());
    ParseResult scans = ParsePcap(ScanCapture(0));
    const Event& reply = scans.Events()[27];
    Check(scans.Events().size() == 37, "файл со сканированиями: 37 событий");
    Check(reply.Detail("udp_port") == "1200" && reply.Detail("udp_target") == "198.51.100.20", "ICMP «порт недоступен» хранит исходный UDP-запрос");
    Check(scans.Events()[36].Truncated() && scans.Events()[36].Message().find("обрезан") != string::npos, "обрезанный пакет отмечен");
    PcapWriter other;
    other.AddFrame(string(12, '\0') + string("\x08\x06", 2) + string(28, '\0'), 1700000000, 0, false);
    string vlan = string(12, '\0') + string("\x81\x00\x00\x05\x08\x00", 6) +
                  other.Ipv4(other.Address(10, 0, 0, 1), other.Address(10, 0, 0, 2), 17, other.Udp(53));
    other.AddFrame(vlan, 1700000000, 250, false);
    ParseResult mixed = ParsePcap(other);
    Check(mixed.Records() == 2 && mixed.Events().size() == 1, "кадр ARP считается записью, но события не даёт");
    Check(mixed.Events()[0].DestinationPort() == 53 && mixed.Events()[0].LineNumber() == 2, "кадр с VLAN разобран, номер пакета 2");
    Check(mixed.Events()[0].OccurredAt() == "2023-11-14T22:13:20.000250Z", "микросекунды пакета");
}

void TestPcapErrors(){
    string good = SynCapture().Data();
    Check(PcapError(good.substr(0, good.size() - 1)).find("PCAP повреждён") != string::npos, "оборванный пакет: ошибка");
    Check(PcapError("not a capture").find("заголовок PCAP") != string::npos, "не PCAP: ошибка заголовка");
    PcapWriter raw(101);
    raw.Add(raw.Ipv4(raw.Address(10, 0, 0, 1), raw.Address(10, 0, 0, 2), 17, raw.Udp(53)), 1);
    Check(PcapError(raw.Data()).find("Ethernet") != string::npos, "захват без Ethernet: ошибка");
    PcapWriter big;
    string packet = raw.Ipv4(raw.Address(10, 0, 0, 1), raw.Address(10, 0, 0, 2), 17, raw.Udp(53));
    for (int i = 0; i < 50001; ++i){
        big.Add(packet, 1);
    }
    Check(PcapError(big.Data()).find("50 000") != string::npos, "больше 50 000 пакетов: ошибка");
}

void TestPcapRules(){
    vector<NewFinding> syn = Detector().Run(PcapRules(), ParsePcap(SynCapture()).Events());
    Check(syn.size() == 2 && CountRule(syn, 5) == 1 && CountRule(syn, 9) == 1, "53 SYN: сканирование портов и SYN-флуд");
    for (size_t i = 0; i < syn.size(); ++i){
        size_t expected = syn[i].RuleId() == 5 ? 20 : 33;
        Check(syn[i].Lines().size() == expected, "связанных пакетов " + to_string(expected) + ": " + syn[i].Description());
        Check(syn[i].SourceIp() == "192.0.2.10" && syn[i].DestinationIp() == "198.51.100.20", "адреса находки");
    }
    vector<NewFinding> scans = Detector().Run(PcapRules(), ParsePcap(ScanCapture(0)).Events());
    Check(scans.size() == 3 && CountRule(scans, 6) == 1 && CountRule(scans, 7) == 1 && CountRule(scans, 8) == 1,
          "горизонтальное сканирование, ICMP и UDP");
    for (size_t i = 0; i < scans.size(); ++i){
        if (scans[i].RuleId() == 6){
            Check(scans[i].Lines().size() == 15 && scans[i].DestinationIp().empty(), "15 разных узлов, общего назначения нет");
        }
        if (scans[i].RuleId() == 8){
            Check(scans[i].Lines().size() == 5 && scans[i].SourceIp() == "192.0.2.10", "5 UDP-запросов с ответом «порт недоступен»: " + scans[i].Description());
        }
    }
    vector<NewFinding> late = Detector().Run(PcapRules(), ParsePcap(ScanCapture(6)).Events());
    Check(CountRule(late, 8) == 0, "ответ через 6 с не связывается с UDP-запросом");
    Check(CountRule(Detector().Run(PcapRules(), ParsePcap(ScanCapture(5)).Events()), 8) == 1, "ответ через 5 с связывается");
}

int main(){
    try{
        TestPcapParser();
        TestPcapErrors();
        TestPcapRules();
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}
