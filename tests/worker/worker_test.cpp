#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include "parsers/nginx_log_parser.h"
#include "parsers/parse_error.h"
#include "parsers/pcap_parser.h"
#include "parsers/ssh_log_parser.h"
#include "parsers/suricata_parser.h"
#include "parsers/time_text.h"
#include "rules/detector.h"
#include "pcap_writer.h"
#include "test_observer.h"

using namespace std;

void Check(bool isOk, const string& text){
    if (!isOk){
        throw runtime_error("ОШИБКА: " + text);
    }
    cout << "OK: " << text << '\n';
}

string WriteTemp(const string& name, const string& text){
    string path = (filesystem::temp_directory_path() / name).string();
    ofstream(path, ios::binary) << text;
    return path;
}

ParseResult ParseWith(const LogParser& parser, const string& path){
    ParseResult result(int32_t(filesystem::file_size(path)));
    parser.Parse(path, result);
    return result;
}

ParseResult ParseFile(const string& path){
    return ParseWith(SshLogParser(), path);
}

string Request(const string& ip, int second, const string& path, int status){
    string time = string(second / 60 < 10 ? "0" : "") + to_string(second / 60) + ":" +
                  string(second % 60 < 10 ? "0" : "") + to_string(second % 60);
    return ip + " - - [01/Dec/2026:10:" + time + " +0000] \"GET " + path + " HTTP/1.1\" " +
           to_string(status) + " 10 \"-\" \"curl\"\n";
}

vector<NewFinding> NginxFindings(const string& log){
    ParseResult result = ParseWith(NginxLogParser(), WriteTemp("sea_nginx_rule.log", log));
    vector<Rule> rules = {Rule(2, "SENSITIVE_PATH_PROBING", 1, 0), Rule(3, "WEB_SCANNING", 20, 60),
                          Rule(4, "HIGH_HTTP_ERROR_RATE", 30, 60)};
    return Detector().Run(rules, result.Events());
}

int CountRule(const vector<NewFinding>& findings, uint32_t ruleId){
    int count = 0;
    for (size_t i = 0; i < findings.size(); ++i){
        if (findings[i].RuleId() == ruleId){
            ++count;
        }
    }
    return count;
}

string Requests(const string& ip, int count, int step, int status, bool isSamePath){
    string log;
    for (int i = 0; i < count; ++i){
        log += Request(ip, i * step, isSamePath ? "/same" : "/page" + to_string(i), status);
    }
    return log;
}

string FailedLines(int count, int step, const string& ip){
    string text;
    for (int i = 0; i < count; ++i){
        int second = i * step;
        text += "Dec  1 10:" + string(second / 60 < 10 ? "0" : "") + to_string(second / 60) + ":" +
                string(second % 60 < 10 ? "0" : "") + to_string(second % 60) +
                " host sshd[1]: Failed password for root from " + ip + " port 4000 ssh2\n";
    }
    return text;
}

int CountFindings(const string& log){
    ParseResult result = ParseFile(WriteTemp("sea_ssh_rule.log", log));
    vector<Rule> rules = {Rule(1, "SSH_BRUTE_FORCE", 10, 120)};
    return int(Detector().Run(rules, result.Events()).size());
}

void TestDemoLog(){
    ParseResult result = ParseFile("examples/demo-auth.log");
    const vector<Event>& events = result.Events();
    Check(result.Records() == 10 && events.size() == 10, "demo-auth.log: 10 записей и 10 событий");
    Check(events[0].Type() == "invalid_user_login" && events[0].Username() == "admin", "тип события и имя пользователя");
    Check(events[0].SourceIp() == "203.0.113.42" && events[0].SourcePort() == 51001, "адрес и порт источника");
    Check(events[1].Moment() - events[0].Moment() == 5000000, "между строками ровно 5 с");
    Check(events[0].OccurredAt().substr(4) == "-11-21T12:00:00Z", "время в UTC: " + events[0].OccurredAt());
    Check(events[0].LineNumber() == 1 && events[9].LineNumber() == 10, "номера исходных строк");
}

void TestFixture(){
    ParseResult result = ParseFile("tests/fixtures/auth.log");
    const vector<Event>& events = result.Events();
    Check(result.Records() == 5 && events.size() == 4, "auth.log: 5 записей, 4 события (systemd пропущен)");
    Check(events[0].Type() == "failed_ssh_login" && events[0].Outcome() == "failure", "неудачный вход");
    Check(events[1].Type() == "invalid_user_login" && events[1].SourceIp() == "2001:db8::10", "адрес IPv6");
    Check(events[2].Type() == "successful_ssh_login" && events[2].Outcome() == "success", "успешный вход");
    Check(events[3].Type() == "sudo_command" && events[3].Username() == "analyst", "команда sudo");
    Check(events[3].SourceIp().empty() && events[3].SourcePort() == -1, "у sudo нет адреса: поле пустое");
}

void TestBadLines(){
    string log = "Dec  1 10:00:00 host sshd[1]: Failed password for root from gateway.local port 22 ssh2\n"
                 "\n"
                 "это не строка журнала\n"
                 "Foo  1 10:00:00 host sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2\r\n"
                 "Dec  1 10:00:01 host sshd[1]: Failed password for root from 10.0.0.1 port 99999 ssh2\r\n";
    ParseResult result = ParseFile(WriteTemp("sea_bad.log", log));
    const vector<Event>& events = result.Events();
    Check(result.Records() == 4, "пустая строка не считается записью");
    Check(events.size() == 2, "мусор и неизвестный месяц пропущены");
    Check(events[0].SourceIp().empty(), "имя узла вместо IP: адрес пустой, а не выдуманный");
    Check(events[1].SourcePort() == -1, "порт 99999 отброшен, строка с \\r разобрана");
}

void TestRule(){
    Check(CountFindings(FailedLines(10, 10, "10.0.0.5")) == 1, "10 неудач за 90 с: находка");
    Check(CountFindings(FailedLines(9, 10, "10.0.0.5")) == 0, "9 неудач: находки нет");
    Check(CountFindings(FailedLines(10, 14, "10.0.0.5")) == 0, "10 неудач, растянутых на 126 с: находки нет");
    Check(CountFindings(FailedLines(10, 13, "10.0.0.5")) == 1, "10 неудач за 117 с: находка");
    Check(CountFindings(FailedLines(5, 10, "10.0.0.5") + FailedLines(5, 10, "10.0.0.6")) == 0,
          "по 5 неудач с двух адресов не складываются");

    ParseResult result = ParseFile(WriteTemp("sea_ssh_long.log", FailedLines(30, 10, "10.0.0.7")));
    vector<NewFinding> findings = Detector().Run({Rule(7, "SSH_BRUTE_FORCE", 10, 120)}, result.Events());
    Check(findings.size() == 1 && findings[0].RuleId() == 7, "одна находка на адрес, номер правила из БД");
    Check(findings[0].Lines().size() == 12 && findings[0].SourceIp() == "10.0.0.7", "в окне 120 с 12 событий");
    Check(findings[0].Description().find(" за 120 с: 12 (порог 10)") != string::npos, "описание: " + findings[0].Description());
}

void TestProgress(){
    string path = WriteTemp("sea_progress.log", FailedLines(200, 1, "10.0.0.8"));
    ParseResult result(int32_t(filesystem::file_size(path)));
    TestObserver observer;
    result.Attach(&observer);
    SshLogParser().Parse(path, result);
    Check(observer.Calls() >= 10 && observer.Calls() <= 90, "наблюдатель получил " + to_string(observer.Calls()) + " обновлений");
    Check(observer.LastPercent() == 90, "разбор доходит до 90 %");
}

void TestLongLines(){
    string tail(10000, 'a');
    string log = FailedLines(1, 1, "10.0.0.9") +
                 "Dec  1 10:00:02 host sshd[1]: Failed password for root from 10.0.0.9 port 4000 " + tail + "\n";
    ParseResult ssh = ParseFile(WriteTemp("sea_long_line.log", log));
    Check(ssh.Records() == 2 && ssh.Events().size() == 1, "SSH: строка длиннее 8 КБ считается записью, но не разбирается");
    string access = "10.0.0.9 - - [01/Dec/2026:10:00:01 +0000] \"GET /" + tail + " HTTP/1.1\" 404 5 \"-\" \"x\"\n";
    ParseResult nginx = ParseWith(NginxLogParser(), WriteTemp("sea_long_access.log", access));
    Check(nginx.Records() == 1 && nginx.Events().empty(), "Nginx: строка длиннее 8 КБ не разбирается");
}

void TestTime(){
    TimeText time;
    Check(time.Iso(time.Seconds(2026, 12, 5, 10, 0, 1) * 1000000) == "2026-12-05T10:00:01Z", "время без долей секунды");
    Check(time.Iso(time.Seconds(2026, 12, 5, 10, 0, 1) * 1000000 + 120) == "2026-12-05T10:00:01.000120Z", "время с микросекундами");
    Check(time.Iso(time.Seconds(2106, 2, 8, 0, 0, 0) * 1000000) == "2106-02-08T00:00:00Z", "время после 2106 года не переполняется");
}

void TestNginxParser(){
    ParseResult result = ParseWith(NginxLogParser(), "examples/demo-nginx.log");
    const vector<Event>& events = result.Events();
    Check(result.Records() == 36 && events.size() == 35, "demo-nginx.log: 36 записей, 35 событий");
    Check(events[0].Type() == "web_request" && events[0].SourceIp() == "203.0.113.50", "тип и адрес клиента");
    Check(events[0].OccurredAt().substr(4) == "-11-21T12:00:00Z", "время +0300 переведено в UTC: " + events[0].OccurredAt());
    Check(events[0].Detail("method") == "GET" && events[0].Detail("status") == "200", "метод и код ответа");
    Check(events[1].Detail("path") == "/about" && events[1].Message() == "GET /about?lang=ru → 200", "путь без параметров, сообщение с ними");
    Check(events[2].Outcome() == "failure" && events[0].Outcome() == "success", "4xx — неуспех, 2xx — успех");
    Check(events[34].Detail("path").empty() && events[34].Detail("status") == "400", "битый запрос: путь пустой, код есть");
    Check(events[2].SourcePort() == -1 && events[2].DestinationIp().empty(), "порта и адреса назначения нет — поля пустые");

    string log = "2001:db8::7 - - [01/Dec/2026:10:00:00 -0500] \"GET /A/B?x=1 HTTP/2.0\" 301 0 \"-\" \"-\"\n"
                 "999.1.1.1 - - [01/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 0 \"-\" \"-\"\n"
                 "10.0.0.1 - - [01/Foo/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 0 \"-\" \"-\"\n";
    ParseResult other = ParseWith(NginxLogParser(), WriteTemp("sea_nginx.log", log));
    Check(other.Events().size() == 2, "строка с неизвестным месяцем пропущена");
    Check(other.Events()[0].SourceIp() == "2001:db8::7" && other.Events()[0].OccurredAt() == "2026-12-01T15:00:00Z", "IPv6 и пояс -0500");
    Check(other.Events()[0].Detail("path") == "/a/b", "путь приводится к нижнему регистру");
    Check(other.Events()[1].SourceIp().empty(), "адрес 999.1.1.1 не принят");
}

void TestNginxRules(){
    ifstream demoFile("examples/demo-nginx.log");
    vector<NewFinding> demo = NginxFindings(string(istreambuf_iterator<char>(demoFile), {}));
    Check(demo.size() == 3, "demo-nginx.log: 3 находки");
    Check(CountRule(demo, 2) == 1 && CountRule(demo, 3) == 1 && CountRule(demo, 4) == 1, "по одной находке каждого правила");
    for (size_t i = 0; i < demo.size(); ++i){
        Check(demo[i].SourceIp() == "198.51.100.7", "находка про сканер 198.51.100.7: " + demo[i].Description());
    }
    Check(demo[0].RuleId() == 2 && demo[0].Lines().size() == 5, "служебные пути: 5 запросов");

    Check(CountRule(NginxFindings(Request("10.0.0.1", 0, "/.ENV", 404)), 2) == 1, "один запрос /.ENV: находка");
    Check(CountRule(NginxFindings(Request("10.0.0.1", 0, "/environment", 200)), 2) == 0, "/environment — не служебный путь");
    Check(CountRule(NginxFindings(Requests("10.0.0.2", 20, 2, 200, false)), 3) == 1, "20 разных путей за 38 с: сканирование");
    Check(CountRule(NginxFindings(Requests("10.0.0.2", 19, 2, 200, false)), 3) == 0, "19 разных путей: нет");
    Check(CountRule(NginxFindings(Requests("10.0.0.2", 40, 1, 200, true)), 3) == 0, "40 запросов к одному пути: не сканирование");
    Check(CountRule(NginxFindings(Requests("10.0.0.3", 30, 2, 500, true)), 4) == 1, "30 ошибок за 58 с: находка");
    Check(CountRule(NginxFindings(Requests("10.0.0.3", 29, 2, 500, true)), 4) == 0, "29 ошибок: нет");
    Check(CountRule(NginxFindings(Requests("10.0.0.3", 30, 3, 404, true)), 4) == 0, "30 ошибок за 87 с: нет");
    Check(CountRule(NginxFindings(Requests("10.0.0.3", 40, 1, 399, true)), 4) == 0, "код 399 не считается ошибкой");
}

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

int CountProtocol(const vector<Event>& events, const string& protocol){
    int count = 0;
    for (size_t i = 0; i < events.size(); ++i){
        if (events[i].Protocol() == protocol){
            ++count;
        }
    }
    return count;
}

void TestDemoCaptures(){
    ParseResult ports = ParseWith(PcapParser(), "examples/demo-ports-syn.pcap");
    vector<NewFinding> portFindings = Detector().Run(PcapRules(), ports.Events());
    Check(ports.Records() == 53 && CountProtocol(ports.Events(), "tcp") == 53, "demo-ports-syn.pcap: 53 пакета TCP");
    Check(portFindings.size() == 2 && CountRule(portFindings, 5) == 1 && CountRule(portFindings, 9) == 1,
          "demo-ports-syn.pcap: сканирование портов и SYN-флуд");

    ParseResult hosts = ParseWith(PcapParser(), "examples/demo-host-icmp-udp.pcap");
    const vector<Event>& events = hosts.Events();
    int truncated = 0;
    for (size_t i = 0; i < events.size(); ++i){
        truncated += events[i].Truncated() ? 1 : 0;
    }
    Check(hosts.Records() == 37 && CountProtocol(events, "tcp") == 16 && CountProtocol(events, "udp") == 6 && truncated == 1,
          "demo-host-icmp-udp.pcap: 37 пакетов, 16 TCP, 6 UDP, один обрезан");
    vector<NewFinding> hostFindings = Detector().Run(PcapRules(), events);
    Check(hostFindings.size() == 3 && CountRule(hostFindings, 6) == 1 && CountRule(hostFindings, 7) == 1 &&
          CountRule(hostFindings, 8) == 1, "demo-host-icmp-udp.pcap: горизонтальное сканирование, ICMP и UDP");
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
    ifstream demoFile("examples/demo-eve.jsonl");
    vector<NewFinding> demo = SuricataFindings(string(istreambuf_iterator<char>(demoFile), {}));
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
        TestDemoLog();
        TestFixture();
        TestBadLines();
        TestRule();
        TestProgress();
        TestNginxParser();
        TestNginxRules();
        TestTime();
        TestLongLines();
        TestPcapParser();
        TestPcapErrors();
        TestPcapRules();
        TestDemoCaptures();
        TestSuricataParser();
        TestSuricataRules();
    } catch (const exception& error){
        cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
