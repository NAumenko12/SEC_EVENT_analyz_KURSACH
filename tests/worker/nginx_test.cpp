#include <iostream>
#include "parsers/nginx_log_parser.h"
#include "rules/detector.h"
#include "parse_tools.h"
#include "../check.h"

using namespace std;

string Request(const string& ip, int second, const string& path, int status){
    return ip + " - - [01/Dec/2026:10:" + TwoDigits(second / 60) + ":" + TwoDigits(second % 60) + " +0000] \"GET " + path +
           " HTTP/1.1\" " + to_string(status) + " 10 \"-\" \"curl\"\n";
}

vector<NewFinding> NginxFindings(const string& log){
    ParseResult result = ParseWith(NginxLogParser(), WriteTemp("sea_nginx_rule.log", log));
    vector<Rule> rules = {Rule(2, "SENSITIVE_PATH_PROBING", 1, 0), Rule(3, "WEB_SCANNING", 20, 60),
                          Rule(4, "HIGH_HTTP_ERROR_RATE", 30, 60)};
    return Detector().Run(rules, result.Events());
}

string Requests(const string& ip, int count, int step, int status, bool isSamePath){
    string log;
    for (int i = 0; i < count; ++i){
        log += Request(ip, i * step, isSamePath ? "/same" : "/page" + to_string(i), status);
    }
    return log;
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
    vector<NewFinding> demo = NginxFindings(ReadFile("examples/demo-nginx.log"));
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

void TestLongLine(){
    string access = "10.0.0.9 - - [01/Dec/2026:10:00:01 +0000] \"GET /" + string(10000, 'a') + " HTTP/1.1\" 404 5 \"-\" \"x\"\n";
    ParseResult nginx = ParseWith(NginxLogParser(), WriteTemp("sea_long_access.log", access));
    Check(nginx.Records() == 1 && nginx.Events().empty(), "строка длиннее 8 КБ не разбирается");
}

int main(){
    try{
        TestNginxParser();
        TestNginxRules();
        TestLongLine();
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}
