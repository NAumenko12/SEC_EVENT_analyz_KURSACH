#include <filesystem>
#include <iostream>
#include "parsers/ssh_log_parser.h"
#include "parsers/time_text.h"
#include "rules/detector.h"
#include "test_observer.h"
#include "parse_tools.h"
#include "../check.h"

using namespace std;

string FailedLines(int count, int step, const string& ip){
    string text;
    for (int i = 0; i < count; ++i){
        text += "Dec  1 10:" + TwoDigits(i * step / 60) + ":" + TwoDigits(i * step % 60) +
                " host sshd[1]: Failed password for root from " + ip + " port 4000 ssh2\n";
    }
    return text;
}

int CountFindings(const string& log){
    ParseResult result = ParseWith(SshLogParser(), WriteTemp("sea_ssh_rule.log", log));
    vector<Rule> rules = {Rule(1, "SSH_BRUTE_FORCE", 10, 120)};
    return int(Detector().Run(rules, result.Events()).size());
}

void TestDemoLog(){
    ParseResult result = ParseWith(SshLogParser(), "examples/demo-auth.log");
    const vector<Event>& events = result.Events();
    Check(result.Records() == 10 && events.size() == 10, "demo-auth.log: 10 записей и 10 событий");
    Check(events[0].Type() == "invalid_user_login" && events[0].Username() == "admin", "тип события и имя пользователя");
    Check(events[0].SourceIp() == "203.0.113.42" && events[0].SourcePort() == 51001, "адрес и порт источника");
    Check(events[1].Moment() - events[0].Moment() == 5000000, "между строками ровно 5 с");
    Check(events[0].OccurredAt().substr(4) == "-11-21T12:00:00Z", "время в UTC: " + events[0].OccurredAt());
    Check(events[0].LineNumber() == 1 && events[9].LineNumber() == 10, "номера исходных строк");
}

void TestFixture(){
    ParseResult result = ParseWith(SshLogParser(), "tests/fixtures/auth.log");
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
    ParseResult result = ParseWith(SshLogParser(), WriteTemp("sea_bad.log", log));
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

    ParseResult result = ParseWith(SshLogParser(), WriteTemp("sea_ssh_long.log", FailedLines(30, 10, "10.0.0.7")));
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

void TestTime(){
    TimeText time;
    Check(time.Iso(time.Seconds(2026, 12, 5, 10, 0, 1) * 1000000) == "2026-12-05T10:00:01Z", "время без долей секунды");
    Check(time.Iso(time.Seconds(2026, 12, 5, 10, 0, 1) * 1000000 + 120) == "2026-12-05T10:00:01.000120Z", "время с микросекундами");
    Check(time.Iso(time.Seconds(2106, 2, 8, 0, 0, 0) * 1000000) == "2106-02-08T00:00:00Z", "время после 2106 года не переполняется");
}

int main(){
    try{
        TestDemoLog();
        TestFixture();
        TestBadLines();
        TestRule();
        TestProgress();
        TestTime();
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}
