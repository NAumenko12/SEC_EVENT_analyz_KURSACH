#pragma once
#include "window_rule.h"

using namespace std;

// UDP_SCAN, UDP-порты, на которые пришёл ответ «порт недоступен»
class UdpScanRule : public WindowRule{
private:
    int64_t replyDelay;

protected:
    vector<const Event*> Select(const vector<Event>& events) const override;
    bool Accepts(const Event& event) const override;
    string Key(const Event& event) const override;
    string Value(const Event& event) const override;
    string Describe(const string& key, int count, const Rule& settings) const override;

public:
    UdpScanRule();
};
