#pragma once
#include "window_rule.h"

using namespace std;

// HIGH_HTTP_ERROR_RATE, много ответов 400 и выше для одного IP
class HttpErrorRule : public WindowRule{
protected:
    bool Accepts(const Event& event) const override;
    string Key(const Event& event) const override;
    string Describe(const string& key, int count, const Rule& settings) const override;
};
