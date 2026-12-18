#pragma once
#include "window_rule.h"

using namespace std;

// SSH_BRUTE_FORCE, неудачные входы по SSH с одного IP
class SshBruteForceRule : public WindowRule{
protected:
    bool Accepts(const Event& event) const override;
    string Key(const Event& event) const override;
    string Describe(const string& key, int count, const Rule& settings) const override;
};
