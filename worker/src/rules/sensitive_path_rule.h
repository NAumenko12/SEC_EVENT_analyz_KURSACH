#pragma once
#include <vector>
#include "window_rule.h"

using namespace std;

// SENSITIVE_PATH_PROBING, запросы к служебным путям, окна нет, хватает одного
class SensitivePathRule : public WindowRule{
private:
    vector<string> paths;

protected:
    bool Accepts(const Event& event) const override;
    string Key(const Event& event) const override;
    string Describe(const string& key, int count, const Rule& settings) const override;

public:
    SensitivePathRule();
};
