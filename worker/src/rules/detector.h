#pragma once
#include <map>
#include <memory>
#include <string>
#include "detection_rule.h"

using namespace std;

// запуск всех правил для типа файла, правило ищется по коду из базы
class Detector{
private:
    map<string, unique_ptr<DetectionRule>> rules;

public:
    Detector();
    vector<NewFinding> Run(const vector<Rule>& settings, const vector<Event>& events) const;
};
