#pragma once
#include <vector>
#include "model/event.h"
#include "model/new_finding.h"
#include "model/rule.h"

using namespace std;

// правило обнаружения (паттерн Strategy), проверяет все события файла
class DetectionRule{
public:
    virtual ~DetectionRule(){}
    virtual vector<NewFinding> Check(const Rule& settings, const vector<Event>& events) const = 0;
};
