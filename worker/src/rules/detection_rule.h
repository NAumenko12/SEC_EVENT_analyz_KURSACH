#pragma once
#include <vector>
#include "model/event.h"
#include "model/new_finding.h"
#include "model/rule.h"

using namespace std;

class DetectionRule{
public:
    virtual ~DetectionRule(){}
    virtual vector<NewFinding> Check(const Rule& settings, const vector<Event>& events) const = 0;
};
