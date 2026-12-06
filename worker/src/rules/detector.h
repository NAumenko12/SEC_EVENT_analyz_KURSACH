#pragma once
#include <map>
#include <memory>
#include <string>
#include "detection_rule.h"

using namespace std;

class Detector{
private:
    map<string, unique_ptr<DetectionRule>> rules;

public:
    Detector();
    vector<NewFinding> Run(const vector<Rule>& settings, const vector<Event>& events) const;
};
