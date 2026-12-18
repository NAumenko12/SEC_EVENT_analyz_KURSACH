#pragma once
#include <map>
#include <string>
#include "detection_rule.h"

using namespace std;

// общий алгоритм скользящего окна (паттерн Template Method), наследник задаёт только что считать
class WindowRule : public DetectionRule{
private:
    bool IsEarlier(const Event* left, const Event* right) const;
    map<string, vector<const Event*>> Group(const vector<const Event*>& events) const;
    void FindBest(const vector<const Event*>& group, const Rule& settings, size_t& from, size_t& to, int& best) const;
    NewFinding MakeFinding(const vector<const Event*>& group, size_t from, size_t to, int count,
                           const string& key, const Rule& settings) const;

protected:
    virtual vector<const Event*> Select(const vector<Event>& events) const;
    // подходит ли событие этому правилу
    virtual bool Accepts(const Event& event) const = 0;
    // по чему группируем, например IP источника
    virtual string Key(const Event& event) const = 0;
    virtual string Value(const Event& event) const;
    virtual string Describe(const string& key, int count, const Rule& settings) const = 0;

public:
    vector<NewFinding> Check(const Rule& settings, const vector<Event>& events) const override;
};
