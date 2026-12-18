#include "window_rule.h"
#include <algorithm>
#include <set>

bool WindowRule::IsEarlier(const Event* left, const Event* right) const{
    if (left->Moment() != right->Moment()){
        return left->Moment() < right->Moment();
    }
    return left->LineNumber() < right->LineNumber();
}

vector<const Event*> WindowRule::Select(const vector<Event>& events) const{
    vector<const Event*> selected;
    for (size_t i = 0; i < events.size(); ++i){
        if (Accepts(events[i])){
            selected.push_back(&events[i]);
        }
    }
    return selected;
}

string WindowRule::Value(const Event& event) const{
    return to_string(event.LineNumber());
}

map<string, vector<const Event*>> WindowRule::Group(const vector<const Event*>& events) const{
    map<string, vector<const Event*>> groups;
    for (size_t i = 0; i < events.size(); ++i){
        groups[Key(*events[i])].push_back(events[i]);
    }
    for (auto& group : groups){
        sort(group.second.begin(), group.second.end(), [this](const Event* left, const Event* right){
            return IsEarlier(left, right);
        });
    }
    return groups;
}

void WindowRule::FindBest(const vector<const Event*>& group, const Rule& settings, size_t& from, size_t& to, int& best) const{
    int64_t window = int64_t(settings.WindowSeconds()) * 1000000;
    // сколько раз каждое разное значение встречается в текущем окне
    map<string, int> inWindow;
    size_t left = 0;
    best = 0;
    for (size_t right = 0; right < group.size(); ++right){
        inWindow[Value(*group[right])] += 1;
        // левый край догоняет правый, пока окно длиннее заданного
        while (settings.HasWindow() && group[right]->Moment() - group[left]->Moment() >= window){
            string value = Value(*group[left]);
            inWindow[value] -= 1;
            if (inWindow[value] == 0){
                inWindow.erase(value);
            }
            ++left;
        }
        if (int(inWindow.size()) > best){
            best = int(inWindow.size());
            from = left;
            to = right;
        }
    }
}

NewFinding WindowRule::MakeFinding(const vector<const Event*>& group, size_t from, size_t to, int count,
                                   const string& key, const Rule& settings) const{
    NewFinding finding(settings.Id(), Describe(key, count, settings));
    string source = group[from]->SourceIp();
    string destination = group[from]->DestinationIp();
    set<string> seen;
    for (size_t i = from; i <= to; ++i){
        // к находке берём по одному событию на каждое разное значение
        if (!seen.insert(Value(*group[i])).second){
            continue;
        }
        finding.AddLine(group[i]->LineNumber());
        if (group[i]->SourceIp() != source){
            source = "";
        }
        if (group[i]->DestinationIp() != destination){
            destination = "";
        }
    }
    finding.SetAddresses(source, destination);
    return finding;
}

vector<NewFinding> WindowRule::Check(const Rule& settings, const vector<Event>& events) const{
    vector<NewFinding> findings;
    map<string, vector<const Event*>> groups = Group(Select(events));
    for (const auto& group : groups){
        size_t from = 0;
        size_t to = 0;
        int best = 0;
        FindBest(group.second, settings, from, to, best);
        if (best >= settings.Threshold()){
            findings.push_back(MakeFinding(group.second, from, to, best, group.first, settings));
        }
    }
    return findings;
}
