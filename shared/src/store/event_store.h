#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "database/db_session.h"
#include "json.hpp"
#include "model/event.h"

using namespace std;
using json = nlohmann::json;

class EventStore{
private:
    DbSession& db;
    int batchSize;
    json TextOrNull(const string& value) const;
    json PortOrNull(int port) const;
    string ToJson(const vector<Event>& events, size_t from, size_t to) const;

public:
    explicit EventStore(DbSession& db);
    void AddBatch(uint32_t jobId, const vector<Event>& events);
    vector<Event> ListForJob(uint32_t jobId, uint32_t userId, uint32_t afterLine, uint32_t findingNumber, int limit);
};
