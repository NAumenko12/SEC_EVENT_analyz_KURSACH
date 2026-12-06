#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "database/db_session.h"
#include "model/event.h"

using namespace std;

class EventStore{
private:
    DbSession& db;
    int batchSize;
    string ToJson(const vector<Event>& events, size_t from, size_t to) const;

public:
    explicit EventStore(DbSession& db);
    void AddBatch(uint32_t jobId, const vector<Event>& events);
    vector<Event> ListForJob(uint32_t jobId, uint32_t userId, uint32_t afterId, uint32_t findingId, int limit);
};
