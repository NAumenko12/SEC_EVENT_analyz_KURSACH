#pragma once
#include <cstdint>
#include <string>

using namespace std;

class QueuedJob{
private:
    uint32_t id;
    string sourceType;
    string storedName;

public:
    QueuedJob();
    QueuedJob(uint32_t id, const string& sourceType, const string& storedName);
    uint32_t Id() const;
    const string& Source() const;
    const string& StoredName() const;
};
