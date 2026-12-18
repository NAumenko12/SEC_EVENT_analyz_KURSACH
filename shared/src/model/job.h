#pragma once
#include <cstdint>
#include <string>

using namespace std;

// задание анализа одного файла
class Job{
private:
    uint32_t id;
    uint32_t number;
    string filename;
    string sourceType;
    string status;
    string createdAt;
    string finishedAt;
    string errorMessage;
    string sha256;
    int progress;
    uint32_t processedRecords;
    uint32_t eventsCreated;
    uint32_t findingsCreated;

public:
    Job();
    Job(uint32_t id, const string& filename, const string& sourceType, const string& status);
    void SetNumber(uint32_t number);
    void SetSha256(const string& sha256);
    void SetTimes(const string& createdAt, const string& finishedAt);
    void SetProgress(int progress, uint32_t processedRecords);
    void SetCounts(uint32_t events, uint32_t findings);
    void SetError(const string& message);
    uint32_t Id() const;
    uint32_t Number() const;
    const string& Filename() const;
    const string& Source() const;
    const string& Status() const;
    const string& CreatedAt() const;
    const string& FinishedAt() const;
    const string& ErrorMessage() const;
    const string& Sha256() const;
    int Progress() const;
    uint32_t ProcessedRecords() const;
    uint32_t EventsCreated() const;
    uint32_t FindingsCreated() const;
};
