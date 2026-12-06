#pragma once
#include <cstdint>
#include <string>

using namespace std;

class Job{
private:
    uint32_t id;
    uint32_t uploadId;
    string filename;
    string sourceType;
    string status;
    string createdAt;
    string finishedAt;
    string errorMessage;
    string sha256;
    int progress;
    long long processedRecords;
    long long eventsCreated;
    long long findingsCreated;

public:
    Job();
    Job(uint32_t id, const string& filename, const string& sourceType, const string& status);
    void SetUpload(uint32_t uploadId, const string& sha256);
    void SetTimes(const string& createdAt, const string& finishedAt);
    void SetProgress(int progress, long long processedRecords);
    void SetCounts(long long events, long long findings);
    void SetError(const string& message);
    uint32_t Id() const;
    uint32_t UploadId() const;
    const string& Filename() const;
    const string& Source() const;
    const string& Status() const;
    const string& CreatedAt() const;
    const string& FinishedAt() const;
    const string& ErrorMessage() const;
    const string& Sha256() const;
    int Progress() const;
    long long ProcessedRecords() const;
    long long EventsCreated() const;
    long long FindingsCreated() const;
};
