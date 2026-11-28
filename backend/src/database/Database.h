#pragma once
#include "database/DatabaseModels.h"

#include <libpq-fe.h>
#include "Detection.h"
#include "NormalizedEvent.h"
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

class Database {
public:
    class Config {
    public:
        string host;
        string port;
        string databaseName;
        string user;
        string password;
        string applicationName{ "security-event-analyzer-api" };
    };
    explicit Database(Config config);
    ~Database();
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;
    vector<SourceType> getSourceTypes();
    User createUser(const string& username, const string& email, const string& passwordHash);
    optional<UserCredentials> findUserByLogin(const string& login);
    void createSession(long long userId, const string& tokenHash, long long lifetimeSeconds);
    optional<User> findUserBySessionTokenHash(const string& tokenHash);
    void revokeSession(const string& tokenHash);
    CreatedAnalysisJob createUploadAndJob(long long userId, const UploadData& upload);
    optional<AnalysisJob> getAnalysisJob(long long jobId, long long userId);
    vector<JobListItem> getJobHistory(long long userId, long long before);
    vector<JobEvent> getJobEvents(long long jobId, long long userId, long long after, long long findingId);
    CaptureSummary getCaptureSummary(long long jobId, long long userId);
    vector<FindingSummary> getFindings(long long jobId, long long userId);
    optional<AnalysisTask> takeNextAnalysisJob();
    vector<DetectionRule> getEnabledDetectionRules(const string& sourceTypeCode);
    void completeAnalysisJob(long long jobId, long long processedRecords, const vector<NormalizedEvent>& events, const vector<FindingCandidate>& findings);
    void failAnalysisJob(long long jobId, const string& message);

private:
    using ResultPtr = unique_ptr<PGresult, decltype(&PQclear)>;
    runtime_error connectionError(PGconn* connection);
    runtime_error resultError(PGresult* result, PGconn* connection);
    string timestampValue(const chrono::system_clock::time_point& timestamp);
    void connect();
    void ensureConnected();
    void runTransactionCommand(const char* command);
    void rollbackTransaction();
    vector<long long> saveEvents(long long jobId, const vector<NormalizedEvent>& events);
    long long saveEvent(long long jobId, const NormalizedEvent& event);
    void saveFindings(long long jobId, const vector<FindingCandidate>& findings, const vector<long long>& eventIds);
    long long saveFinding(long long jobId, const FindingCandidate& finding);
    void saveFindingEvents(long long findingId, const vector<size_t>& eventIndexes, const vector<long long>& eventIds);
    void markAnalysisJobCompleted(long long jobId, long long processedRecords, size_t eventsCreated, size_t findingsCreated);
    Config config_;
    PGconn* connection_{ nullptr };
    // Один PGconn используется несколькими HTTP-потоками. Блокировка защищает
    // весь запрос или транзакцию и снимается автоматически при выходе из метода.
    mutex mutex_;
};
