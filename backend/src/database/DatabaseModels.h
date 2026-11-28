#pragma once

#include <cstddef>
#include <optional>
#include <stdexcept>
#include <string>

using namespace std;

class DatabaseConflictError : public runtime_error {
public:
    using runtime_error::runtime_error;
};

class User {
public:
    long long id;
    string username;
    string email;
    string roleCode;
};

class UserCredentials {
public:
    User user;
    string passwordHash;
    bool isActive;
};

class SourceType {
public:
    string code;
    string name;
    optional<string> description;
};

class UploadData {
public:
    string sourceTypeCode;
    string originalFilename;
    string storedFilename;
    string filePath;
    string mimeType;
    size_t sizeBytes;
    string sha256;
};

class CreatedAnalysisJob {
public:
    long long uploadId;
    long long jobId;
};

class AnalysisJob {
public:
    long long id;
    long long uploadId;
    string status;
    int progress;
    long long processedRecords;
    long long eventsCreated;
    int findingsCreated;
    optional<string> errorMessage;
    string filename;
    string sha256;
    string createdAt;
    optional<string> finishedAt;
    string sourceType;
};

class CaptureSummary {
public:
    long long packets;
    long long tcp;
    long long udp;
    long long truncated;
    long long measuredPackets;
    string firstPacket;
    string lastPacket;
};

class AnalysisTask {
public:
    long long jobId;
    long long uploadId;
    string sourceTypeCode;
    string filePath;
};

class FindingSummary {
public:
    long long id;
    string title;
    string severity;
    string description;
    optional<string> sourceIp;
    string firstSeen;
    string lastSeen;
    optional<string> recommendation;
    long long relatedEvents;
};

class JobListItem {
public:
    long long id;
    string filename;
    string sourceType;
    string status;
    string createdAt;
};

class JobEvent {
public:
    long long id;
    string occurredAt;
    string type;
    string severity;
    string sourceIp;
    string destinationIp;
    string message;
    long long recordNumber;
};
