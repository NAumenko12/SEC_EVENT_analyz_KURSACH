#include "jobs/JobController.h"

#include <utility>

using namespace std;

JobController::JobController(shared_ptr<Database> database, shared_ptr<AuthService> authService, shared_ptr<HttpSupport> http) : database_(move(database)), authService_(move(authService)), http_(move(http)) {
}

void JobController::handleJob(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback, long long jobId) {
    if (http_->respondToOptions(request, callback))
        return;
    try {
        const User user = authService_->authenticate(http_->requireBearerToken(request));
        const auto job = database_->getAnalysisJob(jobId, user.id);
        if (!job) {
            http_->sendError(request, callback, drogon::k404NotFound,
                             "job_not_found", "Задание не найдено");
            return;
        }
        Json::Value body;
        body["id"] = Json::Int64(job->id);
        body["uploadId"] = Json::Int64(job->uploadId);
        body["status"] = job->status;
        body["progress"] = job->progress;
        body["processedRecords"] = Json::Int64(job->processedRecords);
        body["eventsCreated"] = Json::Int64(job->eventsCreated);
        body["findingsCreated"] = job->findingsCreated;
        body["errorMessage"] = job->errorMessage ? Json::Value(*job->errorMessage) : Json::Value(Json::nullValue);
        body["filename"] = job->filename;
        body["sha256"] = job->sha256;
        body["createdAt"] = job->createdAt;
        body["finishedAt"] = job->finishedAt ? Json::Value(*job->finishedAt) : Json::Value();
        if (job->sourceType == "pcap" && job->status == "completed") {
            const auto capture = database_->getCaptureSummary(jobId, user.id);
            Json::Value summary;
            summary["packets"] = Json::Int64(capture.packets);
            summary["tcp"] = Json::Int64(capture.tcp);
            summary["udp"] = Json::Int64(capture.udp);
            summary["truncated"] = Json::Int64(capture.truncated);
            summary["complete"] = capture.measuredPackets == capture.packets;
            summary["firstPacket"] = capture.firstPacket;
            summary["lastPacket"] = capture.lastPacket;
            body["capture"] = summary;
        }
        http_->sendJson(request, callback, body, drogon::k200OK);
    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);
    } catch (const exception& error) {
        LOG_ERROR << "Не удалось получить задание: " << error.what();
        http_->sendError(request, callback, drogon::k503ServiceUnavailable,
                         "database_unavailable", "Не удалось получить состояние задания");
    }
}

void JobController::handleFindings(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback, long long jobId) {
    if (http_->respondToOptions(request, callback))
        return;
    try {
        const User user = authService_->authenticate(http_->requireBearerToken(request));
        if (!database_->getAnalysisJob(jobId, user.id)) {
            http_->sendError(request, callback, drogon::k404NotFound,
                             "job_not_found", "Задание не найдено");
            return;
        }
        Json::Value body(Json::arrayValue);
        for (const auto& finding : database_->getFindings(jobId, user.id)) {
            Json::Value item;
            item["id"] = Json::Int64(finding.id);
            item["title"] = finding.title;
            item["severity"] = finding.severity;
            item["description"] = finding.description;
            item["sourceIp"] = finding.sourceIp
                                   ? Json::Value(*finding.sourceIp)
                                   : Json::Value(Json::nullValue);
            item["firstSeen"] = finding.firstSeen;
            item["lastSeen"] = finding.lastSeen;
            item["recommendation"] = finding.recommendation
                                         ? Json::Value(*finding.recommendation)
                                         : Json::Value(Json::nullValue);
            item["relatedEvents"] = Json::Int64(finding.relatedEvents);
            body.append(item);
        }
        http_->sendJson(request, callback, body, drogon::k200OK);
    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);
    } catch (const exception& error) {
        LOG_ERROR << "Не удалось получить находки: " << error.what();
        http_->sendError(request, callback, drogon::k503ServiceUnavailable,
                         "database_unavailable", "Не удалось получить результаты анализа");
    }
}
