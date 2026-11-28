#include "jobs/JobController.h"

#include <charconv>

using namespace std;

long long JobController::readCursor(const drogon::HttpRequestPtr& request, const string& name) {
    const string value = request->getParameter(name);
    if (value.empty()) {
        return 0;
    }
    long long cursor = 0;
    const char* end = value.data() + value.size();
    const auto parsed = from_chars(value.data(), end, cursor);
    if (parsed.ec != errc{} || parsed.ptr != end || cursor < 0) {
        throw AuthError(AuthErrorCode::invalidInput, "Некорректный параметр " + name);
    }
    return cursor;
}

void JobController::handleHistory(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
    if (http_->respondToOptions(request, callback)) {
        return;
    }
    try {
        const User user = authService_->authenticate(http_->requireBearerToken(request));
        const auto jobs = database_->getJobHistory(user.id, readCursor(request, "before"));
        Json::Value body;
        body["items"] = Json::Value(Json::arrayValue);
        body["nextCursor"] = jobs.size() > 50 ? Json::Value(to_string(jobs[49].id)) : Json::Value();
        for (size_t i = 0; i < jobs.size() && i < 50; ++i) {
            const auto& job = jobs[i];
            Json::Value item;
            item["id"] = Json::Int64(job.id);
            item["filename"] = job.filename;
            item["sourceType"] = job.sourceType;
            item["status"] = job.status;
            item["createdAt"] = job.createdAt;
            body["items"].append(item);
        }
        http_->sendJson(request, callback, body, drogon::k200OK);
    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);
    } catch (const exception& error) {
        LOG_ERROR << "Не удалось получить историю: " << error.what();
        http_->sendError(request, callback, drogon::k503ServiceUnavailable, "database_unavailable", "Не удалось получить историю");
    }
}

void JobController::handleEvents(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback, long long jobId) {
    if (http_->respondToOptions(request, callback)) {
        return;
    }
    try {
        const User user = authService_->authenticate(http_->requireBearerToken(request));
        if (!database_->getAnalysisJob(jobId, user.id)) {
            http_->sendError(request, callback, drogon::k404NotFound, "job_not_found", "Задание не найдено");
            return;
        }
        const auto events = database_->getJobEvents(jobId, user.id, readCursor(request, "after"), readCursor(request, "finding"));
        Json::Value body;
        body["items"] = Json::Value(Json::arrayValue);
        body["nextCursor"] = events.size() > 50 ? Json::Value(to_string(events[49].id)) : Json::Value();
        for (size_t i = 0; i < events.size() && i < 50; ++i) {
            const auto& event = events[i];
            Json::Value item;
            item["id"] = to_string(event.id);
            item["occurredAt"] = event.occurredAt;
            item["type"] = event.type;
            item["severity"] = event.severity;
            item["sourceIp"] = event.sourceIp;
            item["destinationIp"] = event.destinationIp;
            item["message"] = event.message;
            item["recordNumber"] = Json::Int64(event.recordNumber);
            body["items"].append(item);
        }
        http_->sendJson(request, callback, body, drogon::k200OK);
    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);
    } catch (const exception& error) {
        LOG_ERROR << "Не удалось получить события: " << error.what();
        http_->sendError(request, callback, drogon::k503ServiceUnavailable, "database_unavailable", "Не удалось получить события");
    }
}
