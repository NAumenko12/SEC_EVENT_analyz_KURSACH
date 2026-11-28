#include "uploads/UploadController.h"

#include <stdexcept>
#include <utility>

using namespace std;

UploadController::UploadController(shared_ptr<UploadService> uploadService, shared_ptr<AuthService> authService, shared_ptr<HttpSupport> http) : uploadService_(move(uploadService)), authService_(move(authService)), http_(move(http)) {
}

CreatedAnalysisJob UploadController::createJob(const drogon::HttpRequestPtr& request) {
    const User user = authService_->authenticate(http_->requireBearerToken(request));
    drogon::MultiPartParser parser;
    if (parser.parse(request) != 0) {
        throw invalid_argument("Ожидался запрос multipart/form-data");
    }
    const auto& files = parser.getFiles();
    if (files.size() != 1 || files.front().getItemName() != "file") {
        throw invalid_argument("Необходимо передать ровно один файл в поле file");
    }
    const string sourceTypeCode = parser.getParameter<string>("source_type");
    if (sourceTypeCode.empty()) {
        throw invalid_argument("Тип источника не указан");
    }
    return uploadService_->createAnalysisJob(user.id, files.front(), sourceTypeCode);
}

void UploadController::handle(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
    if (http_->respondToOptions(request, callback))
        return;
    try {
        const CreatedAnalysisJob job = createJob(request);
        Json::Value body;
        body["uploadId"] = Json::Int64(job.uploadId);
        body["jobId"] = Json::Int64(job.jobId);
        body["status"] = "queued";
        http_->sendJson(request, callback, body, drogon::k201Created);
    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);
    } catch (const invalid_argument& error) {
        http_->sendError(request, callback, drogon::k400BadRequest, "invalid_upload", error.what());
    } catch (const exception& error) {
        LOG_ERROR << "Не удалось создать загрузку: " << error.what();
        http_->sendError(request, callback, drogon::k500InternalServerError, "upload_failed", "Не удалось создать задание анализа");
    }
}
