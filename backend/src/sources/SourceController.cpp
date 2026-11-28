#include "sources/SourceController.h"

#include <utility>

using namespace std;

SourceController::SourceController(shared_ptr<Database> database, shared_ptr<HttpSupport> http) : database_(move(database)), http_(move(http)) {
}

void SourceController::handleSourceTypes(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
    if (http_->respondToOptions(request, callback))
        return;
    try {
        Json::Value body(Json::arrayValue);
        for (const auto& sourceType : database_->getSourceTypes()) {
            Json::Value item;
            item["code"] = sourceType.code;
            item["name"] = sourceType.name;
            item["description"] = sourceType.description
                                      ? Json::Value(*sourceType.description)
                                      : Json::Value(Json::nullValue);
            body.append(item);
        }
        http_->sendJson(request, callback, body, drogon::k200OK);
    } catch (const exception& error) {
        LOG_ERROR << "Не удалось прочитать типы источников: " << error.what();
        http_->sendError(request, callback, drogon::k503ServiceUnavailable,
                         "database_unavailable", "Не удалось получить типы источников");
    }
}
