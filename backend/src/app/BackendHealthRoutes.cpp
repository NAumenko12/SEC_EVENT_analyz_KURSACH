#include "app/BackendApplication.h"

#include <stdexcept>
#include <utility>

using namespace std;

void BackendApplication::registerHealthRoutes() {
    drogon::app().registerHandler("/api/health", [](const drogon::HttpRequestPtr&, function<void(const drogon::HttpResponsePtr&)>&& callback) {
        Json::Value body;
        body["service"] = "security-event-analyzer-api";
        body["status"] = "ok";
        callback(drogon::HttpResponse::newHttpJsonResponse(body));
    },
                                  { drogon::Get });
}
