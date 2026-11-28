#include "app/BackendApplication.h"

#include <utility>

using namespace std;

void BackendApplication::registerUploadRoutes(const shared_ptr<UploadController>& controller) {
    drogon::app().registerHandler("/api/uploads", [controller](const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
        controller->handle(request, move(callback));
    },
                                  { drogon::Post, drogon::Options });
}
