#include "app/BackendApplication.h"

#include <utility>

using namespace std;

void BackendApplication::registerSourceRoutes(const shared_ptr<SourceController>& controller) {
    drogon::app().registerHandler(
        "/api/source-types",
        [controller](const drogon::HttpRequestPtr& request,
                     HttpSupport::Callback&& callback) {
            controller->handleSourceTypes(request, move(callback));
        },
        { drogon::Get, drogon::Options });
}
