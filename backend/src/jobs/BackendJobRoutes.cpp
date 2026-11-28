#include "app/BackendApplication.h"

#include <utility>

using namespace std;

void BackendApplication::registerJobRoutes(const shared_ptr<JobController>& controller) {
    drogon::app().registerHandler("/api/jobs", [controller](const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
        controller->handleHistory(request, move(callback));
    }, {drogon::Get, drogon::Options});
    drogon::app().registerHandler("/api/jobs/{1}/events", [controller](const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback, long long jobId) {
        controller->handleEvents(request, move(callback), jobId);
    }, {drogon::Get, drogon::Options});
    drogon::app().registerHandler(
        "/api/jobs/{1}",
        [controller](const drogon::HttpRequestPtr& request,
                     HttpSupport::Callback&& callback, long long jobId) {
            controller->handleJob(request, move(callback), jobId);
        },
        { drogon::Get, drogon::Options });
    drogon::app().registerHandler(
        "/api/jobs/{1}/findings",
        [controller](const drogon::HttpRequestPtr& request,
                     HttpSupport::Callback&& callback, long long jobId) {
            controller->handleFindings(request, move(callback), jobId);
        },
        { drogon::Get, drogon::Options });
}
