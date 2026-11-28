#pragma once

#include "auth/AuthService.h"
#include "database/Database.h"
#include "http/HttpSupport.h"

#include <memory>

using namespace std;

class JobController {
public:
    JobController(shared_ptr<Database> database, shared_ptr<AuthService> authService, shared_ptr<HttpSupport> http);
    void handleJob(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback, long long jobId);
    void handleFindings(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback, long long jobId);
    void handleHistory(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback);
    void handleEvents(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback, long long jobId);

private:
    long long readCursor(const drogon::HttpRequestPtr& request, const string& name);
    shared_ptr<Database> database_;
    shared_ptr<AuthService> authService_;
    shared_ptr<HttpSupport> http_;
};
