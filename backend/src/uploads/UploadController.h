#pragma once

#include "auth/AuthService.h"
#include "http/HttpSupport.h"
#include "uploads/UploadService.h"

#include <memory>

using namespace std;

class UploadController {
public:
    UploadController(shared_ptr<UploadService> uploadService, shared_ptr<AuthService> authService, shared_ptr<HttpSupport> http);
    void handle(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback);

private:
    CreatedAnalysisJob createJob(const drogon::HttpRequestPtr& request);
    shared_ptr<UploadService> uploadService_;
    shared_ptr<AuthService> authService_;
    shared_ptr<HttpSupport> http_;
};
