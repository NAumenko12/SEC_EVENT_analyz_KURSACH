#pragma once

#include "auth/AuthController.h"
#include "jobs/JobController.h"
#include "sources/SourceController.h"
#include "uploads/UploadController.h"

#include <memory>
#include <string>

using namespace std;

class BackendApplication {
public:
    int run();

private:
    string getEnvironmentValue(const char* name, const char* fallback);
    int getApiPort();
    void registerHealthRoutes();
    void registerAuthRoutes(const shared_ptr<AuthController>& controller);
    void registerSourceRoutes(const shared_ptr<SourceController>& controller);
    void registerJobRoutes(const shared_ptr<JobController>& controller);
    void registerUploadRoutes(const shared_ptr<UploadController>& controller);
};
