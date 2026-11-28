#pragma once

#include "database/Database.h"
#include "http/HttpSupport.h"

#include <memory>

using namespace std;

class SourceController {
public:
    SourceController(shared_ptr<Database> database, shared_ptr<HttpSupport> http);
    void handleSourceTypes(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback);

private:
    shared_ptr<Database> database_;
    shared_ptr<HttpSupport> http_;
};
