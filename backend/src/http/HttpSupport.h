#pragma once

#include "auth/AuthService.h"

#include <drogon/drogon.h>

#include <functional>
#include <string>

using namespace std;

class HttpSupport {
public:
    using Callback = function<void(const drogon::HttpResponsePtr&)>;

    bool respondToOptions(const drogon::HttpRequestPtr& request, const Callback& callback) const;
    string requireBearerToken(const drogon::HttpRequestPtr& request) const;
    string requiredJsonString(const Json::Value& body, const char* field) const;
    Json::Value userJson(const User& user) const;
    void sendJson(const drogon::HttpRequestPtr& request, const Callback& callback, const Json::Value& body, drogon::HttpStatusCode status) const;
    void sendEmpty(const drogon::HttpRequestPtr& request, const Callback& callback, drogon::HttpStatusCode status) const;
    void sendError(const drogon::HttpRequestPtr& request, const Callback& callback, drogon::HttpStatusCode status, const string& code, const string& message) const;
    void sendAuthError(const AuthError& error, const drogon::HttpRequestPtr& request, const Callback& callback) const;

private:
    void allowWebClient(const drogon::HttpRequestPtr& request, const drogon::HttpResponsePtr& response) const;
};
