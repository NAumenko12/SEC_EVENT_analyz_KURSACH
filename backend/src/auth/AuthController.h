#pragma once

#include "auth/AuthService.h"
#include "http/HttpSupport.h"

#include <memory>

using namespace std;

class AuthController {
public:
    AuthController(shared_ptr<AuthService> authService, shared_ptr<HttpSupport> http);
    void handleRegister(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback);
    void handleLogin(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback);
    void handleMe(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback);
    void handleLogout(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback);

private:
    Json::Value readJson(const drogon::HttpRequestPtr& request) const;
    shared_ptr<AuthService> authService_;
    shared_ptr<HttpSupport> http_;
};
