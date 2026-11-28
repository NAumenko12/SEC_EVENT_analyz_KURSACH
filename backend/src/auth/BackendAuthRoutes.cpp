#include "app/BackendApplication.h"

#include <utility>

using namespace std;

void BackendApplication::registerAuthRoutes(const shared_ptr<AuthController>& controller) {
    drogon::app().registerHandler("/api/auth/register", [controller](const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
        controller->handleRegister(request, move(callback));
    },
                                  { drogon::Post, drogon::Options });
    drogon::app().registerHandler("/api/auth/login", [controller](const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
        controller->handleLogin(request, move(callback));
    },
                                  { drogon::Post, drogon::Options });
    drogon::app().registerHandler("/api/auth/me", [controller](const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
        controller->handleMe(request, move(callback));
    },
                                  { drogon::Get, drogon::Options });
    drogon::app().registerHandler("/api/auth/logout", [controller](const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
        controller->handleLogout(request, move(callback));
    },
                                  { drogon::Post, drogon::Options });
}
