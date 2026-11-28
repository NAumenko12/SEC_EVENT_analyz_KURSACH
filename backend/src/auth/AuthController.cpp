#include "auth/AuthController.h"

#include <utility>

using namespace std;

AuthController::AuthController(shared_ptr<AuthService> authService, shared_ptr<HttpSupport> http) : authService_(move(authService)), http_(move(http)) {
}

Json::Value AuthController::readJson(const drogon::HttpRequestPtr& request) const {
    if (request->body().size() > 4096) {
        throw AuthError(AuthErrorCode::invalidInput, "Запрос слишком большой");
    }
    const auto json = request->getJsonObject();
    if (json == nullptr) {
        throw AuthError(AuthErrorCode::invalidInput, "Ожидался корректный JSON");
    }
    return *json;
}

void AuthController::handleRegister(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
    if (http_->respondToOptions(request, callback))
        return;
    try {
        const Json::Value json = readJson(request);
        const auto session = authService_->registerUser( http_->requiredJsonString(json, "username"), http_->requiredJsonString(json, "email"), http_->requiredJsonString(json, "password"));
        Json::Value body;
        body["token"] = session.token;
        body["user"] = http_->userJson(session.user);
        http_->sendJson(request, callback, body, drogon::k201Created);
        
    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);
    } catch (const exception& error) {
        LOG_ERROR << "Ошибка регистрации: " << error.what();
        http_->sendError(request, callback, drogon::k500InternalServerError, "registration_failed", "Не удалось зарегистрировать пользователя");
    }
}

void AuthController::handleLogin(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
    if (http_->respondToOptions(request, callback))
        return;
    try {
        const Json::Value json = readJson(request);
        const auto session = authService_->login(http_->requiredJsonString(json, "login"), http_->requiredJsonString(json, "password"));
        Json::Value body;
        body["token"] = session.token;
        body["user"] = http_->userJson(session.user);
        http_->sendJson(request, callback, body, drogon::k200OK);

    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);

    } catch (const exception& error) {
        LOG_ERROR << "Ошибка входа: " << error.what();
        http_->sendError(request, callback, drogon::k500InternalServerError, "login_failed", "Не удалось выполнить вход");
    }
}

void AuthController::handleMe(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
    if (http_->respondToOptions(request, callback))
        return;
    try {
        const User user = authService_->authenticate(http_->requireBearerToken(request));
        Json::Value body;
        body["user"] = http_->userJson(user);
        http_->sendJson(request, callback, body, drogon::k200OK);
    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);
    } catch (const exception& error) {
        LOG_ERROR << "Ошибка проверки сессии: " << error.what();
        http_->sendError(request, callback, drogon::k500InternalServerError, "session_failed", "Не удалось проверить сессию");
    }
}

void AuthController::handleLogout(const drogon::HttpRequestPtr& request, HttpSupport::Callback&& callback) {
    if (http_->respondToOptions(request, callback))
        return;
    try {
        authService_->logout(http_->requireBearerToken(request));
        http_->sendEmpty(request, callback, drogon::k204NoContent);
    } catch (const AuthError& error) {
        http_->sendAuthError(error, request, callback);
    } catch (const exception& error) {
        LOG_ERROR << "Ошибка завершения сессии: " << error.what();
        http_->sendError(request, callback, drogon::k500InternalServerError, "logout_failed", "Не удалось завершить сессию");
    }
}
