#include "http/HttpSupport.h"

using namespace std;

void HttpSupport::allowWebClient(const drogon::HttpRequestPtr& request, const drogon::HttpResponsePtr& response) const {
    const string origin = request->getHeader("Origin");
    if (origin != "http://127.0.0.1:5173" && origin != "http://localhost:5173") {
        return;
    }
    response->addHeader("Access-Control-Allow-Origin", origin);
    response->addHeader("Vary", "Origin");
    response->addHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
    response->addHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
}

bool HttpSupport::respondToOptions(const drogon::HttpRequestPtr& request, const Callback& callback) const {
    if (request->method() != drogon::Options)
        return false;
    sendEmpty(request, callback, drogon::k204NoContent);
    return true;
}

string HttpSupport::requireBearerToken(const drogon::HttpRequestPtr& request) const {
    const string authorization = request->getHeader("Authorization");
    const string prefix = "Bearer ";
    if (authorization.rfind(prefix, 0) != 0 || authorization.size() == prefix.size()) {
        throw AuthError(AuthErrorCode::unauthorized, "Требуется авторизация");
    }
    return authorization.substr(prefix.size());
}

string HttpSupport::requiredJsonString(const Json::Value& body, const char* field) const {
    if (!body.isObject() || !body.isMember(field) || !body[field].isString()) {
        throw AuthError(AuthErrorCode::invalidInput, string("Некорректное поле ") + field);
    }
    return body[field].asString();
}

Json::Value HttpSupport::userJson(const User& user) const {
    Json::Value body;
    body["id"] = Json::Int64(user.id);
    body["username"] = user.username;
    body["email"] = user.email;
    body["role"] = user.roleCode;
    return body;
}

void HttpSupport::sendJson(const drogon::HttpRequestPtr& request, const Callback& callback, const Json::Value& body, drogon::HttpStatusCode status) const {
    auto response = drogon::HttpResponse::newHttpJsonResponse(body);
    response->setStatusCode(status);
    allowWebClient(request, response);
    callback(response);
}

void HttpSupport::sendEmpty(const drogon::HttpRequestPtr& request, const Callback& callback, drogon::HttpStatusCode status) const {
    auto response = drogon::HttpResponse::newHttpResponse();
    response->setStatusCode(status);
    allowWebClient(request, response);
    callback(response);
}

void HttpSupport::sendError(const drogon::HttpRequestPtr& request, const Callback& callback, drogon::HttpStatusCode status, const string& code, const string& message) const {
    Json::Value body;
    body["error"] = code;
    body["message"] = message;
    sendJson(request, callback, body, status);
}

void HttpSupport::sendAuthError(const AuthError& error, const drogon::HttpRequestPtr& request, const Callback& callback) const {
    switch (error.code()) {
        case AuthErrorCode::invalidInput:
            sendError(request, callback, drogon::k400BadRequest, "invalid_input", error.what());
            return;
        case AuthErrorCode::conflict:
            sendError(request, callback, drogon::k409Conflict, "user_conflict", error.what());
            return;
        case AuthErrorCode::invalidCredentials:
            sendError(request, callback, drogon::k401Unauthorized, "invalid_credentials", error.what());
            return;
        case AuthErrorCode::unauthorized:
            sendError(request, callback, drogon::k401Unauthorized, "unauthorized", error.what());
            return;
    }
}
