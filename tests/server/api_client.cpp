#include "api_client.h"
#include <cstdlib>
#include "chain/audit_handler.h"
#include "chain/auth_handler.h"
#include "chain/command_handler.h"
#include "chain/error_handler.h"
#include "database/db_config.h"
#include "http/api_context.h"
#include "httplib.h"

ApiClient::ApiClient(const string& uploadDirectory)
    : queries(getenv("QUERY_DIRECTORY")), pool(DbConfig(), queries, 4), uploads(crypto, uploadDirectory, 25),
      registration(crypto), login(crypto), upload(uploads), status(0){
    Add("GET", "/api/health", health, false);
    Add("POST", "/api/auth/register", registration, false);
    Add("POST", "/api/auth/login", login, false);
    Add("GET", "/api/auth/me", me, true);
    Add("POST", "/api/auth/logout", logout, true);
    Add("GET", "/api/source-types", sourceTypes, false);
    Add("POST", "/api/uploads", upload, true);
    Add("GET", "/api/jobs", jobList, true);
    Add("GET", R"(/api/jobs/(\d+))", jobStatus, true);
    Add("GET", R"(/api/jobs/(\d+)/findings)", jobFindings, true);
    Add("GET", R"(/api/jobs/(\d+)/events)", jobEvents, true);
}

void ApiClient::Add(const string& method, const string& path, const ApiCommand& command, bool needsAuth){
    handlers.push_back(make_unique<AuditHandler>(log));
    handlers.push_back(make_unique<ErrorHandler>(log));
    handlers[handlers.size() - 2]->SetNext(handlers.back().get());
    if (needsAuth){
        handlers.push_back(make_unique<AuthHandler>(crypto));
        handlers[handlers.size() - 2]->SetNext(handlers.back().get());
    }
    handlers.push_back(make_unique<CommandHandler>(command));
    handlers[handlers.size() - 2]->SetNext(handlers.back().get());
    methods.push_back(method);
    paths.push_back(regex(path));
    chains.push_back(handlers[handlers.size() - (needsAuth ? 4 : 3)].get());
}

int ApiClient::Send(httplib::Request& request){
    request.remote_addr = "127.0.0.1";
    size_t mark = request.path.find('?');
    if (mark != string::npos){
        string param = request.path.substr(mark + 1);
        request.params.emplace(param.substr(0, param.find('=')), param.substr(param.find('=') + 1));
        request.path = request.path.substr(0, mark);
    }
    httplib::Response response;
    status = 404;
    body = nullptr;
    for (size_t i = 0; i < chains.size(); ++i){
        if (methods[i] == request.method && regex_match(request.path, request.matches, paths[i])){
            ApiContext context(request, response, pool);
            chains[i]->Handle(context);
            status = response.status;
            body = response.body.empty() ? json(nullptr) : json::parse(response.body);
        }
    }
    return status;
}

int ApiClient::Get(const string& path, const string& token){
    httplib::Request request;
    request.method = "GET";
    request.path = path;
    request.set_header("Authorization", "Bearer " + token);
    return Send(request);
}

int ApiClient::Post(const string& path, const string& token, const string& text, const string& clientIp){
    httplib::Request request;
    request.method = "POST";
    request.path = path;
    request.body = text;
    request.set_header("Authorization", "Bearer " + token);
    if (!clientIp.empty()){
        request.set_header("X-Real-IP", clientIp);
    }
    return Send(request);
}

int ApiClient::Upload(const string& token, const string& sourceType, const string& filename, const string& content){
    httplib::Request request;
    request.method = "POST";
    request.path = "/api/uploads";
    request.set_header("Authorization", "Bearer " + token);
    request.files.emplace("source_type", httplib::MultipartFormData{"source_type", sourceType, "", ""});
    if (!filename.empty()){
        request.files.emplace("file", httplib::MultipartFormData{"file", content, filename, ""});
    }
    return Send(request);
}

const json& ApiClient::Body() const{
    return body;
}

DbPool& ApiClient::Pool(){
    return pool;
}

const Crypto& ApiClient::Hasher() const{
    return crypto;
}
