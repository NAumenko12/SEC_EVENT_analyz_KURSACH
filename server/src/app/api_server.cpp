#include "api_server.h"
#include <stdexcept>
#include "chain/audit_handler.h"
#include "chain/auth_handler.h"
#include "chain/command_handler.h"
#include "chain/error_handler.h"
#include "httplib.h"

ApiServer::ApiServer(DbPool& pool, const Crypto& crypto, Log& log, int threads) : server(make_unique<httplib::Server>()), pool(pool), crypto(crypto), log(log){
    // пул из threads потоков, лишние запросы ждут в его очереди
    server->new_task_queue = [threads]{
        return new httplib::ThreadPool(threads);
    };
    server->set_payload_max_length(21 * 1024 * 1024);
    SetErrorAnswer();
}

ApiServer::~ApiServer(){}

ApiHandler* ApiServer::Keep(ApiHandler* handler){
    handlers.push_back(unique_ptr<ApiHandler>(handler));
    return handler;
}

ApiHandler* ApiServer::BuildChain(const ApiCommand& command, bool needsAuth){
    // цепочка собирается так: журнал, ошибки, проверка входа, команда
    ApiHandler* first = Keep(new AuditHandler(log));
    ApiHandler* last = Keep(new ErrorHandler(log));
    first->SetNext(last);
    if (needsAuth){
        ApiHandler* auth = Keep(new AuthHandler(crypto));
        last->SetNext(auth);
        last = auth;
    }
    last->SetNext(Keep(new CommandHandler(command)));
    return first;
}

void ApiServer::Route(const string& method, const string& pattern, const ApiCommand& command, bool needsAuth){
    ApiHandler* chain = BuildChain(command, needsAuth);
    httplib::Server::Handler handler = [this, chain](const httplib::Request& request, httplib::Response& response){
        ApiContext context(request, response, pool);
        chain->Handle(context);
    };
    if (method == "GET"){
        server->Get(pattern, handler);
    } else {
        server->Post(pattern, handler);
    }
}

void ApiServer::SetErrorAnswer(){
    server->set_error_handler([this](const httplib::Request& request, httplib::Response& response){
        if (!response.body.empty()){
            return;
        }
        ApiContext context(request, response, pool);
        string message = "Некорректный запрос";
        if (response.status == 404){
            message = "Адрес не найден";
        } else if (response.status == 413){
            message = "Размер файла превышает 20 МБ";
        }
        context.Send(response.status, {{"message", message}});
    });
}

void ApiServer::Get(const string& pattern, const ApiCommand& command, bool needsAuth){
    Route("GET", pattern, command, needsAuth);
}

void ApiServer::Post(const string& pattern, const ApiCommand& command, bool needsAuth){
    Route("POST", pattern, command, needsAuth);
}

void ApiServer::Listen(const string& host, int port){
    if (!server->listen(host, port)){
        throw runtime_error("Не удалось открыть порт " + to_string(port));
    }
}
