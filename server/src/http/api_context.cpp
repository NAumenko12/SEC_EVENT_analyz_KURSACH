#include "api_context.h"
#include "api_error.h"
#include "httplib.h"

ApiContext::ApiContext(const httplib::Request& request, httplib::Response& response, DbPool& pool)
    : request(request), response(response), pool(pool){}

bool ApiContext::ToNumber(const string& text, uint32_t& number) const{
    if (text.empty() || text.size() > 10){
        return false;
    }
    uint32_t limit = 2147483647;
    uint32_t value = 0;
    for (char curChar : text){
        if (curChar < '0' || curChar > '9'){
            return false;
        }
        uint32_t digit = uint32_t(curChar - '0');
        if (value > (limit - digit) / 10){
            return false;
        }
        value = value * 10 + digit;
    }
    number = value;
    return true;
}

DbSession& ApiContext::Db(){
    // подключение берётся из пула при первом обращении, DbLease сам вернёт его в пул
    if (!lease){
        lease = make_unique<DbLease>(pool.Take());
    }
    return *lease;
}

void ApiContext::SetUser(const User& user, const string& tokenHash){
    this->user = user;
    this->tokenHash = tokenHash;
}

const User& ApiContext::CurrentUser() const{
    return user;
}

const string& ApiContext::TokenHash() const{
    return tokenHash;
}

string ApiContext::Method() const{
    return request.method;
}

string ApiContext::Header(const string& name) const{
    return request.get_header_value(name);
}

void ApiContext::AddHeader(const string& name, const string& value){
    response.set_header(name, value);
}

uint32_t ApiContext::PathNumber(int index) const{
    uint32_t number = 0;
    if (!ToNumber(request.matches[index].str(), number)){
        throw ApiError(404, "Задание не найдено");
    }
    return number;
}

uint32_t ApiContext::QueryNumber(const string& name) const{
    if (!request.has_param(name)){
        return 0;
    }
    uint32_t number = 0;
    if (!ToNumber(request.get_param_value(name), number)){
        throw ApiError(400, "Некорректный параметр " + name);
    }
    return number;
}

json ApiContext::BodyJson(size_t maxSize) const{
    if (request.body.size() > maxSize){
        throw ApiError(400, "Запрос слишком большой");
    }
    json body = json::parse(request.body, nullptr, false);
    if (!body.is_object()){
        throw ApiError(400, "Ожидался корректный JSON");
    }
    return body;
}

string ApiContext::FormValue(const string& name) const{
    if (request.has_file(name)){
        return request.get_file_value(name).content;
    }
    return request.get_param_value(name);
}

UploadedFile ApiContext::File(const string& name) const{
    if (request.get_file_values(name).size() != 1 || request.get_file_value(name).filename.empty()){
        throw ApiError(400, "Необходимо передать ровно один файл в поле " + name);
    }
    httplib::MultipartFormData file = request.get_file_value(name);
    return UploadedFile(file.filename, file.content);
}

void ApiContext::Send(int status, const json& body){
    response.status = status;
    response.set_header("Cache-Control", "no-store");
    response.set_content(body.dump(-1, ' ', false, json::error_handler_t::replace), "application/json; charset=utf-8");
}

void ApiContext::SendEmpty(int status){
    response.status = status;
    response.set_header("Cache-Control", "no-store");
}

string ApiContext::Path() const{
    return request.path;
}

int ApiContext::Status() const{
    return response.status;
}

string ApiContext::ClientIp() const{
    // сервер слушает 127.0.0.1, настоящий адрес клиента передаёт nginx
    string address = Header("X-Real-IP");
    if (address.empty()){
        address = request.remote_addr;
    }
    return address.empty() ? "-" : address;
}
