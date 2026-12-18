#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include "database/db_pool.h"
#include "json.hpp"
#include "model/user.h"
#include "uploaded_file.h"

using namespace std;
using json = nlohmann::json;

namespace httplib{
struct Request;
struct Response;
}

// всё про один запрос, создаётся заново на каждый запрос, поэтому потоки его не делят
class ApiContext{
private:
    const httplib::Request& request;
    httplib::Response& response;
    DbPool& pool;
    unique_ptr<DbLease> lease;
    User user;
    string tokenHash;
    bool ToNumber(const string& text, uint32_t& number) const;

public:
    ApiContext(const httplib::Request& request, httplib::Response& response, DbPool& pool);
    DbSession& Db();
    void SetUser(const User& user, const string& tokenHash);
    const User& CurrentUser() const;
    const string& TokenHash() const;
    string Method() const;
    string Path() const;
    int Status() const;
    string ClientIp() const;
    string Header(const string& name) const;
    void AddHeader(const string& name, const string& value);
    uint32_t PathNumber(int index) const;
    uint32_t QueryNumber(const string& name) const;
    json BodyJson(size_t maxSize) const;
    string FormValue(const string& name) const;
    UploadedFile File(const string& name) const;
    void Send(int status, const json& body);
    void SendEmpty(int status);
};
