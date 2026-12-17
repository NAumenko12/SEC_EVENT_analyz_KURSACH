#pragma once
#include <memory>
#include <regex>
#include <string>
#include <vector>
#include "auth/crypto.h"
#include "chain/api_handler.h"
#include "commands/health_command.h"
#include "commands/job_events_command.h"
#include "commands/job_findings_command.h"
#include "commands/job_list_command.h"
#include "commands/job_status_command.h"
#include "commands/login_command.h"
#include "commands/logout_command.h"
#include "commands/me_command.h"
#include "commands/register_command.h"
#include "commands/source_types_command.h"
#include "commands/upload_command.h"
#include "database/db_pool.h"
#include "database/query_store.h"
#include "log/log.h"
#include "uploads/upload_service.h"

using namespace std;

namespace httplib{
struct Request;
}

class ApiClient{
private:
    QueryStore queries;
    DbPool pool;
    Crypto crypto;
    Log log;
    UploadService uploads;
    HealthCommand health;
    RegisterCommand registration;
    LoginCommand login;
    MeCommand me;
    LogoutCommand logout;
    SourceTypesCommand sourceTypes;
    UploadCommand upload;
    JobListCommand jobList;
    JobStatusCommand jobStatus;
    JobFindingsCommand jobFindings;
    JobEventsCommand jobEvents;
    vector<unique_ptr<ApiHandler>> handlers;
    vector<string> methods;
    vector<regex> paths;
    vector<ApiHandler*> chains;
    int status;
    json body;
    void Add(const string& method, const string& path, const ApiCommand& command, bool needsAuth);
    int Send(httplib::Request& request);

public:
    explicit ApiClient(const string& uploadDirectory);
    int Get(const string& path, const string& token);
    int Post(const string& path, const string& token, const string& text, const string& clientIp = "");
    int Upload(const string& token, const string& sourceType, const string& filename, const string& content);
    const json& Body() const;
    DbPool& Pool();
    const Crypto& Hasher() const;
};
