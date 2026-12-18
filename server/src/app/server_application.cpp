#include "server_application.h"
#include <iostream>
#include "api_server.h"
#include "auth/crypto.h"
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
#include "database/db_config.h"
#include "database/query_store.h"
#include "log/log.h"
#include "server_config.h"
#include "uploads/upload_service.h"

int ServerApplication::Run(){
    ServerConfig config;
    // все запросы SQL читаются из файлов .sql, в коде C++ их нет
    QueryStore queries(config.QueryDirectory());
    DbPool pool(DbConfig(), queries, config.Connections());
    Crypto crypto;
    Log log;
    UploadService uploads(crypto, config.UploadDirectory(), config.UploadDailyMegabytes());

    HealthCommand health;
    RegisterCommand registration(crypto);
    LoginCommand login(crypto);
    MeCommand me;
    LogoutCommand logout;
    SourceTypesCommand sourceTypes;
    UploadCommand upload(uploads);
    JobListCommand jobList;
    JobStatusCommand jobStatus;
    JobFindingsCommand jobFindings;
    JobEventsCommand jobEvents;

    // последний параметр true значит, что адрес доступен только после входа
    ApiServer server(pool, crypto, log, config.Threads());
    server.Get("/api/health", health, false);
    server.Post("/api/auth/register", registration, false);
    server.Post("/api/auth/login", login, false);
    server.Get("/api/auth/me", me, true);
    server.Post("/api/auth/logout", logout, true);
    server.Get("/api/source-types", sourceTypes, false);
    server.Post("/api/uploads", upload, true);
    server.Get("/api/jobs", jobList, true);
    server.Get(R"(/api/jobs/(\d+))", jobStatus, true);
    server.Get(R"(/api/jobs/(\d+)/findings)", jobFindings, true);
    server.Get(R"(/api/jobs/(\d+)/events)", jobEvents, true);

    cout << "Сервер слушает " << config.Host() << ":" << config.Port() << endl;
    server.Listen(config.Host(), config.Port());
    return 0;
}
