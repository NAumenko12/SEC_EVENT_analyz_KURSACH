#include "app/BackendApplication.h"

#include <charconv>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <system_error>

using namespace std;

string BackendApplication::getEnvironmentValue(const char* name, const char* fallback) {
    const char* value = getenv(name);
    return value == nullptr ? fallback : value;
}

int BackendApplication::getApiPort() {
    const string value = getEnvironmentValue("API_PORT", "8080");
    int port = 0;
    const auto result = from_chars(value.data(), value.data() + value.size(), port);
    if (result.ec != errc{} || result.ptr != value.data() + value.size() || port < 1 || port > 65535) {
        throw runtime_error("API_PORT должен быть числом от 1 до 65535");
    }
    return port;
}

int BackendApplication::run() {
    int port = 0;
    try {
        port = getApiPort();
    } catch (const exception& error) {
        cerr << "Ошибка конфигурации: " << error.what() << '\n';
        return EXIT_FAILURE;
    }

    auto database = make_shared<Database>(Database::Config{
        getEnvironmentValue("DATABASE_HOST", "127.0.0.1"),
        getEnvironmentValue("DATABASE_PORT", "5433"),
        getEnvironmentValue("DATABASE_NAME", "sec_event_anal"),
        getEnvironmentValue("DATABASE_USER", "sea_admin"),
        getEnvironmentValue("DATABASE_PASSWORD", "sea_local_development"),
    });
    auto authService = make_shared<AuthService>(database);
    auto uploadService = make_shared<UploadService>(
        database, getEnvironmentValue("UPLOAD_DIRECTORY", "data/uploads"));
    auto http = make_shared<HttpSupport>();

    registerHealthRoutes();
    registerAuthRoutes(make_shared<AuthController>(authService, http));
    registerSourceRoutes(make_shared<SourceController>(database, http));
    registerJobRoutes(make_shared<JobController>(database, authService, http));
    registerUploadRoutes(make_shared<UploadController>(uploadService, authService, http));

    drogon::app().addListener(getEnvironmentValue("API_HOST", "0.0.0.0"), port).setClientMaxBodySize(21 * 1024 * 1024).setThreadNum(2).run();
    return EXIT_SUCCESS;
}
