#include "database/Database.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>

using namespace std;

runtime_error Database::connectionError(PGconn* connection) {
    const char* message = connection == nullptr ? "PostgreSQL connection could not be created" : PQerrorMessage(connection);
    return runtime_error(message);
}

runtime_error Database::resultError(PGresult* result, PGconn* connection) {
    if (result != nullptr) {
        const char* message = PQresultErrorMessage(result);
        if (message != nullptr && message[0] != '\0') {
            return runtime_error(message);
        }
    }
    return connectionError(connection);
}

string Database::timestampValue(const chrono::system_clock::time_point& timestamp) {
    const auto seconds = chrono::floor<chrono::seconds>(timestamp);
    const auto fraction = chrono::duration_cast<chrono::microseconds>(timestamp - seconds).count();
    const time_t raw = chrono::system_clock::to_time_t(seconds);
    tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &raw);
#else
    gmtime_r(&raw, &utc);
#endif
    ostringstream output;
    output << put_time(&utc, "%Y-%m-%dT%H:%M:%S") << '.' << setw(6) << setfill('0') << fraction << 'Z';
    return output.str();
}
Database::Database(Config config) : config_(move(config)) {
}

Database::~Database() {
    if (connection_ != nullptr) {
        PQfinish(connection_);
    }
}

void Database::connect() {
    if (connection_ != nullptr) {
        PQfinish(connection_);
        connection_ = nullptr;
    }
    const char* keywords[] = {
        "host",
        "port",
        "dbname",
        "user",
        "password",
        "connect_timeout",
        "application_name",
        nullptr,
    };
    const char* values[] = {
        config_.host.c_str(),
        config_.port.c_str(),
        config_.databaseName.c_str(),
        config_.user.c_str(),
        config_.password.c_str(),
        "3",
        config_.applicationName.c_str(),
        nullptr,
    };
    connection_ = PQconnectdbParams(keywords, values, 0);
    if (connection_ == nullptr || PQstatus(connection_) != CONNECTION_OK) {
        throw connectionError(connection_);
    }
}

void Database::ensureConnected() {
    if (connection_ == nullptr || PQstatus(connection_) != CONNECTION_OK) {
        connect();
    }
}
vector<SourceType> Database::getSourceTypes() {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    ResultPtr result(
        PQexec(
            connection_,
            "SELECT code, name, description "
            "FROM source_types "
            "ORDER BY name"),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw connectionError(connection_);
    }
    const int codeColumn = PQfnumber(result.get(), "code");
    const int nameColumn = PQfnumber(result.get(), "name");
    const int descriptionColumn = PQfnumber(result.get(), "description");
    if (codeColumn < 0 || nameColumn < 0 || descriptionColumn < 0) {
        throw runtime_error("PostgreSQL returned an unexpected result");
    }
    vector<SourceType> sourceTypes;
    sourceTypes.reserve(PQntuples(result.get()));
    for (int row = 0; row < PQntuples(result.get()); ++row) {
        SourceType sourceType{
            PQgetvalue(result.get(), row, codeColumn),
            PQgetvalue(result.get(), row, nameColumn),
            nullopt,
        };
        if (PQgetisnull(result.get(), row, descriptionColumn) == 0) {
            sourceType.description =
                PQgetvalue(result.get(), row, descriptionColumn);
        }
        sourceTypes.push_back(move(sourceType));
    }
    return sourceTypes;
}
