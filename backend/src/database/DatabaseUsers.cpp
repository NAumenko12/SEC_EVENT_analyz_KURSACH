#include "database/Database.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>

using namespace std;

User Database::createUser(const string& username, const string& email, const string& passwordHash) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const char* values[]{ username.c_str(), email.c_str(), passwordHash.c_str() };
    ResultPtr result(
        PQexecParams(
            connection_,
            "INSERT INTO users (username, email, password_hash) "
            "VALUES ($1, $2, $3) "
            "RETURNING id, username, email, fk_role_code",
            3, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        const char* state = result == nullptr ? nullptr : PQresultErrorField(result.get(), PG_DIAG_SQLSTATE);
        if (state != nullptr && string(state) == "23505") {
            throw DatabaseConflictError(
                "Пользователь с таким именем или email уже существует");
        }
        throw resultError(result.get(), connection_);
    }
    return User{
        stoll(PQgetvalue(result.get(), 0, 0)),
        PQgetvalue(result.get(), 0, 1),
        PQgetvalue(result.get(), 0, 2),
        PQgetvalue(result.get(), 0, 3),
    };
}

optional<UserCredentials> Database::findUserByLogin(const string& login) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const char* values[]{ login.c_str() };
    ResultPtr result(
        PQexecParams(
            connection_,
            "SELECT id, username, email, fk_role_code, password_hash, is_active "
            "FROM users "
            "WHERE lower(username) = lower($1) OR lower(email) = lower($1) "
            "LIMIT 1",
            1, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }
    if (PQntuples(result.get()) == 0) {
        return nullopt;
    }
    return UserCredentials{
        User{
            stoll(PQgetvalue(result.get(), 0, 0)),
            PQgetvalue(result.get(), 0, 1),
            PQgetvalue(result.get(), 0, 2),
            PQgetvalue(result.get(), 0, 3),
        },
        PQgetvalue(result.get(), 0, 4),
        string(PQgetvalue(result.get(), 0, 5)) == "t",
    };
}

void Database::createSession(long long userId, const string& tokenHash, long long lifetimeSeconds) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const string id = to_string(userId);
    const string lifetime = to_string(lifetimeSeconds);
    const char* values[]{ id.c_str(), tokenHash.c_str(), lifetime.c_str() };
    ResultPtr result(
        PQexecParams(
            connection_,
            "INSERT INTO user_sessions (fk_user_id, token_hash, expires_at) "
            "VALUES ($1::BIGINT, $2, "
            "        CURRENT_TIMESTAMP + ($3::BIGINT * INTERVAL '1 second'))",
            3, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_COMMAND_OK) {
        throw resultError(result.get(), connection_);
    }
}

optional<User> Database::findUserBySessionTokenHash(const string& tokenHash) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const char* values[]{ tokenHash.c_str() };
    ResultPtr result(
        PQexecParams(
            connection_,
            "SELECT users.id, users.username, users.email, users.fk_role_code "
            "FROM user_sessions "
            "JOIN users ON users.id = user_sessions.fk_user_id "
            "WHERE user_sessions.token_hash = $1 "
            "  AND user_sessions.revoked_at IS NULL "
            "  AND user_sessions.expires_at > CURRENT_TIMESTAMP "
            "  AND users.is_active = TRUE",
            1, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }
    if (PQntuples(result.get()) == 0) {
        return nullopt;
    }
    return User{
        stoll(PQgetvalue(result.get(), 0, 0)),
        PQgetvalue(result.get(), 0, 1),
        PQgetvalue(result.get(), 0, 2),
        PQgetvalue(result.get(), 0, 3),
    };
}

void Database::revokeSession(const string& tokenHash) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const char* values[]{ tokenHash.c_str() };
    ResultPtr result(
        PQexecParams(
            connection_,
            "UPDATE user_sessions SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE token_hash = $1 AND revoked_at IS NULL",
            1, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_COMMAND_OK) {
        throw resultError(result.get(), connection_);
    }
}
