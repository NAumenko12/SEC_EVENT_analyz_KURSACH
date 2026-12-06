#pragma once
#include <string>

using namespace std;

class ServerConfig{
private:
    string host;
    int port;
    string uploadDirectory;
    string queryDirectory;
    int threads;
    int connections;
    string ReadEnv(const char* key, const string& fallback) const;
    int ReadNumber(const char* key, int fallback, int max) const;

public:
    ServerConfig();
    const string& Host() const;
    int Port() const;
    const string& UploadDirectory() const;
    const string& QueryDirectory() const;
    int Threads() const;
    int Connections() const;
};
