#pragma once
#include <string>

using namespace std;

class WorkerConfig{
private:
    string uploadDirectory;
    string queryDirectory;
    int threads;
    string ReadEnv(const char* key, const string& fallback) const;

public:
    WorkerConfig();
    const string& UploadDirectory() const;
    const string& QueryDirectory() const;
    int Threads() const;
};
