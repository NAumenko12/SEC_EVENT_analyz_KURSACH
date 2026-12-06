#pragma once
#include <string>

using namespace std;

class Crypto{
private:
    string dummyHash;
    Crypto(const Crypto& other);
    Crypto& operator=(const Crypto& other);
    string ToHex(const unsigned char* bytes, size_t size) const;

public:
    Crypto();
    string RandomHex(size_t bytes) const;
    string Sha256(const string& data) const;
    string TokenHash(const string& token) const;
    string HashPassword(const string& password) const;
    bool CheckPassword(const string& hash, const string& password) const;
    const string& DummyHash() const;
};
