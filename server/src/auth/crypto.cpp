#include "crypto.h"
#include <sodium.h>
#include <stdexcept>
#include <vector>

Crypto::Crypto(){
    if (sodium_init() < 0){
        throw runtime_error("Не удалось запустить libsodium");
    }
    dummyHash = HashPassword("this-is-a-dummy-password-value");
}

string Crypto::ToHex(const unsigned char* bytes, size_t size) const{
    vector<char> hex(size * 2 + 1);
    sodium_bin2hex(hex.data(), hex.size(), bytes, size);
    return hex.data();
}

string Crypto::RandomHex(size_t bytes) const{
    vector<unsigned char> buffer(bytes);
    // криптостойкий генератор операционной системы, rand() здесь нельзя
    randombytes_buf(buffer.data(), buffer.size());
    return ToHex(buffer.data(), buffer.size());
}

string Crypto::Sha256(const string& data) const{
    unsigned char digest[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(digest, (const unsigned char*)data.data(), data.size());
    return ToHex(digest, sizeof(digest));
}

string Crypto::TokenHash(const string& token) const{
    if (token.size() != 64){
        return "";
    }
    for (char curChar : token){
        bool isHex = (curChar >= '0' && curChar <= '9') || (curChar >= 'a' && curChar <= 'f');
        if (!isHex){
            return "";
        }
    }
    return Sha256(token);
}

string Crypto::HashPassword(const string& password) const{
    char hash[crypto_pwhash_STRBYTES];
    // Argon2id медленный и требует много памяти, соль хранится в самой строке хеша
    int result = crypto_pwhash_str_alg(hash, password.data(), password.size(),
                                       crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                       crypto_pwhash_MEMLIMIT_INTERACTIVE,
                                       crypto_pwhash_ALG_ARGON2ID13);
    if (result != 0){
        throw runtime_error("Не удалось безопасно сохранить пароль");
    }
    return hash;
}

bool Crypto::CheckPassword(const string& hash, const string& password) const{
    return crypto_pwhash_str_verify(hash.c_str(), password.data(), password.size()) == 0;
}

const string& Crypto::DummyHash() const{
    return dummyHash;
}
