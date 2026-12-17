#include <functional>
#include <iostream>
#include "auth/crypto.h"
#include "auth/user_validator.h"
#include "http/api_error.h"
#include "uploads/pcap_format.h"
#include "uploads/suricata_format.h"
#include "uploads/text_log_format.h"
#include "../check.h"

using namespace std;

int ErrorStatus(const function<void()>& action){
    try{
        action();
    } catch (const ApiError& error){
        return error.Status();
    }
    return 0;
}

void TestValidator(){
    UserValidator validator;
    Check(validator.Username("Alice") == "alice", "имя приводится к нижнему регистру");
    Check(ErrorStatus([&]{ validator.Username("al"); }) == 400, "имя короче 3 символов: 400");
    Check(ErrorStatus([&]{ validator.Username("al ice"); }) == 400, "пробел в имени: 400");
    Check(validator.Email("Bob@Mail.Test") == "bob@mail.test", "почта приводится к нижнему регистру");
    Check(ErrorStatus([&]{ validator.Email("bob-at-mail"); }) == 400, "почта без @: 400");
    Check(ErrorStatus([&]{ validator.CheckPassword(string(14, 'a')); }) == 400, "пароль из 14 символов: 400");
    Check(ErrorStatus([&]{ validator.CheckPassword(string(15, 'a')); }) == 0, "пароль из 15 символов подходит");
}

void TestCrypto(){
    Crypto crypto;
    string token = crypto.RandomHex(32);
    Check(token.size() == 64 && token != crypto.RandomHex(32), "токен из 64 символов, каждый раз новый");
    Check(crypto.Sha256("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 совпадает с эталоном");
    Check(crypto.TokenHash("' OR '1'='1").empty(), "токен с SQL-инъекцией отклоняется до запроса в базу");
    string hash = crypto.HashPassword("long-test-password");
    Check(hash.rfind("$argon2id$", 0) == 0, "пароль хешируется Argon2id");
    Check(hash != crypto.HashPassword("long-test-password"), "у одинаковых паролей разные хеши: соль");
    Check(crypto.CheckPassword(hash, "long-test-password") && !crypto.CheckPassword(hash, "wrong"), "проверка пароля по хешу");
}

void TestFormats(){
    TextLogFormat text;
    SuricataFormat suricata;
    PcapFormat pcap;
    string header = string("\xd4\xc3\xb2\xa1", 4) + string(20, '\0');
    Check(ErrorStatus([&]{ text.Check(".log", "line\n"); }) == 0, "журнал .log принят");
    Check(ErrorStatus([&]{ text.Check(".exe", "line\n"); }) == 400, "журнал .exe: 400");
    Check(ErrorStatus([&]{ text.Check(".log", string("a\0b", 3)); }) == 400, "двоичные данные в журнале: 400");
    Check(ErrorStatus([&]{ suricata.Check(".json", "[1, 2]"); }) == 400, "Suricata не с объекта JSON: 400");
    Check(ErrorStatus([&]{ pcap.Check(".pcap", header); }) == 0, "заголовок PCAP принят");
    Check(ErrorStatus([&]{ pcap.Check(".pcap", "not a capture"); }) == 400, "файл без заголовка PCAP: 400");
}

int main(){
    try{
        TestValidator();
        TestCrypto();
        TestFormats();
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}
