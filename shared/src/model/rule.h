#pragma once
#include <cstdint>
#include <string>

using namespace std;

// настройки правила из базы, порог и окно
class Rule{
private:
    uint32_t id;
    string code;
    int threshold;
    int windowSeconds;  // 0 значит окна нет, правило считает весь файл

public:
    Rule(uint32_t id, const string& code, int threshold, int windowSeconds);
    uint32_t Id() const;
    const string& Code() const;
    int Threshold() const;
    int WindowSeconds() const;
    bool HasWindow() const;
};
