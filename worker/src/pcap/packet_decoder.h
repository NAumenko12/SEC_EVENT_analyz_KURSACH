#pragma once
#include <cstddef>
#include <string>
#include "model/event.h"

using namespace std;

class PacketDecoder{
private:
    int Number(const unsigned char* bytes) const;
    string Address(const unsigned char* bytes) const;
    void DecodeTcp(const unsigned char* bytes, size_t size, Event& event) const;
    void DecodeUdp(const unsigned char* bytes, size_t size, Event& event) const;
    void DecodeIcmp(const unsigned char* bytes, size_t size, Event& event) const;

public:
    bool Decode(const unsigned char* bytes, size_t size, Event& event) const;
};
