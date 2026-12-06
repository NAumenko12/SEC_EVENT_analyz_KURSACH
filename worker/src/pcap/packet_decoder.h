#pragma once
#include <cstddef>
#include <string>
#include "model/event.h"

using namespace std;

class PacketDecoder{
private:
    static int Number(const unsigned char* bytes);
    static string Address(const unsigned char* bytes);
    void DecodeTcp(const unsigned char* bytes, size_t size, Event& event) const;
    void DecodeUdp(const unsigned char* bytes, size_t size, Event& event) const;
    void DecodeIcmp(const unsigned char* bytes, size_t size, Event& event) const;

public:
    bool Decode(const unsigned char* bytes, size_t size, Event& event) const;
};
