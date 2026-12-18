#pragma once
#include <cstddef>
#include <string>
#include "model/event.h"

using namespace std;

// разбор заголовков Ethernet, IPv4, TCP, UDP и ICMP по байтам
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
