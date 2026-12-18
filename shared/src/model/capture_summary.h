#pragma once
#include <cstdint>
#include <string>

using namespace std;

// сводка по файлу pcap, пакеты, TCP, UDP, обрезанные и время
class CaptureSummary{
private:
    uint32_t packets;
    uint32_t tcp;
    uint32_t udp;
    uint32_t truncated;
    string firstPacket;
    string lastPacket;

public:
    CaptureSummary();
    CaptureSummary(uint32_t packets, uint32_t tcp, uint32_t udp, uint32_t truncated);
    void SetPeriod(const string& firstPacket, const string& lastPacket);
    uint32_t Packets() const;
    uint32_t Tcp() const;
    uint32_t Udp() const;
    uint32_t Truncated() const;
    const string& FirstPacket() const;
    const string& LastPacket() const;
};
