#pragma once
#include <string>

using namespace std;

class CaptureSummary{
private:
    long long packets;
    long long tcp;
    long long udp;
    long long truncated;
    string firstPacket;
    string lastPacket;

public:
    CaptureSummary();
    CaptureSummary(long long packets, long long tcp, long long udp, long long truncated);
    void SetPeriod(const string& firstPacket, const string& lastPacket);
    long long Packets() const;
    long long Tcp() const;
    long long Udp() const;
    long long Truncated() const;
    const string& FirstPacket() const;
    const string& LastPacket() const;
};
