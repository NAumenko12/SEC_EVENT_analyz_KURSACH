#include "capture_summary.h"

CaptureSummary::CaptureSummary() : CaptureSummary(0, 0, 0, 0){}

CaptureSummary::CaptureSummary(long long packets, long long tcp, long long udp, long long truncated)
    : packets(packets), tcp(tcp), udp(udp), truncated(truncated){}

void CaptureSummary::SetPeriod(const string& firstPacket, const string& lastPacket){
    this->firstPacket = firstPacket;
    this->lastPacket = lastPacket;
}

long long CaptureSummary::Packets() const{
    return packets;
}

long long CaptureSummary::Tcp() const{
    return tcp;
}

long long CaptureSummary::Udp() const{
    return udp;
}

long long CaptureSummary::Truncated() const{
    return truncated;
}

const string& CaptureSummary::FirstPacket() const{
    return firstPacket;
}

const string& CaptureSummary::LastPacket() const{
    return lastPacket;
}
