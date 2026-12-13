#include "capture_summary.h"

CaptureSummary::CaptureSummary() : CaptureSummary(0, 0, 0, 0){}

CaptureSummary::CaptureSummary(uint32_t packets, uint32_t tcp, uint32_t udp, uint32_t truncated)
    : packets(packets), tcp(tcp), udp(udp), truncated(truncated){}

void CaptureSummary::SetPeriod(const string& firstPacket, const string& lastPacket){
    this->firstPacket = firstPacket;
    this->lastPacket = lastPacket;
}

uint32_t CaptureSummary::Packets() const{
    return packets;
}

uint32_t CaptureSummary::Tcp() const{
    return tcp;
}

uint32_t CaptureSummary::Udp() const{
    return udp;
}

uint32_t CaptureSummary::Truncated() const{
    return truncated;
}

const string& CaptureSummary::FirstPacket() const{
    return firstPacket;
}

const string& CaptureSummary::LastPacket() const{
    return lastPacket;
}
