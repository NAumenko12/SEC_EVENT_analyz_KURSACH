#pragma once
#include <string>

using namespace std;

class PcapWriter{
private:
    string data;
    string Little(unsigned value, int size) const;
    string Big(unsigned value, int size) const;

public:
    explicit PcapWriter(unsigned linkType = 1);
    string Address(int a, int b, int c, int d) const;
    string Ipv4(const string& sender, const string& receiver, int protocol, const string& payload) const;
    string Syn(int port) const;
    string Udp(int port) const;
    string Icmp(int type, int code, const string& inner) const;
    void AddFrame(const string& frame, unsigned seconds, unsigned micros, bool isTruncated);
    void Add(const string& ipPacket, unsigned seconds, bool isTruncated = false);
    const string& Data() const;
};
