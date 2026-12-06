#pragma once
#include <string>

using namespace std;

class PcapWriter{
private:
    string data;
    static string Little(unsigned value, int size);
    static string Big(unsigned value, int size);

public:
    explicit PcapWriter(unsigned linkType = 1);
    static string Address(int a, int b, int c, int d);
    static string Ipv4(const string& sender, const string& receiver, int protocol, const string& payload);
    static string Syn(int port);
    static string Udp(int port);
    static string Icmp(int type, int code, const string& inner);
    void AddFrame(const string& frame, unsigned seconds, unsigned micros, bool isTruncated);
    void Add(const string& ipPacket, unsigned seconds, bool isTruncated = false);
    const string& Data() const;
};
