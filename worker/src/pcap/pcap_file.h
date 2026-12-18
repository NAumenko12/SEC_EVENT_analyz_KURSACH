#pragma once
#include <cstdint>
#include <string>

using namespace std;

struct pcap;
struct pcap_pkthdr;

// чтение файла pcap через libpcap, файл закрывается в деструкторе
class PcapFile{
private:
    pcap* handle;
    PcapFile(const PcapFile& other);
    PcapFile& operator=(const PcapFile& other);

public:
    explicit PcapFile(const string& path);
    ~PcapFile();
    bool Next(const pcap_pkthdr*& header, const unsigned char*& bytes);
    int32_t Position() const;
};
