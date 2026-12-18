#include "pcap_file.h"
#include <cstdio>
#include <pcap/pcap.h>
#include "parsers/parse_error.h"

PcapFile::PcapFile(const string& path){
    char error[PCAP_ERRBUF_SIZE] = {};
    handle = pcap_open_offline(path.c_str(), error);
    if (handle == nullptr){
        throw ParseError("Не удалось прочитать заголовок PCAP");
    }
    // разбираем только кадры Ethernet
    if (pcap_datalink(handle) != DLT_EN10MB){
        pcap_close(handle);
        throw ParseError("Поддерживаются только захваты PCAP с кадрами Ethernet");
    }
}

PcapFile::~PcapFile(){
    pcap_close(handle);
}

bool PcapFile::Next(const pcap_pkthdr*& header, const unsigned char*& bytes){
    pcap_pkthdr* nextHeader = nullptr;
    int status = pcap_next_ex(handle, &nextHeader, &bytes);
    if (status == PCAP_ERROR_BREAK){
        return false;
    }
    // битая запись пакета это ошибка файла, задание завершится с ошибкой
    if (status != 1 || nextHeader->caplen > nextHeader->len){
        throw ParseError("Файл PCAP повреждён: запись пакета оборвана или испорчена");
    }
    header = nextHeader;
    return true;
}

int32_t PcapFile::Position() const{
    return int32_t(ftell(pcap_file(handle)));
}
