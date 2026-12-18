#include "pcap_format.h"
#include "http/api_error.h"

void PcapFormat::Check(const string& extension, const string& content) const{
    if (extension != ".pcap"){
        throw ApiError(400, "Для сетевого захвата нужен файл .pcap");
    }
    string magic = content.substr(0, 4);
    // первые 4 байта pcap в обоих порядках байтов, обычный и наносекундный
    bool isPcap = magic == "\xd4\xc3\xb2\xa1" || magic == "\xa1\xb2\xc3\xd4" || magic == "\x4d\x3c\xb2\xa1" || magic == "\xa1\xb2\x3c\x4d";
    if (content.size() < 24 || !isPcap){
        throw ApiError(400, "Некорректный заголовок PCAP");
    }
}
