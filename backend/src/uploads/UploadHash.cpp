#include "uploads/UploadService.h"

#include <openssl/evp.h>
#include <array>
#include <iomanip>
#include <sstream>
#include <stdexcept>

using namespace std;

string UploadService::sha256(string_view content) {
    array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    if (EVP_Digest(content.data(), content.size(), digest.data(), &length, EVP_sha256(), nullptr) != 1) {
        throw runtime_error("Не удалось вычислить SHA-256 файла");
    }

    ostringstream result;
    result << hex << setfill('0');
    for (unsigned int index = 0; index < length; ++index) {
        result << setw(2) << +digest[index];
    }
    return result.str();
}
