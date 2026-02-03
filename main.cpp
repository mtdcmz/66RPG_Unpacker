#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <filesystem>
#include <algorithm>
#include <map>
#include <cstring>
#include <iomanip>
#include <chrono>
#include <locale>
#include <codecvt>

#ifdef _WIN32
#include <windows.h>
#endif

namespace fs = std::filesystem;

// =============================================================
// MD5 Implementation (Compact)
// =============================================================
class MD5 {
public:
    typedef unsigned int size_type; 
    MD5() { init(); }
    void init() {
        finalized = false;
        count[0] = count[1] = 0;
        state[0] = 0x67452301; state[1] = 0xefcdab89;
        state[2] = 0x98badcfe; state[3] = 0x10325476;
    }
    void update(const unsigned char* input, size_type length) {
        size_type i, index, partLen;
        finalized = false;
        index = (size_type)((count[0] >> 3) & 0x3f);
        if ((count[0] += ((uint32_t)length << 3)) < ((uint32_t)length << 3)) count[1]++;
        count[1] += ((uint32_t)length >> 29);
        partLen = 64 - index;
        if (length >= partLen) {
            memcpy(&buffer[index], input, partLen);
            transform(buffer);
            for (i = partLen; i + 63 < length; i += 64) transform(&input[i]);
            index = 0;
        } else i = 0;
        memcpy(&buffer[index], &input[i], length - i);
    }
    void finalize() {
        unsigned char bits[8];
        encode(bits, count, 8);
        size_type index = (size_type)((count[0] >> 3) & 0x3f);
        size_type padLen = (index < 56) ? (56 - index) : (120 - index);
        update(PADDING, padLen);
        update(bits, 8);
        encode(digest, state, 16);
        finalized = true;
    }
    std::string hexdigest() const {
        if (!finalized) return "";
        char buf[33];
        for (int i = 0; i < 16; i++)
            sprintf(buf + i * 2, "%02x", digest[i]);
        buf[32] = 0;
        return std::string(buf);
    }

private:
    void transform(const unsigned char block[64]) {
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3], x[16];
        decode(x, block, 64);
        /* Round 1 */
        FF(a, b, c, d, x[ 0], 7, 0xd76aa478); FF(d, a, b, c, x[ 1], 12, 0xe8c7b756);
        FF(c, d, a, b, x[ 2], 17, 0x242070db); FF(b, c, d, a, x[ 3], 22, 0xc1bdceee);
        FF(a, b, c, d, x[ 4], 7, 0xf57c0faf); FF(d, a, b, c, x[ 5], 12, 0x4787c62a);
        FF(c, d, a, b, x[ 6], 17, 0xa8304613); FF(b, c, d, a, x[ 7], 22, 0xfd469501);
        FF(a, b, c, d, x[ 8], 7, 0x698098d8); FF(d, a, b, c, x[ 9], 12, 0x8b44f7af);
        FF(c, d, a, b, x[10], 17, 0xffff5bb1); FF(b, c, d, a, x[11], 22, 0x895cd7be);
        FF(a, b, c, d, x[12], 7, 0x6b901122); FF(d, a, b, c, x[13], 12, 0xfd987193);
        FF(c, d, a, b, x[14], 17, 0xa679438e); FF(b, c, d, a, x[15], 22, 0x49b40821);
        /* Round 2 */
        GG(a, b, c, d, x[ 1], 5, 0xf61e2562); GG(d, a, b, c, x[ 6], 9, 0xc040b340);
        GG(c, d, a, b, x[11], 14, 0x265e5a51); GG(b, c, d, a, x[ 0], 20, 0xe9b6c7aa);
        GG(a, b, c, d, x[ 5], 5, 0xd62f105d); GG(d, a, b, c, x[10], 9, 0x02441453);
        GG(c, d, a, b, x[15], 14, 0xd8a1e681); GG(b, c, d, a, x[ 4], 20, 0xe7d3fbc8);
        GG(a, b, c, d, x[ 9], 5, 0x21e1cde6); GG(d, a, b, c, x[14], 9, 0xc33707d6);
        GG(c, d, a, b, x[ 3], 14, 0xf4d50d87); GG(b, c, d, a, x[ 8], 20, 0x455a14ed);
        GG(a, b, c, d, x[13], 5, 0xa9e3e905); GG(d, a, b, c, x[ 2], 9, 0xfcefa3f8);
        GG(c, d, a, b, x[ 7], 14, 0x676f02d9); GG(b, c, d, a, x[12], 20, 0x8d2a4c8a);
        /* Round 3 */
        HH(a, b, c, d, x[ 5], 4, 0xfffa3942); HH(d, a, b, c, x[ 8], 11, 0x8771f681);
        HH(c, d, a, b, x[11], 16, 0x6d9d6122); HH(b, c, d, a, x[14], 23, 0xfde5380c);
        HH(a, b, c, d, x[ 1], 4, 0xa4beea44); HH(d, a, b, c, x[ 4], 11, 0x4bdecfa9);
        HH(c, d, a, b, x[ 7], 16, 0xf6bb4b60); HH(b, c, d, a, x[10], 23, 0xbebfbc70);
        HH(a, b, c, d, x[13], 4, 0x289b7ec6); HH(d, a, b, c, x[ 0], 11, 0xeaa127fa);
        HH(c, d, a, b, x[ 3], 16, 0xd4ef3085); HH(b, c, d, a, x[ 6], 23, 0x04881d05);
        HH(a, b, c, d, x[ 9], 4, 0xd9d4d039); HH(d, a, b, c, x[12], 11, 0xe6db99e5);
        HH(c, d, a, b, x[15], 16, 0x1fa27cf8); HH(b, c, d, a, x[ 2], 23, 0xc4ac5665);
        /* Round 4 */
        II(a, b, c, d, x[ 0], 6, 0xf4292244); II(d, a, b, c, x[ 7], 10, 0x432aff97);
        II(c, d, a, b, x[14], 15, 0xab9423a7); II(b, c, d, a, x[ 5], 21, 0xfc93a039);
        II(a, b, c, d, x[12], 6, 0x655b59c3); II(d, a, b, c, x[ 3], 10, 0x8f0ccc92);
        II(c, d, a, b, x[10], 15, 0xffeff47d); II(b, c, d, a, x[ 1], 21, 0x85845dd1);
        II(a, b, c, d, x[ 8], 6, 0x6fa87e4f); II(d, a, b, c, x[15], 10, 0xfe2ce6e0);
        II(c, d, a, b, x[ 6], 15, 0xa3014314); II(b, c, d, a, x[13], 21, 0x4e0811a1);
        II(a, b, c, d, x[ 4], 6, 0xf7537e82); II(d, a, b, c, x[11], 10, 0xbd3af235);
        II(c, d, a, b, x[ 2], 15, 0x2ad7d2bb); II(b, c, d, a, x[ 9], 21, 0xeb86d391);
        
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        memset(x, 0, sizeof(x));
    }
    
    static void encode(unsigned char* output, const uint32_t* input, size_type len) {
        for (size_type i = 0, j = 0; j < len; i++, j += 4) {
            output[j] = (unsigned char)(input[i] & 0xff);
            output[j + 1] = (unsigned char)((input[i] >> 8) & 0xff);
            output[j + 2] = (unsigned char)((input[i] >> 16) & 0xff);
            output[j + 3] = (unsigned char)((input[i] >> 24) & 0xff);
        }
    }
    static void decode(uint32_t* output, const unsigned char* input, size_type len) {
        for (size_type i = 0, j = 0; j < len; i++, j += 4)
            output[i] = ((uint32_t)input[j]) | (((uint32_t)input[j + 1]) << 8) |
                        (((uint32_t)input[j + 2]) << 16) | (((uint32_t)input[j + 3]) << 24);
    }
    
    // F, G, H, I are basic MD5 functions
    inline uint32_t F(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
    inline uint32_t G(uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); }
    inline uint32_t H(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
    inline uint32_t I(uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); }
    inline uint32_t rotate_left(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
    inline void FF(uint32_t& a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
        a = rotate_left(a + F(b, c, d) + x + ac, s) + b;
    }
    inline void GG(uint32_t& a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
        a = rotate_left(a + G(b, c, d) + x + ac, s) + b;
    }
    inline void HH(uint32_t& a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
        a = rotate_left(a + H(b, c, d) + x + ac, s) + b;
    }
    inline void II(uint32_t& a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
        a = rotate_left(a + I(b, c, d) + x + ac, s) + b;
    }

    bool finalized;
    uint32_t state[4];
    uint32_t count[2];
    unsigned char buffer[64];
    unsigned char digest[16];
    static const unsigned char PADDING[64];
};

const unsigned char MD5::PADDING[64] = { 0x80 };

// =============================================================
// Helper Functions
// =============================================================

// Helper to calculate MD5 of a file
std::string calculate_file_md5(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return "";
    MD5 md5;
    char buffer[4096];
    while (f.good()) {
        f.read(buffer, sizeof(buffer));
        md5.update((unsigned char*)buffer, (unsigned int)f.gcount());
    }
    md5.finalize();
    return md5.hexdigest();
}

// Convert string to lower case
std::string to_lower(const std::string& s) {
    std::string result = s;
    std::transform(result.begin(), result.end(), result.begin(), [](unsigned char c){ return std::tolower(c); });
    return result;
}

// =============================================================
// Windows Unicode Path Helpers
// =============================================================
#ifdef _WIN32
// Convert UTF-8 string to wide string (UTF-16)
std::wstring utf8_to_wide(const std::string& str) {
    if (str.empty()) return std::wstring();
    int size_needed = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), (int)str.size(), NULL, 0);
    std::wstring wstr(size_needed, 0);
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), (int)str.size(), &wstr[0], size_needed);
    return wstr;
}

// Convert wide string (UTF-16) to UTF-8 string
std::string wide_to_utf8(const std::wstring& wstr) {
    if (wstr.empty()) return std::string();
    int size_needed = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), (int)wstr.size(), NULL, 0, NULL, NULL);
    std::string str(size_needed, 0);
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), (int)wstr.size(), &str[0], size_needed, NULL, NULL);
    return str;
}

// Convert ANSI (system codepage) to wide string
std::wstring ansi_to_wide(const std::string& str) {
    if (str.empty()) return std::wstring();
    int size_needed = MultiByteToWideChar(CP_ACP, 0, str.c_str(), (int)str.size(), NULL, 0);
    std::wstring wstr(size_needed, 0);
    MultiByteToWideChar(CP_ACP, 0, str.c_str(), (int)str.size(), &wstr[0], size_needed);
    return wstr;
}

// Safe path conversion for Windows with Chinese characters
fs::path safe_path(const char* path_str) {
    // First try to convert as ANSI (system codepage) since command line args on Windows use ANSI
    std::wstring wpath = ansi_to_wide(std::string(path_str));
    return fs::path(wpath);
}

// Safe path string output for display
std::string path_to_display(const fs::path& p) {
    try {
        return p.string();
    } catch (...) {
        // Fallback: convert wide string to UTF-8 for display
        return wide_to_utf8(p.wstring());
    }
}
#else
// Non-Windows: just use the string directly
fs::path safe_path(const char* path_str) {
    return fs::path(path_str);
}

std::string path_to_display(const fs::path& p) {
    return p.string();
}
#endif

// =============================================================
// Data Structures & Reader
// =============================================================

struct FileItem {
    std::string filename;
    int32_t filesize;
    std::string md5;
};

class SimpleReader {
    const std::vector<uint8_t>& _data;
    size_t _pos;

public:
    SimpleReader(const std::vector<uint8_t>& data) : _data(data), _pos(0) {}

    size_t pos() const { return _pos; }
    size_t size() const { return _data.size(); }
    void set_pos(size_t p) { _pos = p; }

    bool has_bytes(size_t len) const {
        return _pos + len <= _data.size();
    }

    int32_t read_s32() {
        if (_pos + 4 > _data.size()) throw std::runtime_error("EOF");
        int32_t val;
        memcpy(&val, &_data[_pos], 4); // Little endian assumptions for MinGW/x86
        _pos += 4;
        return val;
    }

    uint32_t read_u32() {
        if (_pos + 4 > _data.size()) throw std::runtime_error("EOF");
        uint32_t val;
        memcpy(&val, &_data[_pos], 4);
        _pos += 4;
        return val;
    }

    std::string read_bytes(size_t len) {
        if (_pos + len > _data.size()) throw std::runtime_error("EOF");
        std::string s(reinterpret_cast<const char*>(&_data[_pos]), len);
        _pos += len;
        return s;
    }

    std::string read_string() {
        int32_t len = read_s32();
        if (len <= 0) return "";
        return read_bytes(len);
    }
    
    // Helper to just skip bytes without reading
    void skip(size_t len) {
         if (_pos + len > _data.size()) throw std::runtime_error("EOF");
         _pos += len;
    }
};

// =============================================================
// Main Application Logic
// =============================================================

class GameUnpacker {
    fs::path base_path;
    fs::path shareres_path;
    fs::path output_path;
    std::vector<FileItem> resources;
    std::map<std::string, std::vector<fs::path>> md5_index;

public:
    GameUnpacker(const fs::path& path) {
        base_path = fs::absolute(path);
        output_path = base_path / "unpacked_resources";
    }

    // Recursively find Map.bin (only Map.bin, not Game.bin)
    fs::path find_map_bin() {
        std::cout << "Searching for Map.bin..." << std::endl;
        
        // Only search for Map.bin variants, not Game.bin
        std::vector<std::string> candidates = {"Map.bin", "map.bin", "MAP.BIN"};
        
        try {
            for(auto& p: fs::recursive_directory_iterator(base_path, fs::directory_options::skip_permission_denied)) {
                if (p.is_regular_file()) {
                    std::string filename;
                    try {
                        filename = p.path().filename().string();
                    } catch (...) {
                        // Skip files with encoding issues in filename
                        continue;
                    }
                    for(const auto& cand : candidates) {
                        if(filename == cand) return p.path();
                    }
                }
            }
        } catch (const fs::filesystem_error& e) {
             std::cerr << "Filesystem error during search: " << e.what() << std::endl;
        }
        return "";
    }

    // Find shareres directory
    fs::path find_shareres() {
        std::cout << "Searching for shareres folder..." << std::endl;
        
        // 1. Check direct subfolder first
        fs::path p1 = base_path / "shareres";
        if(fs::exists(p1) && fs::is_directory(p1)) return p1;
        
        // 2. Recursive search
        try {
            for(auto& p: fs::recursive_directory_iterator(base_path, fs::directory_options::skip_permission_denied)) {
                if (p.is_directory()) {
                    std::string dirname;
                    try {
                        dirname = to_lower(p.path().filename().string());
                    } catch (...) {
                        continue;
                    }
                    if (dirname == "shareres") {
                        return p.path();
                    }
                }
            }
        } catch (...) {}
        return "";
    }

    bool parse_resources(SimpleReader& reader) {
        try {
            int32_t count = reader.read_s32();
            
            // Sanity check - count should be reasonable
            if (count < 0 || count > 1000000) {
                std::cerr << "Invalid resource count: " << count << std::endl;
                return false;
            }
            
            std::cout << "Total resources found in map: " << count << std::endl;
            
            resources.reserve(count);
            for(int i=0; i<count; ++i) {
                FileItem item;
                item.filename = reader.read_string();
                item.filesize = reader.read_s32();
                item.md5 = reader.read_string();
                
                if(!item.filename.empty() && !item.md5.empty()) {
                    resources.push_back(item);
                }
            }
            return true;
        } catch (const std::exception& e) {
            std::cerr << "Error parsing resource map: " << e.what() << std::endl;
            return false;
        }
    }

    void build_md5_index() {
        std::cout << "Indexing shareres files..." << std::endl;
        int count = 0;
        try {
            for(auto& p: fs::recursive_directory_iterator(shareres_path, fs::directory_options::skip_permission_denied)) {
                if(p.is_regular_file()) {
                    std::string stem;
                    try {
                        stem = to_lower(p.path().stem().string());
                    } catch (...) {
                        continue;
                    }
                    if (stem.length() == 32) { // Looks like MD5
                        md5_index[stem].push_back(p.path());
                        count++;
                    }
                }
            }
        } catch (...) {}
        std::cout << "Indexed " << count << " potential resource files." << std::endl;
    }

    fs::path find_resource_file(const std::string& md5) {
        std::string lower_md5 = to_lower(md5);
        
        // 1. Index lookup
        if (md5_index.count(lower_md5)) {
            return md5_index[lower_md5][0];
        }
        
        // 2. Standard path structure shareres/ab/abcd...
        if (lower_md5.length() >= 2) {
            fs::path p = shareres_path / lower_md5.substr(0, 2) / lower_md5;
            if (fs::exists(p)) return p;
        }

        // 3. Direct path
        fs::path p2 = shareres_path / lower_md5;
        if(fs::exists(p2)) return p2;

        // 4. Extensions
        const char* exts[] = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".mp3", ".wav", ".ogg", ".txt", ".dat"};
        for(const char* ext : exts) {
            fs::path p3 = shareres_path / (lower_md5 + ext);
            if(fs::exists(p3)) return p3;
        }

        return "";
    }

    void unpack() {
        fs::path map_file = find_map_bin();
        if (map_file.empty()) {
            std::cout << "Error: Could not find Map.bin in " << path_to_display(base_path) << std::endl;
            return;
        }
        std::cout << "Found Map File: " << path_to_display(map_file) << std::endl;

        shareres_path = find_shareres();
        if (shareres_path.empty()) {
            std::cout << "Error: Could not find 'shareres' directory." << std::endl;
            return;
        }
        std::cout << "Found Shareres: " << path_to_display(shareres_path) << std::endl;

        // Read Map.bin
        std::cout << "Reading Map data..." << std::endl;
        std::ifstream f(map_file, std::ios::binary | std::ios::ate);
        if(!f.is_open()) {
             std::cout << "Failed to open map file." << std::endl;
             return;
        }
        std::streamsize size = f.tellg();
        f.seekg(0, std::ios::beg);
        
        std::vector<uint8_t> data(size);
        if(!f.read((char*)data.data(), size)) {
            std::cout << "Failed to read map file data." << std::endl;
            return;
        }
        f.close();

        SimpleReader reader(data);

        if(!parse_resources(reader)) {
            std::cout << "Fatal: Failed to parse resource map." << std::endl;
            return;
        }

        build_md5_index();

        std::cout << "\nStarting Unpack to: " << path_to_display(output_path) << std::endl;
        std::cout << "============================================" << std::endl;

        fs::create_directories(output_path);

        int success = 0;
        int fail = 0;

        auto start_time = std::chrono::high_resolution_clock::now();

        for(const auto& item : resources) {
            fs::path src = find_resource_file(item.md5);
            
            if (src.empty()) {
                std::cout << "[MISSING] " << item.filename << " (MD5: " << item.md5 << ")" << std::endl;
                fail++;
                continue;
            }

            fs::path dst = output_path / item.filename;
            
            try {
                fs::create_directories(dst.parent_path());
                
                // Copy file
                std::ifstream ifs(src, std::ios::binary);
                std::ofstream ofs(dst, std::ios::binary);
                if(ifs && ofs) {
                    ofs << ifs.rdbuf();
                    // std::cout << "[OK] " << item.filename << std::endl; // Optional: too noisy for many files
                    success++;
                } else {
                    std::cout << "[WRITE ERROR] " << item.filename << std::endl;
                    fail++;
                }
            } catch (const std::exception& e) {
                std::cout << "[ERROR] " << item.filename << " : " << e.what() << std::endl;
                fail++;
            }
        }
        
        auto end_time = std::chrono::high_resolution_clock::now();
        std::chrono::duration<double> elapsed = end_time - start_time;

        std::cout << "\n============================================" << std::endl;
        std::cout << "Unpack Completed." << std::endl;
        std::cout << "Time: " << std::fixed << std::setprecision(2) << elapsed.count() << "s" << std::endl;
        std::cout << "Success: " << success << std::endl;
        std::cout << "Failed: " << fail << std::endl;
        if(fail > 0) std::cout << "(Scroll up to see missing files)" << std::endl;
    }
};

void print_banner() {
    // Fixed ASCII art banner - removed trailing spaces before backslashes
    std::cout << R"(
      ___           ___           ___           ___           ___           ___           ___           ___
     /\__\         /\__\         /\  \         /\  \         /\  \         /\__\         /\  \         /\  \
    /:/  /        /::|  |       /::\  \       /::\  \       /::\  \       /:/  /        /::\  \       /::\  \
   /:/  /        /:|:|  |      /:/\:\  \     /:/\:\  \     /:/\:\  \     /:/__/        /:/\:\  \     /:/\:\  \
  /:/  /  ___   /:/|:|  |__   /::\~\:\  \   /::\~\:\  \   /:/  \:\  \   /::\__\____   /::\~\:\  \   /::\~\:\  \
 /:/__/  /\__\ /:/ |:| /\__\ /:/\:\ \:\__\ /:/\:\ \:\__\ /:/__/ \:\__\ /:/\:::::\__\ /:/\:\ \:\__\ /:/\:\ \:\__\
 \:\  \ /:/  / \/__|:|/:/  / \/__\:\/:/  / \/__\:\/:/  / \:\  \  \/__/ \/_|:|~~|~    \:\~\:\ \/__/ \/_|::\/:/  /
  \:\  /:/  /      |:/:/  /       \::/  /       \::/  /   \:\  \          |:|  |      \:\ \:\__\      |:|::/  /
   \:\/:/  /       |::/  /         \/__/        /:/  /     \:\  \         |:|  |       \:\ \/__/      |:|\/__/
    \::/  /        /:/  /                      /:/  /       \:\__\        |:|  |        \:\__\        |:|  |
     \/__/         \/__/                       \/__/         \/__/         \|__|         \/__/         \|__|    Ver. 0.1

https://github.com/mtdcmz/66RPG_Unpacker
)" << std::endl;
}

int main(int argc, char* argv[]) {
    // Set console code page to UTF-8 to handle special chars correctly in output
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
#endif

    print_banner();

    fs::path target_path;

    try {
        if (argc > 1) {
            // Drag and drop or command line argument
            // Use safe_path to handle Chinese characters on Windows
            target_path = safe_path(argv[1]);
            std::cout << "Target set to: " << path_to_display(target_path) << std::endl;
        } else {
            // Current directory
            target_path = fs::current_path();
            std::cout << "Target set to current directory: " << path_to_display(target_path) << std::endl;
        }

        if (!fs::exists(target_path)) {
            std::cerr << "Error: Path does not exist." << std::endl;
        } else {
            // If file dropped, use its parent folder
            if (fs::is_regular_file(target_path)) {
                target_path = target_path.parent_path();
            }
            
            GameUnpacker unpacker(target_path);
            unpacker.unpack();
        }
    } catch (const fs::filesystem_error& e) {
        std::cerr << "Filesystem error: " << e.what() << std::endl;
        std::cerr << "This may be caused by unsupported characters in the path." << std::endl;
        std::cerr << "Please try moving the folder to a path without special characters." << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
    }

    std::cout << "\nPress Enter to exit..." << std::endl;
    std::cin.get();
    
    return 0;
}
