// Helpers that build real packet bytes for the tests: Ethernet + IPv4 +
// TCP/UDP headers, TLS ClientHello, HTTP request and DNS query payloads,
// and PCAP files.

#ifndef NETSCOPE_TEST_PACKETS_H
#define NETSCOPE_TEST_PACKETS_H

#include "pcap_reader.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace testpkt {

using Bytes = std::vector<uint8_t>;

constexpr uint8_t TCP = 6;
constexpr uint8_t UDP = 17;

inline void put16(Bytes& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v));
}

inline void put24(Bytes& b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v >> 16));
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v));
}

inline void putIP(Bytes& b, const std::string& ip) {
    unsigned a = 0, c = 0, d = 0, e = 0;
    std::sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &c, &d, &e);
    b.push_back(static_cast<uint8_t>(a));
    b.push_back(static_cast<uint8_t>(c));
    b.push_back(static_cast<uint8_t>(d));
    b.push_back(static_cast<uint8_t>(e));
}

struct Endpoints {
    std::string src_ip = "192.168.1.10";
    std::string dst_ip = "142.250.1.1";
    uint16_t src_port = 50000;
    uint16_t dst_port = 443;
};

// Ethernet + IPv4 + TCP (or UDP) + payload.
inline Bytes buildPacket(uint8_t protocol, const Endpoints& ep,
                         const Bytes& payload, uint8_t tcp_flags = 0x18) {
    Bytes p;

    // Ethernet: destination MAC, source MAC, EtherType IPv4
    for (int i = 0; i < 6; i++) p.push_back(0xAA);
    for (int i = 0; i < 6; i++) p.push_back(0xBB);
    put16(p, 0x0800);

    const size_t transport_len = protocol == TCP ? 20 : 8;

    // IPv4, 20-byte header
    p.push_back(0x45);
    p.push_back(0x00);
    put16(p, static_cast<uint16_t>(20 + transport_len + payload.size()));
    put16(p, 0x0001);
    put16(p, 0x4000);
    p.push_back(64);
    p.push_back(protocol);
    put16(p, 0x0000);
    putIP(p, ep.src_ip);
    putIP(p, ep.dst_ip);

    if (protocol == TCP) {
        put16(p, ep.src_port);
        put16(p, ep.dst_port);
        put16(p, 0x0000); put16(p, 0x1000);  // sequence number
        put16(p, 0x0000); put16(p, 0x0000);  // acknowledgement number
        p.push_back(0x50);                   // data offset: 5 x 4 = 20 bytes
        p.push_back(tcp_flags);
        put16(p, 0xFFFF);                    // window
        put16(p, 0x0000);                    // checksum
        put16(p, 0x0000);                    // urgent pointer
    } else {
        put16(p, ep.src_port);
        put16(p, ep.dst_port);
        put16(p, static_cast<uint16_t>(8 + payload.size()));
        put16(p, 0x0000);
    }

    p.insert(p.end(), payload.begin(), payload.end());
    return p;
}

// A minimal but valid TLS 1.2 ClientHello carrying an SNI extension.
inline Bytes buildClientHello(const std::string& hostname) {
    Bytes sni_ext;
    put16(sni_ext, 0x0000);                                        // type: server_name
    put16(sni_ext, static_cast<uint16_t>(hostname.size() + 5));    // extension length
    put16(sni_ext, static_cast<uint16_t>(hostname.size() + 3));    // server name list length
    sni_ext.push_back(0x00);                                       // name type: host_name
    put16(sni_ext, static_cast<uint16_t>(hostname.size()));
    sni_ext.insert(sni_ext.end(), hostname.begin(), hostname.end());

    Bytes body;
    put16(body, 0x0303);                     // client version TLS 1.2
    for (int i = 0; i < 32; i++) body.push_back(static_cast<uint8_t>(i));  // random
    body.push_back(0x00);                    // session ID length
    put16(body, 0x0002); put16(body, 0x1301);  // one cipher suite
    body.push_back(0x01); body.push_back(0x00);  // one compression method: null
    put16(body, static_cast<uint16_t>(sni_ext.size()));
    body.insert(body.end(), sni_ext.begin(), sni_ext.end());

    Bytes handshake;
    handshake.push_back(0x01);               // ClientHello
    put24(handshake, static_cast<uint32_t>(body.size()));
    handshake.insert(handshake.end(), body.begin(), body.end());

    Bytes record;
    record.push_back(0x16);                  // handshake record
    put16(record, 0x0301);                   // record version
    put16(record, static_cast<uint16_t>(handshake.size()));
    record.insert(record.end(), handshake.begin(), handshake.end());
    return record;
}

inline Bytes buildHttpRequest(const std::string& host) {
    std::string text = "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: test\r\n\r\n";
    return Bytes(text.begin(), text.end());
}

inline Bytes buildDnsQuery(const std::string& name) {
    Bytes q;
    put16(q, 0x1234);  // ID
    put16(q, 0x0100);  // flags: standard query, recursion desired
    put16(q, 1);       // one question
    put16(q, 0); put16(q, 0); put16(q, 0);
    size_t start = 0;
    while (start <= name.size()) {
        size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        q.push_back(static_cast<uint8_t>(dot - start));
        q.insert(q.end(), name.begin() + start, name.begin() + dot);
        start = dot + 1;
    }
    q.push_back(0x00);
    put16(q, 1);  // type A
    put16(q, 1);  // class IN
    return q;
}

inline DPI::RawPacket toRaw(const Bytes& bytes) {
    DPI::RawPacket raw;
    raw.header.ts_sec = 1;
    raw.header.ts_usec = 0;
    raw.header.incl_len = static_cast<uint32_t>(bytes.size());
    raw.header.orig_len = static_cast<uint32_t>(bytes.size());
    raw.data = bytes;
    return raw;
}

// Writes packets to a little-endian PCAP file with Ethernet link type.
inline void writePcap(const std::string& path, const std::vector<Bytes>& packets) {
    std::FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return;
    auto w32 = [f](uint32_t v) { std::fwrite(&v, 4, 1, f); };
    auto w16 = [f](uint16_t v) { std::fwrite(&v, 2, 1, f); };
    w32(0xa1b2c3d4); w16(2); w16(4); w32(0); w32(0); w32(65535); w32(1);
    uint32_t t = 1;
    for (const auto& p : packets) {
        w32(t++); w32(0);
        w32(static_cast<uint32_t>(p.size())); w32(static_cast<uint32_t>(p.size()));
        std::fwrite(p.data(), 1, p.size(), f);
    }
    std::fclose(f);
}

// Counts the packets in a PCAP file, or returns -1 if it cannot be read.
inline long countPcapPackets(const std::string& path) {
    DPI::PcapReader reader;
    if (!reader.open(path)) return -1;
    DPI::RawPacket raw;
    long n = 0;
    while (reader.readNextPacket(raw)) n++;
    return n;
}

}  // namespace testpkt

#endif  // NETSCOPE_TEST_PACKETS_H
