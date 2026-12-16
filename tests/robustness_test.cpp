// Feeds thousands of randomly corrupted packets through the parser and the
// payload extractors. Nothing should crash, and under AddressSanitizer any
// read past the end of a packet fails the test.

#include "packet_parser.h"
#include "sni_extractor.h"
#include "test_packets.h"

#include <gtest/gtest.h>

#include <random>

using namespace DPI;
using namespace testpkt;

namespace {

std::vector<Bytes> seedPackets() {
    return {
        buildPacket(TCP, {"10.0.0.1", "1.1.1.1", 50000, 443}, buildClientHello("www.youtube.com")),
        buildPacket(TCP, {"10.0.0.2", "1.1.1.2", 50001, 80}, buildHttpRequest("example.com")),
        buildPacket(UDP, {"10.0.0.3", "8.8.8.8", 50002, 53}, buildDnsQuery("api.github.com")),
        buildPacket(TCP, {"10.0.0.4", "1.1.1.4", 50003, 443}, {}, 0x02),
    };
}

// Runs every inspection step the engine performs on one packet.
void inspect(const Bytes& bytes) {
    RawPacket raw = toRaw(bytes);
    ParsedPacket parsed;
    if (!PacketParser::parse(raw, parsed) || parsed.payload_length == 0) {
        return;
    }
    const uint8_t* payload = parsed.payload_data;
    const size_t len = parsed.payload_length;
    SNIExtractor::extract(payload, len);
    HTTPHostExtractor::extract(payload, len);
    DNSExtractor::extractQuery(payload, len);
}

}  // namespace

TEST(Robustness, SurvivesRandomlyCorruptedPackets) {
    std::mt19937 rng(12345);  // fixed seed: every run tests the same packets
    const auto seeds = seedPackets();
    constexpr int kPackets = 20000;

    for (int i = 0; i < kPackets; i++) {
        Bytes p = seeds[rng() % seeds.size()];

        // Overwrite 1-8 random bytes
        int flips = 1 + static_cast<int>(rng() % 8);
        for (int f = 0; f < flips; f++) {
            p[rng() % p.size()] = static_cast<uint8_t>(rng());
        }

        // Cut 40% of packets short
        if (rng() % 10 < 4) {
            p.resize(rng() % (p.size() + 1));
        }

        inspect(p);
    }
    SUCCEED() << kPackets << " corrupted packets inspected";
}

TEST(Robustness, SurvivesEveryTruncationOfEveryPacketType) {
    for (const Bytes& packet : seedPackets()) {
        for (size_t len = 0; len <= packet.size(); len++) {
            inspect(Bytes(packet.begin(), packet.begin() + static_cast<long>(len)));
        }
    }
}
