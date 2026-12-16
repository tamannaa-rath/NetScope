// End-to-end tests: write a small capture, run the whole multithreaded
// engine on it, and check what comes out.

#include "dpi_engine.h"
#include "test_packets.h"

#include <gtest/gtest.h>

#include <cstdio>

using namespace DPI;
using namespace testpkt;

namespace {

// Three TCP connections with 4 packets each (SYN, ClientHello, 2 data),
// plus one DNS query: 13 packets in total.
std::vector<Bytes> sampleTraffic() {
    std::vector<Bytes> packets;
    const std::pair<std::string, uint16_t> sites[] = {
        {"www.youtube.com", 50001},
        {"www.github.com", 50002},
        {"www.wikipedia.org", 50003},
    };
    for (const auto& [host, port] : sites) {
        Endpoints ep{"192.168.1.10", "151.101.1.1", port, 443};
        packets.push_back(buildPacket(TCP, ep, {}, 0x02));
        packets.push_back(buildPacket(TCP, ep, buildClientHello(host)));
        packets.push_back(buildPacket(TCP, ep, Bytes(100, 0x17)));
        packets.push_back(buildPacket(TCP, ep, Bytes(100, 0x17)));
    }
    packets.push_back(buildPacket(UDP, {"192.168.1.10", "8.8.8.8", 50100, 53},
                                  buildDnsQuery("www.github.com")));
    return packets;
}

struct RunResult {
    uint64_t total;
    uint64_t forwarded;
    uint64_t dropped;
    long written;
};

template <typename Setup>
RunResult runEngine(const std::string& name, int lbs, int fps, Setup setup) {
    const std::string in = name + "_in.pcap";
    const std::string out = name + "_out.pcap";
    writePcap(in, sampleTraffic());

    DPIEngine::Config config;
    config.num_load_balancers = lbs;
    config.fps_per_lb = fps;
    DPIEngine engine(config);
    EXPECT_TRUE(engine.initialize());
    setup(engine);
    EXPECT_TRUE(engine.processFile(in, out));

    const auto& stats = engine.getStats();
    RunResult r{stats.total_packets.load(), stats.forwarded_packets.load(),
                stats.dropped_packets.load(), countPcapPackets(out)};
    std::remove(in.c_str());
    std::remove(out.c_str());
    return r;
}

}  // namespace

TEST(Engine, ForwardsEverythingWithoutRules) {
    auto r = runEngine("engine_norules", 2, 2, [](DPIEngine&) {});
    EXPECT_EQ(r.total, 13u);
    EXPECT_EQ(r.forwarded, 13u);
    EXPECT_EQ(r.dropped, 0u);
    EXPECT_EQ(r.written, 13);
}

TEST(Engine, BlocksAppFromClientHelloOnwards) {
    // The SYN is forwarded before the app is known; the ClientHello and
    // both later packets of the YouTube connection are dropped.
    auto r = runEngine("engine_blockapp", 2, 2, [](DPIEngine& e) { e.blockApp("YouTube"); });
    EXPECT_EQ(r.total, 13u);
    EXPECT_EQ(r.dropped, 3u);
    EXPECT_EQ(r.forwarded, 10u);
    EXPECT_EQ(r.written, 10);
}

TEST(Engine, BlocksWildcardDomain) {
    auto r = runEngine("engine_blockdomain", 1, 1,
                       [](DPIEngine& e) { e.blockDomain("*.wikipedia.org"); });
    EXPECT_EQ(r.dropped, 3u);
    EXPECT_EQ(r.written, 10);
}

TEST(Engine, BlocksSourceIp) {
    // The parser reads IPs as numbers and the rules parse them from text;
    // this checks both use the same byte order. Every packet in the sample
    // comes from 192.168.1.10.
    auto r = runEngine("engine_blockip", 2, 2,
                       [](DPIEngine& e) { e.getRuleManager().blockIP("192.168.1.10"); });
    EXPECT_EQ(r.total, 13u);
    EXPECT_EQ(r.dropped, 13u);
    EXPECT_EQ(r.written, 0);
}

TEST(Engine, CountsAddUpForEveryThreadLayout) {
    for (auto [lbs, fps] : {std::pair{1, 1}, std::pair{1, 4}, std::pair{4, 1}, std::pair{3, 2}}) {
        auto r = runEngine("engine_layout", lbs, fps, [](DPIEngine& e) { e.blockApp("GitHub"); });
        EXPECT_EQ(r.forwarded + r.dropped, r.total) << lbs << "x" << fps;
        EXPECT_EQ(static_cast<uint64_t>(r.written), r.forwarded) << lbs << "x" << fps;
    }
}
