// NetScope throughput benchmark.
//
// Generates a large synthetic capture (many concurrent TLS connections),
// runs the full engine on it in several thread layouts, and prints the
// median packets per second and gigabits per second for each layout.
//
//   netscope_bench [--flows N] [--packets-per-flow N] [--runs N]
//                  [--layouts 1x1,2x2,...] [--capture FILE]

#include "dpi_engine.h"
#include "test_packets.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace DPI;
using namespace testpkt;

namespace {

struct Options {
    int flows = 150000;
    int packets_per_flow = 5;  // SYN, ClientHello, then data packets
    int runs = 3;
    std::vector<std::pair<int, int>> layouts = {{1, 1}, {1, 2}, {2, 2}, {2, 4}, {4, 4}};
    std::string capture = "netscope_bench_capture.pcap";
};

std::vector<std::pair<int, int>> parseLayouts(const std::string& text) {
    std::vector<std::pair<int, int>> result;
    std::stringstream ss(text);
    std::string item;
    while (std::getline(ss, item, ',')) {
        int lbs = 0, fps = 0;
        if (std::sscanf(item.c_str(), "%dx%d", &lbs, &fps) == 2 && lbs > 0 && fps > 0) {
            result.push_back({lbs, fps});
        }
    }
    return result;
}

Options parseArgs(int argc, char* argv[]) {
    Options o;
    for (int i = 1; i + 1 < argc; i += 2) {
        std::string arg = argv[i];
        std::string value = argv[i + 1];
        if (arg == "--flows") o.flows = std::atoi(value.c_str());
        else if (arg == "--packets-per-flow") o.packets_per_flow = std::max(2, std::atoi(value.c_str()));
        else if (arg == "--runs") o.runs = std::max(1, std::atoi(value.c_str()));
        else if (arg == "--layouts") o.layouts = parseLayouts(value);
        else if (arg == "--capture") o.capture = value;
    }
    return o;
}

// Builds the capture. 512 connections are active at a time and their packets
// are interleaved, like real traffic, so every fast path sees many flows.
uint64_t writeCapture(const Options& o) {
    const char* sites[] = {
        "www.youtube.com", "www.google.com", "www.facebook.com", "www.github.com",
        "www.netflix.com", "open.spotify.com", "www.wikipedia.org", "zoom.us",
        "discord.com", "www.amazon.com", "www.instagram.com", "example.org",
    };
    constexpr int kActive = 512;
    const Bytes data_payload(600, 0x17);  // TLS application-data-sized payload

    std::vector<Bytes> batch;
    std::vector<int> sent(kActive, 0);
    std::vector<int> flow_of_slot(kActive);
    int next_flow = 0;
    for (int s = 0; s < kActive && next_flow < o.flows; s++) flow_of_slot[s] = next_flow++;

    std::FILE* f = std::fopen(o.capture.c_str(), "wb");
    if (!f) {
        std::cerr << "Cannot write " << o.capture << "\n";
        std::exit(1);
    }
    auto w32 = [f](uint32_t v) { std::fwrite(&v, 4, 1, f); };
    auto w16 = [f](uint16_t v) { std::fwrite(&v, 2, 1, f); };
    w32(0xa1b2c3d4); w16(2); w16(4); w32(0); w32(0); w32(65535); w32(1);

    uint64_t packets = 0;
    int active = std::min(kActive, o.flows);
    while (active > 0) {
        active = 0;
        for (int s = 0; s < kActive; s++) {
            if (sent[s] < 0) continue;
            const int flow = flow_of_slot[s];
            if (flow >= o.flows) { sent[s] = -1; continue; }
            active++;

            Endpoints ep;
            ep.src_ip = "10." + std::to_string((flow >> 16) & 0xFF) + "." +
                        std::to_string((flow >> 8) & 0xFF) + "." + std::to_string(flow & 0xFF);
            ep.dst_ip = "151.101." + std::to_string(flow % 200) + ".1";
            ep.src_port = static_cast<uint16_t>(1024 + flow % 60000);
            ep.dst_port = 443;

            Bytes p;
            if (sent[s] == 0) p = buildPacket(TCP, ep, {}, 0x02);
            else if (sent[s] == 1) p = buildPacket(TCP, ep, buildClientHello(sites[flow % 12]));
            else p = buildPacket(TCP, ep, data_payload);

            w32(static_cast<uint32_t>(packets / 1000)); w32(0);
            w32(static_cast<uint32_t>(p.size())); w32(static_cast<uint32_t>(p.size()));
            std::fwrite(p.data(), 1, p.size(), f);
            packets++;

            if (++sent[s] == o.packets_per_flow) {
                sent[s] = 0;
                flow_of_slot[s] = next_flow++;
                if (flow_of_slot[s] >= o.flows) sent[s] = -1;
            }
        }
    }
    std::fclose(f);
    return packets;
}

struct RunStats {
    double seconds;
    uint64_t packets;
    uint64_t bytes;
    uint64_t forwarded;
    uint64_t dropped;
};

RunStats runOnce(const Options& o, int lbs, int fps) {
    DPIEngine::Config config;
    config.num_load_balancers = lbs;
    config.fps_per_lb = fps;

    // The engine prints banners and reports; keep the benchmark output clean.
    std::ostringstream sink;
    std::streambuf* original = std::cout.rdbuf(sink.rdbuf());

    RunStats r{};
    {
        DPIEngine engine(config);
        engine.initialize();
        const std::string out = o.capture + ".out";
        auto start = std::chrono::steady_clock::now();
        engine.processFile(o.capture, out);
        auto end = std::chrono::steady_clock::now();
        r.seconds = std::chrono::duration<double>(end - start).count();
        const auto& s = engine.getStats();
        r.packets = s.total_packets.load();
        r.bytes = s.total_bytes.load();
        r.forwarded = s.forwarded_packets.load();
        r.dropped = s.dropped_packets.load();
        std::remove(out.c_str());
    }

    std::cout.rdbuf(original);
    return r;
}

}  // namespace

int main(int argc, char* argv[]) {
    const Options o = parseArgs(argc, argv);

    std::cout << "NetScope benchmark\n"
              << "  flows: " << o.flows << ", packets per flow: " << o.packets_per_flow
              << ", runs per layout: " << o.runs << "\n"
              << "  hardware threads: " << std::thread::hardware_concurrency() << "\n\n"
              << "Writing capture... " << std::flush;
    const uint64_t packets = writeCapture(o);
    std::cout << packets << " packets\n\n";

    std::cout << "| Layout (LB x FP) | Worker threads | Median time (s) | Packets/s | Gbit/s |\n"
              << "|---|---|---|---|---|\n";

    bool all_ok = true;
    for (auto [lbs, fps] : o.layouts) {
        std::vector<RunStats> runs;
        for (int i = 0; i < o.runs; i++) {
            RunStats r = runOnce(o, lbs, fps);
            if (r.forwarded + r.dropped != r.packets || r.packets != packets) {
                std::cerr << "Packet count mismatch in " << lbs << "x" << fps << " run\n";
                all_ok = false;
            }
            runs.push_back(r);
        }
        std::sort(runs.begin(), runs.end(),
                  [](const RunStats& a, const RunStats& b) { return a.seconds < b.seconds; });
        const RunStats& m = runs[runs.size() / 2];

        std::cout << "| " << lbs << " x " << fps << " | " << lbs * fps << " | "
                  << std::fixed << std::setprecision(2) << m.seconds << " | "
                  << std::setprecision(0) << m.packets / m.seconds << " | "
                  << std::setprecision(2) << m.bytes * 8.0 / m.seconds / 1e9 << " |\n"
                  << std::flush;
    }

    std::remove(o.capture.c_str());
    std::cout << "\n" << (all_ok ? "All runs processed every packet." : "WARNING: some runs lost packets.")
              << "\n";
    return all_ok ? 0 : 1;
}
