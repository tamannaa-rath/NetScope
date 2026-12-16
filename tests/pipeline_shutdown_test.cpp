// Checks that stopping the pipeline never loses packets.
//
// The workers are deliberately slowed down, so plenty of packets are still
// waiting in the queues when stop is called. A correct shutdown must still
// deliver every one of them before the threads exit.

#include "fast_path.h"
#include "load_balancer.h"
#include "rule_manager.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>

using namespace DPI;

namespace {

int failures = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        std::cout << "  PASS  " << message << "\n";
    } else {
        std::cout << "  FAIL  " << message << "\n";
        failures++;
    }
}

PacketJob makeJob(uint32_t id) {
    PacketJob job;
    job.packet_id = id;
    job.tuple.src_ip = 0x0A000001;            // 10.0.0.1
    job.tuple.dst_ip = 0x0A000002;            // 10.0.0.2
    job.tuple.src_port = 1024 + (id % 5000);  // spread packets across many flows
    job.tuple.dst_port = 443;
    job.tuple.protocol = 17;                  // UDP: no TCP state to track
    job.data.assign(64, 0);
    job.ts_sec = 0;
    job.ts_usec = 0;
    return job;
}

// Sends `total` packets through num_lbs load balancers and fps_per_lb fast
// paths each, with every fast path pausing on each packet, then stops the
// pipeline straight away and counts what came out.
void runPipeline(int num_lbs, int fps_per_lb, uint32_t total) {
    std::cout << "\n" << num_lbs << " load balancer(s) x " << fps_per_lb
              << " fast path(s) each, " << total << " packets\n";

    RuleManager rules;
    std::atomic<uint64_t> delivered{0};

    // Make each fast path take about 50 microseconds per packet. This busy-waits
    // instead of sleeping: on Windows the shortest sleep is about 1-15 ms, which
    // would make the test take minutes.
    auto slow_output = [&delivered](const PacketJob&, PacketAction) {
        auto until = std::chrono::steady_clock::now() + std::chrono::microseconds(50);
        while (std::chrono::steady_clock::now() < until) {
            std::this_thread::yield();
        }
        delivered++;
    };

    FPManager fps(num_lbs * fps_per_lb, &rules, slow_output);
    LBManager lbs(num_lbs, fps_per_lb, fps.getQueuePtrs());

    fps.startAll();
    lbs.startAll();

    for (uint32_t id = 0; id < total; id++) {
        PacketJob job = makeJob(id);
        lbs.getLBForPacket(job.tuple).getInputQueue().push(std::move(job));
    }

    // Stop in pipeline order, exactly as DPIEngine::stop() does.
    lbs.stopAll();
    fps.stopAll();

    auto lb_stats = lbs.getAggregatedStats();
    auto fp_stats = fps.getAggregatedStats();

    check(lb_stats.total_received == total,
          "load balancers received all " + std::to_string(total) +
          " packets (got " + std::to_string(lb_stats.total_received) + ")");
    check(fp_stats.total_processed == total,
          "fast paths processed all " + std::to_string(total) +
          " packets (got " + std::to_string(fp_stats.total_processed) + ")");
    check(delivered.load() == total,
          "every packet reached the output (got " +
          std::to_string(delivered.load()) + ")");
    check(fp_stats.total_forwarded + fp_stats.total_dropped == total,
          "forwarded + dropped equals packets in");
}

}  // namespace

int main() {
    runPipeline(1, 1, 20000);
    runPipeline(2, 2, 20000);

    std::cout << "\n" << (failures == 0 ? "All checks passed" : "Some checks FAILED") << "\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}