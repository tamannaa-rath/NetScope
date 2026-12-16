// Checks that stopping the pipeline never loses packets.
//
// The fast paths are deliberately slowed down, so plenty of packets are still
// waiting in the queues when stop is called. A correct shutdown must still
// deliver every one of them before the threads exit.

#include "fast_path.h"
#include "load_balancer.h"
#include "rule_manager.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <thread>

using namespace DPI;

namespace {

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

class PipelineShutdown : public ::testing::TestWithParam<std::pair<int, int>> {};

}  // namespace

TEST_P(PipelineShutdown, DeliversEveryQueuedPacket) {
    const auto [num_lbs, fps_per_lb] = GetParam();
    constexpr uint32_t total = 20000;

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

    const auto lb_stats = lbs.getAggregatedStats();
    const auto fp_stats = fps.getAggregatedStats();
    EXPECT_EQ(lb_stats.total_received, total);
    EXPECT_EQ(fp_stats.total_processed, total);
    EXPECT_EQ(delivered.load(), total);
    EXPECT_EQ(fp_stats.total_forwarded + fp_stats.total_dropped, total);
}

INSTANTIATE_TEST_SUITE_P(ThreadLayouts, PipelineShutdown,
                         ::testing::Values(std::pair{1, 1}, std::pair{2, 2}),
                         [](const auto& info) {
                             return std::to_string(info.param.first) + "lb_x_" +
                                    std::to_string(info.param.second) + "fp";
                         });
