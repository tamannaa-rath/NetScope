#include "connection_tracker.h"

#include <gtest/gtest.h>

using namespace DPI;

namespace {
// A distinct flow for every id
FiveTuple flow(uint32_t id) {
    FiveTuple t{};
    t.src_ip = 0x0000000A | ((id >> 16) << 24);  // 10.0.0.x
    t.dst_ip = 0x01010101;
    t.src_port = static_cast<uint16_t>(id);
    t.dst_port = 443;
    t.protocol = 6;
    return t;
}
}  // namespace

TEST(ConnectionTracker, ReturnsSameConnectionForSameFlow) {
    ConnectionTracker tracker(0);
    Connection* a = tracker.getOrCreateConnection(flow(1000));
    Connection* b = tracker.getOrCreateConnection(flow(1000));
    EXPECT_EQ(a, b);
    EXPECT_EQ(tracker.getActiveCount(), 1u);
    EXPECT_EQ(tracker.getConnection(flow(1000)), a);
    EXPECT_EQ(tracker.getConnection(flow(2000)), nullptr);
}

TEST(ConnectionTracker, EvictsLeastRecentlyUsedWhenFull) {
    ConnectionTracker tracker(0, 3);
    tracker.getOrCreateConnection(flow(1));
    tracker.getOrCreateConnection(flow(2));
    tracker.getOrCreateConnection(flow(3));

    tracker.getOrCreateConnection(flow(1));  // flow 1 is used again; flow 2 is now the oldest
    tracker.getOrCreateConnection(flow(4));  // table full: evicts flow 2

    EXPECT_EQ(tracker.getActiveCount(), 3u);
    EXPECT_NE(tracker.getConnection(flow(1)), nullptr);
    EXPECT_EQ(tracker.getConnection(flow(2)), nullptr);
    EXPECT_NE(tracker.getConnection(flow(3)), nullptr);
    EXPECT_NE(tracker.getConnection(flow(4)), nullptr);
}

TEST(ConnectionTracker, KeepsStateOfConnectionsThatStay) {
    ConnectionTracker tracker(0, 2);
    Connection* kept = tracker.getOrCreateConnection(flow(1));
    tracker.classifyConnection(kept, AppType::YOUTUBE, "www.youtube.com");
    tracker.getOrCreateConnection(flow(2));
    tracker.getOrCreateConnection(flow(1));  // touch flow 1
    tracker.getOrCreateConnection(flow(3));  // evicts flow 2

    Connection* again = tracker.getConnection(flow(1));
    ASSERT_NE(again, nullptr);
    EXPECT_EQ(again->app_type, AppType::YOUTUBE);
    EXPECT_EQ(again->sni, "www.youtube.com");
}

TEST(ConnectionTracker, CleanupRemovesClosedConnectionsAndStaysConsistent) {
    ConnectionTracker tracker(0, 3);
    tracker.getOrCreateConnection(flow(1));
    tracker.getOrCreateConnection(flow(2));
    tracker.closeConnection(flow(1));

    EXPECT_EQ(tracker.cleanupStale(), 1u);
    EXPECT_EQ(tracker.getConnection(flow(1)), nullptr);

    // Eviction must still work correctly after a cleanup
    tracker.getOrCreateConnection(flow(3));
    tracker.getOrCreateConnection(flow(4));
    tracker.getOrCreateConnection(flow(5));  // full: evicts flow 2, the oldest left
    EXPECT_EQ(tracker.getActiveCount(), 3u);
    EXPECT_EQ(tracker.getConnection(flow(2)), nullptr);
    EXPECT_NE(tracker.getConnection(flow(5)), nullptr);
}

TEST(ConnectionTracker, HandlesManyMoreFlowsThanCapacity) {
    ConnectionTracker tracker(0, 1000);
    for (uint32_t i = 0; i < 200000; i++) {
        tracker.getOrCreateConnection(flow(i));
    }
    EXPECT_EQ(tracker.getActiveCount(), 1000u);
    EXPECT_EQ(tracker.getStats().total_connections_seen, 200000u);
}
