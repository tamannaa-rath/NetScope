#include "rule_manager.h"

#include <gtest/gtest.h>

#include <cstdio>
#include <fstream>

using namespace DPI;

namespace {
// IP addresses in the engine's internal byte order (first octet in the low byte).
uint32_t ip(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    return a | (b << 8) | (c << 16) | (d << 24);
}
}  // namespace

TEST(RuleManager, AllowsEverythingByDefault) {
    RuleManager rules;
    EXPECT_FALSE(rules.shouldBlock(ip(10, 0, 0, 1), 443, AppType::YOUTUBE, "www.youtube.com"));
}

TEST(RuleManager, BlocksSourceIp) {
    RuleManager rules;
    rules.blockIP("10.0.0.200");  // last octet >= 128 exercises the unsigned shift fix
    EXPECT_TRUE(rules.isIPBlocked(ip(10, 0, 0, 200)));
    EXPECT_FALSE(rules.isIPBlocked(ip(10, 0, 0, 201)));

    auto reason = rules.shouldBlock(ip(10, 0, 0, 200), 443, AppType::HTTPS, "");
    ASSERT_TRUE(reason.has_value());
    EXPECT_EQ(reason->type, RuleManager::BlockReason::IP);

    rules.unblockIP("10.0.0.200");
    EXPECT_FALSE(rules.isIPBlocked(ip(10, 0, 0, 200)));
}

TEST(RuleManager, BlocksApplication) {
    RuleManager rules;
    rules.blockApp(AppType::TIKTOK);
    auto reason = rules.shouldBlock(ip(10, 0, 0, 1), 443, AppType::TIKTOK, "www.tiktok.com");
    ASSERT_TRUE(reason.has_value());
    EXPECT_EQ(reason->type, RuleManager::BlockReason::APP);
    EXPECT_FALSE(rules.shouldBlock(ip(10, 0, 0, 1), 443, AppType::YOUTUBE, "www.youtube.com"));
}

TEST(RuleManager, BlocksExactDomain) {
    RuleManager rules;
    rules.blockDomain("ads.example.com");
    EXPECT_TRUE(rules.isDomainBlocked("ads.example.com"));
    EXPECT_FALSE(rules.isDomainBlocked("example.com"));
}

TEST(RuleManager, WildcardMatchesSubdomainsAndBareDomain) {
    RuleManager rules;
    rules.blockDomain("*.facebook.com");
    EXPECT_TRUE(rules.isDomainBlocked("www.facebook.com"));
    EXPECT_TRUE(rules.isDomainBlocked("static.xx.facebook.com"));
    EXPECT_TRUE(rules.isDomainBlocked("facebook.com"));
    EXPECT_FALSE(rules.isDomainBlocked("notfacebook.com"));
    EXPECT_FALSE(rules.isDomainBlocked("facebook.com.evil.net"));
}

TEST(RuleManager, BlocksDestinationPort) {
    RuleManager rules;
    rules.blockPort(53);
    auto reason = rules.shouldBlock(ip(10, 0, 0, 1), 53, AppType::DNS, "");
    ASSERT_TRUE(reason.has_value());
    EXPECT_EQ(reason->type, RuleManager::BlockReason::PORT);
    EXPECT_FALSE(rules.shouldBlock(ip(10, 0, 0, 1), 443, AppType::HTTPS, ""));
}

TEST(RuleManager, SavesAndLoadsRules) {
    const std::string path = "rule_manager_test_rules.txt";

    RuleManager original;
    original.blockIP("192.168.1.50");
    original.blockApp(AppType::YOUTUBE);
    original.blockDomain("*.tiktok.com");
    original.blockPort(8080);
    ASSERT_TRUE(original.saveRules(path));

    RuleManager loaded;
    ASSERT_TRUE(loaded.loadRules(path));
    EXPECT_TRUE(loaded.isIPBlocked(ip(192, 168, 1, 50)));
    EXPECT_TRUE(loaded.isAppBlocked(AppType::YOUTUBE));
    EXPECT_TRUE(loaded.isDomainBlocked("vm.tiktok.com"));
    EXPECT_TRUE(loaded.isPortBlocked(8080));

    std::remove(path.c_str());
}
