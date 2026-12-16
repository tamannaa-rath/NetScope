#include "sni_extractor.h"
#include "types.h"
#include "test_packets.h"

#include <gtest/gtest.h>

using namespace DPI;
using namespace testpkt;

TEST(SNIExtractor, ExtractsHostnameFromClientHello) {
    Bytes hello = buildClientHello("www.youtube.com");
    auto sni = SNIExtractor::extract(hello.data(), hello.size());
    ASSERT_TRUE(sni.has_value());
    EXPECT_EQ(*sni, "www.youtube.com");
}

TEST(SNIExtractor, RecognisesClientHello) {
    Bytes hello = buildClientHello("example.com");
    EXPECT_TRUE(SNIExtractor::isTLSClientHello(hello.data(), hello.size()));
}

TEST(SNIExtractor, IgnoresNonHandshakeRecord) {
    Bytes hello = buildClientHello("example.com");
    hello[0] = 0x17;  // application data, not a handshake
    EXPECT_FALSE(SNIExtractor::extract(hello.data(), hello.size()).has_value());
}

TEST(SNIExtractor, IgnoresServerHello) {
    Bytes hello = buildClientHello("example.com");
    hello[5] = 0x02;  // ServerHello
    EXPECT_FALSE(SNIExtractor::extract(hello.data(), hello.size()).has_value());
}

TEST(SNIExtractor, IgnoresPlainText) {
    Bytes http = buildHttpRequest("example.com");
    EXPECT_FALSE(SNIExtractor::extract(http.data(), http.size()).has_value());
}

TEST(SNIExtractor, EveryTruncationIsHandledSafely) {
    // A ClientHello cut off at any length must never be read past its end.
    // Under AddressSanitizer an out-of-bounds read fails this test.
    Bytes hello = buildClientHello("very-long-subdomain.example.com");
    for (size_t len = 0; len <= hello.size(); len++) {
        Bytes cut(hello.begin(), hello.begin() + static_cast<long>(len));
        auto sni = SNIExtractor::extract(cut.data(), cut.size());
        if (len < hello.size()) {
            EXPECT_FALSE(sni.has_value()) << "truncated to " << len << " bytes";
        } else {
            EXPECT_EQ(sni.value_or(""), "very-long-subdomain.example.com");
        }
    }
}

TEST(HTTPHostExtractor, ExtractsHost) {
    Bytes http = buildHttpRequest("www.github.com");
    auto host = HTTPHostExtractor::extract(http.data(), http.size());
    ASSERT_TRUE(host.has_value());
    EXPECT_EQ(*host, "www.github.com");
}

TEST(HTTPHostExtractor, StripsPort) {
    Bytes http = buildHttpRequest("example.com:8080");
    EXPECT_EQ(HTTPHostExtractor::extract(http.data(), http.size()).value_or(""), "example.com");
}

TEST(HTTPHostExtractor, IgnoresNonHttp) {
    Bytes hello = buildClientHello("example.com");
    EXPECT_FALSE(HTTPHostExtractor::extract(hello.data(), hello.size()).has_value());
}

TEST(DNSExtractor, ExtractsQueryName) {
    Bytes q = buildDnsQuery("api.spotify.com");
    auto name = DNSExtractor::extractQuery(q.data(), q.size());
    ASSERT_TRUE(name.has_value());
    EXPECT_EQ(*name, "api.spotify.com");
}

TEST(DNSExtractor, IgnoresResponses) {
    Bytes q = buildDnsQuery("example.com");
    q[2] |= 0x80;  // QR bit: this is a response
    EXPECT_FALSE(DNSExtractor::extractQuery(q.data(), q.size()).has_value());
}

TEST(AppClassification, MapsKnownDomains) {
    EXPECT_EQ(sniToAppType("www.youtube.com"), AppType::YOUTUBE);
    EXPECT_EQ(sniToAppType("api.github.com"), AppType::GITHUB);
    EXPECT_EQ(sniToAppType("unknown-site.example"), AppType::HTTPS);
}
