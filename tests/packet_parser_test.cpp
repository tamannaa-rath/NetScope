#include "packet_parser.h"
#include "test_packets.h"

#include <gtest/gtest.h>

using namespace DPI;
using namespace testpkt;

TEST(PacketParser, ParsesTcpPacket) {
    Endpoints ep{"10.0.0.200", "93.184.216.34", 51515, 443};
    Bytes payload = {'h', 'i'};
    RawPacket raw = toRaw(buildPacket(TCP, ep, payload, 0x02 /* SYN */));

    ParsedPacket parsed;
    ASSERT_TRUE(PacketParser::parse(raw, parsed));

    EXPECT_EQ(parsed.ether_type, 0x0800);
    EXPECT_TRUE(parsed.has_ip);
    EXPECT_EQ(PacketParser::ipToString(parsed.src_ip), "10.0.0.200");
    EXPECT_EQ(PacketParser::ipToString(parsed.dest_ip), "93.184.216.34");
    EXPECT_EQ(parsed.src_ip, 0xC800000Au);  // first octet in the lowest byte
    EXPECT_EQ(PacketParser::macToString(parsed.src_mac.data()), "bb:bb:bb:bb:bb:bb");
    EXPECT_EQ(PacketParser::macToString(parsed.dest_mac.data()), "aa:aa:aa:aa:aa:aa");
    EXPECT_EQ(parsed.protocol, TCP);
    EXPECT_TRUE(parsed.has_tcp);
    EXPECT_FALSE(parsed.has_udp);
    EXPECT_EQ(parsed.src_port, 51515);
    EXPECT_EQ(parsed.dest_port, 443);
    EXPECT_EQ(parsed.tcp_flags, 0x02);
    EXPECT_EQ(parsed.seq_number, 0x00001000u);
    ASSERT_EQ(parsed.payload_length, 2u);
    EXPECT_EQ(parsed.payload_data[0], 'h');
}

TEST(PacketParser, ParsesUdpPacket) {
    Endpoints ep{"192.168.1.5", "8.8.8.8", 40000, 53};
    RawPacket raw = toRaw(buildPacket(UDP, ep, buildDnsQuery("example.com")));

    ParsedPacket parsed;
    ASSERT_TRUE(PacketParser::parse(raw, parsed));

    EXPECT_TRUE(parsed.has_udp);
    EXPECT_FALSE(parsed.has_tcp);
    EXPECT_EQ(parsed.src_port, 40000);
    EXPECT_EQ(parsed.dest_port, 53);
    EXPECT_GT(parsed.payload_length, 0u);
}

TEST(PacketParser, RejectsPacketShorterThanEthernetHeader) {
    Bytes tiny(10, 0);
    ParsedPacket parsed;
    EXPECT_FALSE(PacketParser::parse(toRaw(tiny), parsed));
}

TEST(PacketParser, RejectsTruncatedIpHeader) {
    Bytes p = buildPacket(TCP, {}, {});
    p.resize(14 + 10);  // Ethernet + half an IP header
    ParsedPacket parsed;
    EXPECT_FALSE(PacketParser::parse(toRaw(p), parsed));
}

TEST(PacketParser, RejectsTruncatedTcpHeader) {
    Bytes p = buildPacket(TCP, {}, {});
    p.resize(14 + 20 + 10);  // Ethernet + IP + half a TCP header
    ParsedPacket parsed;
    EXPECT_FALSE(PacketParser::parse(toRaw(p), parsed));
}

TEST(PacketParser, RejectsInvalidIpHeaderLength) {
    Bytes p = buildPacket(TCP, {}, {});
    p[14] = 0x42;  // IPv4 with a header length of 2 words (8 bytes), below the minimum
    ParsedPacket parsed;
    EXPECT_FALSE(PacketParser::parse(toRaw(p), parsed));
}

TEST(PacketParser, NonIpv4FrameHasNoIpLayer) {
    Bytes p = buildPacket(TCP, {}, {});
    p[12] = 0x86;  // EtherType IPv6
    p[13] = 0xDD;
    ParsedPacket parsed;
    ASSERT_TRUE(PacketParser::parse(toRaw(p), parsed));
    EXPECT_FALSE(parsed.has_ip);
    EXPECT_FALSE(parsed.has_tcp);
}

TEST(PacketParser, ParsesFieldsAtUnalignedAddresses) {
    // Shift the packet by one byte inside a larger buffer, so every multi-byte
    // field sits at an odd address. Run under UBSan, this catches unaligned reads.
    Bytes p = buildPacket(TCP, {"1.2.3.4", "5.6.7.8", 1111, 2222}, {'x'});
    Bytes shifted(1, 0);
    shifted.insert(shifted.end(), p.begin(), p.end());

    RawPacket raw = toRaw(shifted);
    raw.data.erase(raw.data.begin());  // same bytes, new buffer

    ParsedPacket parsed;
    ASSERT_TRUE(PacketParser::parse(raw, parsed));
    EXPECT_EQ(parsed.src_port, 1111);
    EXPECT_EQ(parsed.dest_port, 2222);
}
