/*
 *  Copyright (C) 2026 Savoir-faire Linux Inc.
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
#include <cppunit/extensions/HelperMacros.h>
#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <future>
#include <thread>

#include "ice_transport_factory.h"
#include "test_runner.h"

namespace dhtnet {
namespace test {

using namespace std::chrono_literals;

class IceLocalTest : public CppUnit::TestFixture
{
public:
    static std::string name() { return "IceLocal"; }

    void setUp() override
    {
        IceTransportOptions options;
        options.factory = std::make_shared<IceTransportFactory>();
        options.tcpEnable = true;
        ice = options.factory->createTransport("local ICE");
        ice->initIceInstance(options);
        CPPUNIT_ASSERT(ice->waitForInitialization(3s));
    }

    void tearDown() override { ice.reset(); }

private:
    std::shared_ptr<IceTransport> ice;

    void testCandidateExtensions();
    void testInvalidCandidates();
    void testRejectsEmptyOffer();
    void testStartDuringIdlePoll();
    void testRejectsOversizedOffer();
    void testShutdownDuringIdlePoll();
    void testDelayedNomination();

    CPPUNIT_TEST_SUITE(IceLocalTest);
    CPPUNIT_TEST(testCandidateExtensions);
    CPPUNIT_TEST(testInvalidCandidates);
    CPPUNIT_TEST(testRejectsEmptyOffer);
    CPPUNIT_TEST(testStartDuringIdlePoll);
    CPPUNIT_TEST(testRejectsOversizedOffer);
    CPPUNIT_TEST(testShutdownDuringIdlePoll);
    CPPUNIT_TEST(testDelayedNomination);
    CPPUNIT_TEST_SUITE_END();
};

CPPUNIT_TEST_SUITE_NAMED_REGISTRATION(IceLocalTest, IceLocalTest::name());

void
IceLocalTest::testCandidateExtensions()
{
    auto sdp = ice->parseIceCandidates("user\npassword\n"
                                       "H1 1 TCP 2130706431 127.0.0.1 9 typ host tcptype active\n"
                                       "R1 1 TCP 16777215 192.0.2.1 3600 typ relay raddr 127.0.0.1 rport 3500 "
                                       "tcptype passive generation 0\r\n"
                                       "H2 1 tcp 123 ::1 3456 TYP Host TCPtype SO\n"
                                       "H3 1 udp 42 127.0.0.1 5678 typ host generation 0\n"
                                       "R2 1 UDP 42 192.0.2.2 3600 typ relay raddr host.example rport 3500\n");
    const auto& candidates = sdp.rem_candidates;
    CPPUNIT_ASSERT_EQUAL(size_t(5), candidates.size());
    CPPUNIT_ASSERT_EQUAL(PJ_CAND_TCP_ACTIVE, candidates[0].transport);
    CPPUNIT_ASSERT_EQUAL(PJ_CAND_TCP_PASSIVE, candidates[1].transport);
    CPPUNIT_ASSERT_EQUAL(PJ_ICE_CAND_TYPE_RELAYED, candidates[1].type);
    CPPUNIT_ASSERT_EQUAL(IpAddr("192.0.2.1:3600"), IpAddr(candidates[1].addr));
    CPPUNIT_ASSERT_EQUAL(IpAddr("127.0.0.1:3500"), IpAddr(candidates[1].rel_addr));
    CPPUNIT_ASSERT_EQUAL(PJ_CAND_TCP_SO, candidates[2].transport);
    CPPUNIT_ASSERT_EQUAL(PJ_CAND_UDP, candidates[3].transport);
    CPPUNIT_ASSERT_EQUAL(IpAddr("192.0.2.2:3600"), IpAddr(candidates[4].addr));
    CPPUNIT_ASSERT(not IpAddr(candidates[4].rel_addr));
}

void
IceLocalTest::testInvalidCandidates()
{
    IceCandidate cand {};
    for (const auto* line : {"H1 1 unknown 123 127.0.0.1 9999 typ host",
                             "H1 1 TCP 123 127.0.0.1 9 typ host",
                             "H1 1 TCP 123 127.0.0.1 9 typ host x tcptype",
                             "H1 1 TCP 123 127.0.0.1 9 typ host tcptype invalid",
                             "H1 1 TCP 123 127.0.0.1 9 typ host tcptype active tcptype passive",
                             "H1 1 TCP 123 127.0.0.1 9 typ host tcptype active rport",
                             "H1 1 TCP 123 127.0.0.1 9 typ host rport 65536 tcptype active",
                             "H1 257 TCP 123 127.0.0.1 9 typ host tcptype active",
                             "H1 1 UDP 123 127.0.0.1 65537 typ host",
                             "H1 1 UDP 123x 127.0.0.1 1234 typ host"})
        CPPUNIT_ASSERT_MESSAGE(line, not ice->parseIceAttributeLine(0, line, cand));
}

void
IceLocalTest::testRejectsEmptyOffer()
{
    const SDP offer {"peer", ice->getLocalAttributes().pwd, {"H1 1 unknown 123 127.0.0.1 9999 typ host"}};
    CPPUNIT_ASSERT(not ice->startIce(offer));
}

static SDP
offerWithLateListener(const IceTransport& ice, unsigned count, unsigned port)
{
    SDP sdp {"peer", ice.getLocalAttributes().pwd, {}};
    for (unsigned i = 0; i + 1 < count; ++i) {
        sdp.candidates.emplace_back("H2 1 TCP 122 127.0." + std::to_string(i / 256) + "."
                                    + std::to_string(i % 256) + " 9 typ host tcptype active");
    }
    sdp.candidates.emplace_back("H1 1 TCP 123 127.0.0.1 " + std::to_string(port) + " typ host tcptype passive");
    return sdp;
}

void
IceLocalTest::testStartDuringIdlePoll()
{
    asio::io_context io;
    asio::ip::tcp::acceptor peer(io, {asio::ip::address_v4::loopback(), 0});
    bool connected = false;
    peer.async_accept([&](const std::error_code& ec, asio::ip::tcp::socket) { connected = not ec; });
    const auto sdp = offerWithLateListener(*ice, PJ_ICE_ST_MAX_CAND, peer.local_endpoint().port());

    // Let the ICE thread enter its idle poll. Observe connect, not nomination.
    std::this_thread::sleep_for(40ms);
    CPPUNIT_ASSERT(ice->startIce(sdp));
    io.run_for(350ms);
    CPPUNIT_ASSERT(connected);
}

void
IceLocalTest::testRejectsOversizedOffer()
{
    const auto sdp = offerWithLateListener(*ice, PJ_ICE_MAX_CAND + 1, 12345);
    CPPUNIT_ASSERT(not ice->startIce(sdp));
    CPPUNIT_ASSERT(not ice->isStarted());
}

void
IceLocalTest::testShutdownDuringIdlePoll()
{
    std::this_thread::sleep_for(40ms);
    const auto start = std::chrono::steady_clock::now();
    ice.reset();
    CPPUNIT_ASSERT(std::chrono::steady_clock::now() - start < 350ms);
}

void
IceLocalTest::testDelayedNomination()
{
    std::promise<bool> done;
    auto result = done.get_future();
    IceTransportOptions options;
    options.factory = std::make_shared<IceTransportFactory>();
    options.tcpEnable = true;
    options.master = false;
    options.onNegoDone = [&](bool ok) {
        done.set_value(ok);
    };
    auto controlled = options.factory->createTransport("controlled");
    controlled->initIceInstance(options);
    CPPUNIT_ASSERT(controlled->waitForInitialization(3s));

    const auto offer = [](const IceTransport& transport) {
        auto attrs = transport.getLocalAttributes();
        return SDP {attrs.ufrag, attrs.pwd, transport.getLocalCandidates(1)};
    };
    auto answer = offer(*controlled);
    CPPUNIT_ASSERT(controlled->startIce(offer(*ice)));
    // Simulate delayed SDP delivery after the controlled peer has started checking.
    CPPUNIT_ASSERT(result.wait_for(11500ms) == std::future_status::timeout);
    CPPUNIT_ASSERT(ice->startIce(answer));
    CPPUNIT_ASSERT(result.wait_for(3s) == std::future_status::ready);
    CPPUNIT_ASSERT(result.get());
}

} // namespace test
} // namespace dhtnet

JAMI_TEST_RUNNER(dhtnet::test::IceLocalTest::name())
