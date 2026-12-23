/*
 * Copyright (C) 2026 Savoir-faire Linux Inc.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include "ice_transport.h"
#include "ice_transport_factory.h"
#include "test_runner.h"

#include <cppunit/extensions/HelperMacros.h>

extern "C" {
#include <pjlib.h>
}

#include <chrono>
#include <future>
#include <vector>

namespace dhtnet::test {

class IceSendTest : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(IceSendTest);
    CPPUNIT_TEST(testTcpSend);
    CPPUNIT_TEST(testUnpredictableCredentials);
    CPPUNIT_TEST_SUITE_END();

    void testTcpSend();
    void testUnpredictableCredentials();
};

CPPUNIT_TEST_SUITE_NAMED_REGISTRATION(IceSendTest, "IceSend");

void
IceSendTest::testTcpSend()
{
    using namespace std::chrono_literals;

    std::promise<bool> senderReady, receiverReady;
    std::promise<std::vector<unsigned char>> received;
    auto senderResult = senderReady.get_future();
    auto receiverResult = receiverReady.get_future();
    auto receivedResult = received.get_future();

    IceTransportOptions options;
    options.factory = std::make_shared<IceTransportFactory>();
    options.tcpEnable = true;
    options.onNegoDone = [&](bool ok) {
        senderReady.set_value(ok);
    };
    auto sender = options.factory->createTransport("sender");
    sender->initIceInstance(options);

    options.master = false;
    options.onNegoDone = [&](bool ok) {
        receiverReady.set_value(ok);
    };
    auto receiver = options.factory->createTransport("receiver");
    receiver->initIceInstance(options);

    CPPUNIT_ASSERT(sender->waitForInitialization(10s));
    CPPUNIT_ASSERT(receiver->waitForInitialization(10s));
    const auto getSdp = [](const IceTransport& ice) {
        const auto attributes = ice.getLocalAttributes();
        return SDP {attributes.ufrag, attributes.pwd, ice.getLocalCandidates(1)};
    };
    CPPUNIT_ASSERT(receiver->startIce(getSdp(*sender)));
    CPPUNIT_ASSERT(sender->startIce(getSdp(*receiver)));
    CPPUNIT_ASSERT(senderResult.wait_for(10s) == std::future_status::ready && senderResult.get());
    CPPUNIT_ASSERT(receiverResult.wait_for(10s) == std::future_status::ready && receiverResult.get());

    receiver->setOnRecv(1, [&](unsigned char* buf, size_t len) {
        received.set_value(std::vector<unsigned char>(buf, buf + len));
        return len;
    });

    const std::vector<unsigned char> payload {'i', 'c', 'e'};
    CPPUNIT_ASSERT_EQUAL(static_cast<ssize_t>(payload.size()), sender->send(1, payload.data(), payload.size()));
    CPPUNIT_ASSERT(receivedResult.wait_for(10s) == std::future_status::ready);
    CPPUNIT_ASSERT(payload == receivedResult.get());

    receiver->setOnRecv(1, {});
    CPPUNIT_ASSERT_EQUAL(ssize_t {0}, sender->send(1, payload.data(), 0));
}

void
IceSendTest::testUnpredictableCredentials()
{
    using namespace std::chrono_literals;

    IceTransportOptions options;
    options.factory = std::make_shared<IceTransportFactory>();
    const auto getCredentials = [&] {
        // The PJSIP generator is never seeded by DHTNet, so processes share its sequence.
        pj_srand(1);
        auto ice = options.factory->createTransport("credentials");
        ice->initIceInstance(options);
        CPPUNIT_ASSERT(ice->waitForInitialization(10s));
        return ice->getLocalAttributes();
    };
    const auto first = getCredentials();
    const auto second = getCredentials();
    CPPUNIT_ASSERT(first.ufrag != second.ufrag);
    CPPUNIT_ASSERT(first.pwd != second.pwd);

    // RFC 8445 section 5.3: at least 24 bits of randomness for the fragment and 128 for the password.
    CPPUNIT_ASSERT(first.ufrag.size() * 4 >= 24);
    CPPUNIT_ASSERT(first.pwd.size() * 4 >= 128);
}

} // namespace dhtnet::test

JAMI_TEST_RUNNER("IceSend")
