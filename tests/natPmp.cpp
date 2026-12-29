/*
 *  Copyright (C) 2004-2026 Savoir-faire Linux Inc.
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
#include <cppunit/TestAssert.h>
#include <cppunit/TestFixture.h>
#include <cppunit/extensions/HelperMacros.h>

#include "upnp/upnp_context.h"
#include "../src/upnp/protocol/natpmp/nat_pmp.h"
#include "test_runner.h"

#include <asio/post.hpp>

#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <thread>

using namespace std::literals::chrono_literals;

static std::atomic_int requestsSent {0};

// Replace libnatpmp with a gateway that never answers.
extern "C" {
int
initnatpmp(natpmp_t* p, int, in_addr_t)
{
    p->s = socket(AF_INET, SOCK_DGRAM, 0);
    p->gateway = htonl(INADDR_LOOPBACK);
    return p->s < 0 ? NATPMP_ERR_SOCKETERROR : 0;
}

int
closenatpmp(natpmp_t* p)
{
    return close(p->s);
}

int
sendpublicaddressrequest(natpmp_t*)
{
    ++requestsSent;
    return 2;
}

int
sendnewportmappingrequest(natpmp_t*, int, uint16_t, uint16_t, uint32_t)
{
    ++requestsSent;
    return 12;
}

int
getnatpmprequesttimeout(natpmp_t*, struct timeval* timeout)
{
    timeout->tv_sec = 20;
    timeout->tv_usec = 0;
    return 0;
}

int
readnatpmpresponseorretry(natpmp_t*, natpmpresp_t*)
{
    return NATPMP_ERR_NOGATEWAYSUPPORT;
}
}

namespace dhtnet {
namespace test {

class NatPmpTest : public CppUnit::TestFixture
{
public:
    static std::string name() { return "nat_pmp"; }
    void setUp() override { requestsSent = 0; }

private:
    void terminate_interrupts_pending_request_test();
    void context_shutdown_interrupts_discovery_test();

    CPPUNIT_TEST_SUITE(NatPmpTest);
    CPPUNIT_TEST(terminate_interrupts_pending_request_test);
    CPPUNIT_TEST(context_shutdown_interrupts_discovery_test);
    CPPUNIT_TEST_SUITE_END();

    static bool waitForRequest()
    {
        for (int i = 0; i < 500 && requestsSent == 0; ++i)
            std::this_thread::sleep_for(10ms);
        return requestsSent > 0;
    }
};

CPPUNIT_TEST_SUITE_NAMED_REGISTRATION(NatPmpTest, NatPmpTest::name());

void
NatPmpTest::terminate_interrupts_pending_request_test()
{
    std::unique_ptr<std::thread> runner;
    auto ctx = upnp::UPnPContext::createIoContext(nullptr, runner, nullptr);
    auto natPmp = std::make_shared<upnp::NatPmp>(ctx, nullptr);
    asio::post(*ctx, [natPmp] { natPmp->searchForIgd(); });
    const bool requested = waitForRequest();

    const auto start = std::chrono::steady_clock::now();
    natPmp->terminate();
    ctx->stop();
    runner->join();
    const auto elapsed = std::chrono::steady_clock::now() - start;

    CPPUNIT_ASSERT(requested);
    CPPUNIT_ASSERT(elapsed < 2s);
}

void
NatPmpTest::context_shutdown_interrupts_discovery_test()
{
    auto context = std::make_shared<upnp::UPnPContext>(nullptr, nullptr);
    int controller;
    // Queued so that it runs after the context's own asynchronous initialization.
    context->dispatch([&] { context->registerController(&controller); });
    const bool requested = waitForRequest();

    const auto start = std::chrono::steady_clock::now();
    context->shutdown();
    const auto elapsed = std::chrono::steady_clock::now() - start;

    CPPUNIT_ASSERT(requested);
    // Must not use up the 5 seconds allowed for flushing pending operations.
    CPPUNIT_ASSERT(elapsed < 4s);
}

} // namespace test
} // namespace dhtnet

JAMI_TEST_RUNNER(dhtnet::test::NatPmpTest::name())
