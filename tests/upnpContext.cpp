/*
 *  Copyright (C) 2004-2025 Savoir-faire Linux Inc.
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
#include <cppunit/TestAssert.h>
#include <cppunit/TestFixture.h>
#include <cppunit/extensions/HelperMacros.h>

#include "test_runner.h"
#include "upnp/upnp_context.h"
#include "upnp/protocol/igd.h"
#include "upnp/protocol/upnp_protocol.h"

#include <asio/executor_work_guard.hpp>
#include <asio/io_context.hpp>
#include <asio/post.hpp>

#include <future>

namespace dhtnet {
namespace upnp {

using namespace std::literals::chrono_literals;

struct UPnPContextTestAccess
{
    using ProtocolList = std::map<NatProtocolType, std::shared_ptr<UPnPProtocol>>;
    // Returns the replaced protocols, which must stay alive until the context is shut down.
    static ProtocolList setProtocol(UPnPContext& ctx, const std::shared_ptr<UPnPProtocol>& protocol)
    {
        return std::exchange(ctx.protocolList_, ProtocolList {{protocol->getProtocol(), protocol}});
    }
    static void sync(UPnPContext& ctx) { ctx.startMappingSync(); }
    static bool onProtocolContext(UPnPContext& ctx)
    {
        return ctx.protocolContext(NatProtocolType::PUPNP).get_executor().running_in_this_thread();
    }
    static Mapping openMapping(uint16_t port, const std::shared_ptr<IGD>& igd, PortType type = PortType::TCP)
    {
        Mapping map(type, port, port);
        map.setIgd(igd);
        map.setInternalAddress("192.0.2.2");
        map.setExpiryTime(sys_clock::now() + 2h);
        return Mapping(map);
    }
};

namespace test {

class FakeIgd : public IGD
{
public:
    FakeIgd()
        : IGD(NatProtocolType::PUPNP)
    {
        setLocalIp(IpAddr("192.0.2.1"));
        setPublicIp(IpAddr("198.51.100.1"));
        setValid(true);
    }
    const std::string toString() const override { return "fake"; }
};

// Accepts every request and lets the test decide when (and how) listing requests complete.
// Only used from the state context.
class FakeProtocol : public UPnPProtocol
{
public:
    FakeProtocol()
        : UPnPProtocol(nullptr)
    {}
    NatProtocolType getProtocol() const override { return NatProtocolType::PUPNP; }
    char const* getProtocolName() const override { return "FAKE"; }
    void clearIgds(bool) override {}
    void searchForIgd() override {}
    std::list<std::shared_ptr<IGD>> getIgdList() const override { return {igd}; }
    bool isReady() const override { return igd->isValid(); }
    void requestMappingsList(const std::shared_ptr<IGD>&, const std::string&, MappingsListCallback cb) override
    {
        listRequests.emplace_back(std::move(cb));
    }
    void requestMappingAdd(const Mapping& map) override
    {
        added++;
        if (!deferAdds)
            completeAdd(map);
    }
    void completeAdd(const Mapping& map)
    {
        observer->onMappingAdded(igd, UPnPContextTestAccess::openMapping(map.getExternalPort(), igd, map.getType()));
    }
    void requestMappingRenew(const Mapping&) override {}
    void requestMappingRemove(const Mapping& map) override { removed.emplace_back(map.getMapKey()); }
    void setObserver(UpnpMappingObserver* obs) override { observer = obs; }
    const IpAddr getHostAddress() const override { return IpAddr("192.0.2.2"); }
    void terminate() override
    {
        if (onTerminate)
            onTerminate();
    }

    std::shared_ptr<IGD> igd = std::make_shared<FakeIgd>();
    UpnpMappingObserver* observer {nullptr};
    std::vector<MappingsListCallback> listRequests;
    std::vector<Mapping::key_t> removed;
    std::function<void()> onTerminate;
    int added {0};
    bool deferAdds {false};
};

class UPnPContextTest : public CppUnit::TestFixture
{
public:
    static std::string name() { return "upnpContext"; }
    void setUp();
    void tearDown();

private:
    void testRequestsNotDelayedByListing();
    void testIncompleteListingKeepsOpenMappings();
    void testRemovedMappingIsNotReimported();
    void testTrimKeepsTrackOfInFlightAdd();
    void testReleasedAddFailureAllowsRetry();
    void testStopQueuesCleanupForInFlightAdds();
    void testShutdownDuringListing();

    CPPUNIT_TEST_SUITE(UPnPContextTest);
    CPPUNIT_TEST(testRequestsNotDelayedByListing);
    CPPUNIT_TEST(testIncompleteListingKeepsOpenMappings);
    CPPUNIT_TEST(testRemovedMappingIsNotReimported);
    CPPUNIT_TEST(testTrimKeepsTrackOfInFlightAdd);
    CPPUNIT_TEST(testReleasedAddFailureAllowsRetry);
    CPPUNIT_TEST(testStopQueuesCleanupForInFlightAdds);
    CPPUNIT_TEST(testShutdownDuringListing);
    CPPUNIT_TEST_SUITE_END();

    // Run f on the state context, which also waits for everything posted before.
    template<typename F>
    void run(F&& f)
    {
        auto task = std::make_shared<std::packaged_task<void()>>(std::forward<F>(f));
        auto result = task->get_future();
        asio::post(*ioContext, [task] { (*task)(); });
        CPPUNIT_ASSERT(result.wait_for(5s) == std::future_status::ready);
        result.get();
    }

    void discoverIgd()
    {
        run([&] { protocol->observer->onIgdUpdated(protocol->igd, UpnpIgdEvent::ADDED); });
    }

    void completeListing(std::vector<uint16_t> ports, bool complete)
    {
        run([&] {
            CPPUNIT_ASSERT(!protocol->listRequests.empty());
            UPnPProtocol::MappingsList list;
            list.complete = complete;
            for (auto port : ports) {
                auto map = UPnPContextTestAccess::openMapping(port, protocol->igd);
                list.mappings.emplace(map.getMapKey(), map);
            }
            auto cb = std::move(protocol->listRequests.back());
            protocol->listRequests.pop_back();
            cb(std::move(list));
        });
        run([] {});
    }

    Mapping::sharedPtr_t reserve(uint16_t port, bool autoUpdate = false)
    {
        Mapping::sharedPtr_t map;
        run([&] {
            Mapping requested(PortType::TCP, port, port);
            requested.enableAutoUpdate(autoUpdate);
            map = context->reserveMapping(requested);
        });
        return map;
    }

    std::shared_ptr<asio::io_context> ioContext;
    std::thread ioThread;
    std::shared_ptr<UPnPContext> context;
    std::shared_ptr<FakeProtocol> protocol;
    UPnPContextTestAccess::ProtocolList replacedProtocols;
};

CPPUNIT_TEST_SUITE_NAMED_REGISTRATION(UPnPContextTest, UPnPContextTest::name());

void
UPnPContextTest::setUp()
{
    ioContext = std::make_shared<asio::io_context>();
    ioThread = std::thread([ctx = ioContext] {
        auto work = asio::make_work_guard(*ctx);
        ctx->run();
    });
    context = std::make_shared<UPnPContext>(ioContext, nullptr);
    protocol = std::make_shared<FakeProtocol>();
    protocol->setObserver(context.get());
    run([&] {
        replacedProtocols = UPnPContextTestAccess::setProtocol(*context, protocol);
        context->setAvailableMappingsLimits(PortType::TCP, 0, 8);
        context->setAvailableMappingsLimits(PortType::UDP, 0, 0);
        context->registerController(this);
    });
}

void
UPnPContextTest::tearDown()
{
    context->shutdown();
    context.reset();
    replacedProtocols.clear();
    ioContext->stop();
    ioThread.join();
}

void
UPnPContextTest::testRequestsNotDelayedByListing()
{
    context->setAvailableMappingsLimits(PortType::TCP, 2, 8);
    auto pending = reserve(10001);
    CPPUNIT_ASSERT(pending->getState() == MappingState::PENDING);

    discoverIgd();
    // The listing hasn't completed, but explicit requests are processed.
    CPPUNIT_ASSERT(pending->getState() == MappingState::OPEN);
    CPPUNIT_ASSERT(reserve(10002)->getState() == MappingState::OPEN);
    CPPUNIT_ASSERT_EQUAL(2, protocol->added);

    // The spare mappings come from the IGD's list instead of being provisioned.
    completeListing({10001, 10002, 10003, 10004}, true);
    CPPUNIT_ASSERT_EQUAL(2, protocol->added);
    CPPUNIT_ASSERT(reserve(10003)->getState() == MappingState::OPEN);
    // Only one spare mapping is left, so another one is provisioned.
    CPPUNIT_ASSERT_EQUAL(3, protocol->added);
}

void
UPnPContextTest::testIncompleteListingKeepsOpenMappings()
{
    discoverIgd();
    completeListing({}, true);
    auto map = reserve(10001);
    CPPUNIT_ASSERT(map->getState() == MappingState::OPEN);

    run([&] { UPnPContextTestAccess::sync(*context); });
    completeListing({}, false);
    CPPUNIT_ASSERT(map->getState() == MappingState::OPEN);

    // A mapping opened after the listing started may be missing from it.
    run([&] { UPnPContextTestAccess::sync(*context); });
    auto recent = reserve(10002);
    completeListing({}, true);
    CPPUNIT_ASSERT(map->getState() == MappingState::FAILED);
    CPPUNIT_ASSERT(recent->getState() == MappingState::OPEN);
}

void
UPnPContextTest::testRemovedMappingIsNotReimported()
{
    discoverIgd();
    completeListing({10001}, true);

    run([&] { UPnPContextTestAccess::sync(*context); });
    context->setAvailableMappingsLimits(PortType::TCP, 0, 0);
    auto other = reserve(10002);
    CPPUNIT_ASSERT_EQUAL(size_t(1), protocol->removed.size());
    context->setAvailableMappingsLimits(PortType::TCP, 0, 8);

    completeListing({10001}, true);
    CPPUNIT_ASSERT_EQUAL(size_t(1), protocol->removed.size());
    CPPUNIT_ASSERT_EQUAL(1, protocol->added);
    reserve(10001);
    CPPUNIT_ASSERT_EQUAL(2, protocol->added);
}

void
UPnPContextTest::testTrimKeepsTrackOfInFlightAdd()
{
    discoverIgd();
    completeListing({}, true);
    auto open = reserve(10001);
    run([&] { protocol->deferAdds = true; });
    auto inFlight = reserve(10002);
    CPPUNIT_ASSERT(open && inFlight);

    run([&] {
        context->releaseMapping(*inFlight);
        context->setAvailableMappingsLimits(PortType::TCP, 0, 0);
        context->releaseMapping(*open);
        CPPUNIT_ASSERT_EQUAL(size_t(1), protocol->removed.size());
        CPPUNIT_ASSERT_EQUAL(open->getMapKey(), protocol->removed.front());

        protocol->completeAdd(*inFlight);
        CPPUNIT_ASSERT_EQUAL(size_t(2), protocol->removed.size());
        CPPUNIT_ASSERT_EQUAL(inFlight->getMapKey(), protocol->removed.back());
    });
}

void
UPnPContextTest::testReleasedAddFailureAllowsRetry()
{
    discoverIgd();
    completeListing({}, true);
    run([&] { protocol->deferAdds = true; });
    auto mapping = reserve(10001);
    CPPUNIT_ASSERT(mapping);

    run([&] {
        context->releaseMapping(*mapping);
        protocol->observer->onMappingRequestFailed(*mapping);
        CPPUNIT_ASSERT(mapping->getState() == MappingState::FAILED);
        CPPUNIT_ASSERT(protocol->removed.empty());
        protocol->deferAdds = false;
    });
    auto retry = reserve(10001);
    CPPUNIT_ASSERT(retry && retry->getState() == MappingState::OPEN);
    CPPUNIT_ASSERT_EQUAL(2, protocol->added);
}

void
UPnPContextTest::testStopQueuesCleanupForInFlightAdds()
{
    discoverIgd();
    completeListing({}, true);
    run([&] { protocol->deferAdds = true; });
    auto mapping = reserve(10001, true);
    CPPUNIT_ASSERT(mapping && mapping->getState() == MappingState::IN_PROGRESS);

    run([&] {
        context->unregisterController(this);
        CPPUNIT_ASSERT_EQUAL(size_t(1), protocol->removed.size());
        CPPUNIT_ASSERT_EQUAL(mapping->getMapKey(), protocol->removed.front());
        protocol->completeAdd(*mapping);
        CPPUNIT_ASSERT(mapping->getState() == MappingState::PENDING);
    });
}

void
UPnPContextTest::testShutdownDuringListing()
{
    discoverIgd();
    bool terminatedOnProtocol = false;
    protocol->onTerminate = [&] {
        terminatedOnProtocol = UPnPContextTestAccess::onProtocolContext(*context);
    };
    auto start = std::chrono::steady_clock::now();
    context->shutdown();
    CPPUNIT_ASSERT(std::chrono::steady_clock::now() - start < 5s);
    CPPUNIT_ASSERT(terminatedOnProtocol);
    context.reset();
    // The result arrives after the context was destroyed and must be ignored.
    completeListing({10001}, true);
    context = std::make_shared<UPnPContext>(ioContext, nullptr);
}

} // namespace test
} // namespace upnp
} // namespace dhtnet

JAMI_TEST_RUNNER(dhtnet::upnp::test::UPnPContextTest::name())
