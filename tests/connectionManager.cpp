/*
 *  Copyright (C) 2004-2025 Savoir-faire Linux Inc.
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

#include "connectionmanager.h"
#include "multiplexed_socket.h"
#include "test_runner.h"
#include "certstore.h"

#include <opendht/log.h>
#include <opendht/thread_pool.h>
#include <asio/error.hpp>
#include <asio/executor_work_guard.hpp>
#include <asio/io_context.hpp>
#include <fmt/compile.h>

#include <cppunit/TestAssert.h>
#include <cppunit/TestFixture.h>
#include <cppunit/extensions/HelperMacros.h>

#include <array>
#include <algorithm>
#include <condition_variable>
#include <filesystem>
#include <future>
#include <iostream>

using namespace std::literals::chrono_literals;

namespace dhtnet {
namespace test {

namespace {

struct FakePeerConnectionRequest
{
    dht::Value::Id id = dht::Value::INVALID_ID;
    std::string ice_msg {};
    bool isAnswer {false};
    std::string connType {};
    MSGPACK_DEFINE_MAP(id, ice_msg, isAnswer, connType)
};

} // namespace

struct ConnectionHandler
{
    dht::crypto::Identity id;
    std::shared_ptr<Logger> logger;
    std::shared_ptr<tls::CertificateStore> certStore;
    std::shared_ptr<dht::DhtRunner> dht;
    std::shared_ptr<ConnectionManager> connectionManager;
    std::shared_ptr<asio::io_context> ioContext;
    std::shared_ptr<std::thread> ioContextRunner;
};

class ConnectionManagerTest : public CppUnit::TestFixture
{
public:
    ConnectionManagerTest()
    {
        pj_log_set_level(0);
        pj_log_set_log_func([](int level, const char* data, int /*len*/) {});
        // logger->debug("Using PJSIP version {} for {}", pj_get_version(), PJ_OS_NAME);
        // logger->debug("Using GnuTLS version {}", gnutls_check_version(nullptr));
        // logger->debug("Using OpenDHT version {}", dht::version());
        testDir_ = std::filesystem::current_path() / "tmp_tests_connectionManager";
    }
    ~ConnectionManagerTest() {}
    static std::string name() { return "ConnectionManager"; }
    void setUp();
    void tearDown();

    std::shared_ptr<dht::DhtRunner> bootstrap_node;
    dht::crypto::Identity org1Id, org2Id;
    dht::crypto::Identity aliceId, bobId;
    dht::crypto::Identity aliceDevice1Id, bobDevice1Id;

    std::unique_ptr<ConnectionHandler> alice;
    std::unique_ptr<ConnectionHandler> bob;

    std::mutex mtx;
    std::shared_ptr<asio::io_context> ioContext;
    std::shared_ptr<std::thread> ioContextRunner;
    std::shared_ptr<Logger> logger = dht::log::getStdLogger();
    std::shared_ptr<IceTransportFactory> factory;

private:
    std::unique_ptr<ConnectionHandler> setupHandler(const dht::crypto::Identity& id,
                                                    const std::string& bootstrap = "bootstrap.sfl.io",
                                                    LegacyMode legacyMode = LegacyMode::Enabled);
    std::filesystem::path testDir_;

    void testConnectDevice();
    std::future<std::shared_ptr<ChannelSocket>> requestChannel(const std::string& name,
                                                               const ConnectDeviceOptions& options);
    std::vector<dht::Value> peerValues(const ConnectionHandler& peer);
    void checkConnectionPushPriority(const std::string& type, unsigned expected);
    void testMaintenancePushPriority();
    void testDefaultPushPriority();
    void testUntypedPushPriority();
    void checkUrgentConnectionDuringMaintenance(bool unique);
    void testUrgentConnectionDuringMaintenance();
    void testUrgentUniqueChannelDuringMaintenance();
    void testUrgentUniqueChannelAlreadySent();
    void testUrgentRetryAfterSocketFailure();
    void testConnectDeviceFromId();
    void testConnectDeviceLegacy();
    void testAcceptConnection();
    void testManyChannels();
    void testMassiveChannelShutdownSend();
    void testMultipleChannels();
    void testMultipleChannelsOneDeclined();
    void testMultipleChannelsSameName();
    void testDeclineConnection();
    void testSendReceiveData();
    void testAcceptsICERequest();
    void testDeclineICERequest();
    void testChannelRcvShutdown();
    void testWaitForDataReportsShutdown();
    void testChannelSenderShutdown();
    void testMultiChannelShutdown();
    void testCloseConnectionWith();
    void testShutdownCallbacks();
    void testFloodSocket();
    void testDestroyWhileConnecting();
    void testDestroyWhileSending();
    void testIsConnecting();
    void testIsConnected();
    void testCanSendBeacon();
    void testCannotSendBeacon();
    void testConnectivityChangeTriggerBeacon();
    void testOnNoBeaconTriggersShutdown();
    void testShutdownWhileNegotiating();
    void testShutdownDestroyingManager();
    void testIgnoreUnexpectedPeerResponseWithoutWait();
    void testGetChannelList();
    void testChannelTimeout();
    void testChannelRequestWriteError();
    void testChannelRequestShortWrite();
    void testChannelRequestLocalWriteError();
    void testNewDeviceConnectionCallback();
    void testNewDeviceConnectionCallbackOnlyOnce();
    void testConnectDeviceWithOptions();
    void testChannelReadyCallbackNotUnderLock();
    void testWriteFailureInsideRecvCallback();
    void testAddChannelFromShutdownCallback();
    void testSetOnRecvFromShutdownCallback();
    void testTransportFailureIsNotEof();
    void testUniqueNameReturnsSameChannel();
    void testIgnoreConnectedSocketsCreatesNewSocket();
    void testIgnoreConnectedSocketsBypassesPendingSocket();
    void testPublishedAddressReset();
    void testUniqueNameDifferentFromNormal();
    void testUniqueNameManyCallsSameChannel();
    void testUniqueNameBothSides();
    void testUniqueNameDistinctNames();
    void testUniqueNameMixedWithNormal();
    void testUniqueNameAfterChannelShutdown();

    struct ConnectedSockets
    {
        std::condition_variable cv;
        std::shared_ptr<ChannelSocket> localChannel;
        std::shared_ptr<ChannelSocket> remoteChannel;
        std::shared_ptr<MultiplexedSocket> localSocket;
        std::shared_ptr<MultiplexedSocket> remoteSocket;
    };
    std::shared_ptr<ConnectedSockets> connectMultiplexedSockets(const std::string& name);
    void verifyChannelRequestTransportFailure(const std::string& requestName,
                                              MultiplexedSocket::EndpointWriteCb writeCb);

    CPPUNIT_TEST_SUITE(ConnectionManagerTest);
    CPPUNIT_TEST(testDeclineICERequest);
    CPPUNIT_TEST(testConnectDevice);
    CPPUNIT_TEST(testMaintenancePushPriority);
    CPPUNIT_TEST(testDefaultPushPriority);
    CPPUNIT_TEST(testUntypedPushPriority);
    CPPUNIT_TEST(testUrgentConnectionDuringMaintenance);
    CPPUNIT_TEST(testUrgentUniqueChannelDuringMaintenance);
    CPPUNIT_TEST(testUrgentUniqueChannelAlreadySent);
    CPPUNIT_TEST(testUrgentRetryAfterSocketFailure);
    CPPUNIT_TEST(testConnectDeviceFromId);
    CPPUNIT_TEST(testConnectDeviceLegacy);
    CPPUNIT_TEST(testIsConnecting);
    CPPUNIT_TEST(testIsConnected);
    CPPUNIT_TEST(testAcceptConnection);
    CPPUNIT_TEST(testDeclineConnection);
    CPPUNIT_TEST(testManyChannels);
    CPPUNIT_TEST(testMassiveChannelShutdownSend);
    CPPUNIT_TEST(testMultipleChannels);
    CPPUNIT_TEST(testMultipleChannelsOneDeclined);
    CPPUNIT_TEST(testMultipleChannelsSameName);
    CPPUNIT_TEST(testSendReceiveData);
    CPPUNIT_TEST(testAcceptsICERequest);
    CPPUNIT_TEST(testChannelRcvShutdown);
    CPPUNIT_TEST(testWaitForDataReportsShutdown);
    CPPUNIT_TEST(testChannelSenderShutdown);
    CPPUNIT_TEST(testMultiChannelShutdown);
    CPPUNIT_TEST(testCloseConnectionWith);
    CPPUNIT_TEST(testShutdownCallbacks);
    CPPUNIT_TEST(testFloodSocket);
    CPPUNIT_TEST(testDestroyWhileConnecting);
    CPPUNIT_TEST(testDestroyWhileSending);
    CPPUNIT_TEST(testCanSendBeacon);
    CPPUNIT_TEST(testCannotSendBeacon);
    CPPUNIT_TEST(testConnectivityChangeTriggerBeacon);
    CPPUNIT_TEST(testOnNoBeaconTriggersShutdown);
    CPPUNIT_TEST(testShutdownWhileNegotiating);
    CPPUNIT_TEST(testShutdownDestroyingManager);
    CPPUNIT_TEST(testIgnoreUnexpectedPeerResponseWithoutWait);
    CPPUNIT_TEST(testGetChannelList);
    CPPUNIT_TEST(testChannelTimeout);
    CPPUNIT_TEST(testChannelRequestWriteError);
    CPPUNIT_TEST(testChannelRequestShortWrite);
    CPPUNIT_TEST(testChannelRequestLocalWriteError);
    CPPUNIT_TEST(testNewDeviceConnectionCallback);
    CPPUNIT_TEST(testNewDeviceConnectionCallbackOnlyOnce);
    CPPUNIT_TEST(testConnectDeviceWithOptions);
    CPPUNIT_TEST(testChannelReadyCallbackNotUnderLock);
    CPPUNIT_TEST(testWriteFailureInsideRecvCallback);
    CPPUNIT_TEST(testAddChannelFromShutdownCallback);
    CPPUNIT_TEST(testSetOnRecvFromShutdownCallback);
    CPPUNIT_TEST(testTransportFailureIsNotEof);
    CPPUNIT_TEST(testUniqueNameReturnsSameChannel);
    CPPUNIT_TEST(testIgnoreConnectedSocketsCreatesNewSocket);
    CPPUNIT_TEST(testIgnoreConnectedSocketsBypassesPendingSocket);
    CPPUNIT_TEST(testPublishedAddressReset);
    CPPUNIT_TEST(testUniqueNameDifferentFromNormal);
    CPPUNIT_TEST(testUniqueNameManyCallsSameChannel);
    CPPUNIT_TEST(testUniqueNameBothSides);
    CPPUNIT_TEST(testUniqueNameDistinctNames);
    CPPUNIT_TEST(testUniqueNameMixedWithNormal);
    CPPUNIT_TEST(testUniqueNameAfterChannelShutdown);
    CPPUNIT_TEST_SUITE_END();
};

CPPUNIT_TEST_SUITE_NAMED_REGISTRATION(ConnectionManagerTest, ConnectionManagerTest::name());

std::unique_ptr<ConnectionHandler>
ConnectionManagerTest::setupHandler(const dht::crypto::Identity& id,
                                    const std::string& bootstrap,
                                    dhtnet::LegacyMode legacyMode)
{
    auto h = std::make_unique<ConnectionHandler>();
    h->id = id;
    h->logger = {}; // logger;
    h->certStore = std::make_shared<tls::CertificateStore>(testDir_ / id.second->getName(), nullptr /*h->logger*/);
    h->ioContext = ioContext;
    h->ioContextRunner = ioContextRunner;

    dht::DhtRunner::Config dhtConfig;
    dhtConfig.dht_config.id = h->id;
    dhtConfig.threaded = true;

    dht::DhtRunner::Context dhtContext;
    dhtContext.certificateStore = [c = h->certStore](const dht::PkId& pk_id) {
        std::vector<std::shared_ptr<dht::crypto::Certificate>> ret;
        if (auto cert = c->getCertificate(pk_id.toString()))
            ret.emplace_back(std::move(cert));
        return ret;
    };
    dhtContext.logger = h->logger;

    h->dht = std::make_shared<dht::DhtRunner>();
    h->dht->run(dhtConfig, std::move(dhtContext));
    h->dht->bootstrap(bootstrap);

    auto config = std::make_shared<ConnectionManager::Config>();
    config->dht = h->dht;
    config->id = h->id;
    config->ioContext = h->ioContext;
    config->factory = factory;
    config->logger = nullptr; // logger;
    config->certStore = h->certStore;
    config->cachePath = testDir_ / id.second->getName() / "temp";
    config->legacyMode = legacyMode;

    h->connectionManager = std::make_shared<ConnectionManager>(config);
    h->connectionManager->onICERequest([](const DeviceId&) { return true; });
    h->connectionManager->dhtStarted();

    return h;
}

void
ConnectionManagerTest::setUp()
{
    if (not org1Id.first) {
        org1Id = dht::crypto::generateIdentity("org1");
        org2Id = dht::crypto::generateIdentity("org2");
        aliceId = dht::crypto::generateIdentity("alice", org1Id, 2048, true);
        bobId = dht::crypto::generateIdentity("bob", org2Id, 2048, true);
        aliceDevice1Id = dht::crypto::generateIdentity("aliceDevice1", aliceId);
        bobDevice1Id = dht::crypto::generateIdentity("bobDevice1", bobId);
    }

    ioContext = std::make_shared<asio::io_context>();
    ioContextRunner = std::make_shared<std::thread>([context = ioContext]() {
        try {
            auto work = asio::make_work_guard(*context);
            context->run();
        } catch (const std::exception& ex) {
            fmt::print("Exception in ioContextRunner: {}\n", ex.what());
        }
    });
    bootstrap_node = std::make_shared<dht::DhtRunner>();
    bootstrap_node->run(0);
    const auto bootstrap = fmt::format("127.0.0.1:{}", bootstrap_node->getBoundPort(AF_INET));

    factory = std::make_unique<IceTransportFactory>(/*logger*/);
    alice = setupHandler(aliceDevice1Id, bootstrap);
    bob = setupHandler(bobDevice1Id, bootstrap);
}

void
ConnectionManagerTest::tearDown()
{
    if (alice && alice->connectionManager) {
        alice->connectionManager.reset();
    }
    if (bob && bob->connectionManager) {
        bob->connectionManager.reset();
    }
    // wait_for_removal_of({aliceId, bobId});
    //  Stop the io_context and join the ioContextRunner thread
    ioContext->stop();
    if (ioContextRunner && ioContextRunner->joinable()) {
        ioContextRunner->join();
    }
    ioContext.reset();

    bootstrap_node.reset();
    alice.reset();
    bob.reset();
    factory.reset();
    std::filesystem::remove_all(testDir_);
}
void
ConnectionManagerTest::testConnectDevice()
{
    std::condition_variable bobConVar;
    bool isBobRecvChanlReq = false;
    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            std::lock_guard lock {mtx};
            isBobRecvChanlReq = name == "dummyName";
            bobConVar.notify_one();
            return true;
        });

    std::condition_variable alicConVar;
    bool isAlicConnected = false;
    alice->connectionManager->connectDevice(bob->id.second,
                                            "dummyName",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    isAlicConnected = true;
                                                }
                                                alicConVar.notify_one();
                                            });

    std::unique_lock lock {mtx};
    CPPUNIT_ASSERT(bobConVar.wait_for(lock, 30s, [&] { return isBobRecvChanlReq; }));
    CPPUNIT_ASSERT(alicConVar.wait_for(lock, 30s, [&] { return isAlicConnected; }));
}

std::future<std::shared_ptr<ChannelSocket>>
ConnectionManagerTest::requestChannel(const std::string& name, const ConnectDeviceOptions& options)
{
    auto connected = std::make_shared<std::promise<std::shared_ptr<ChannelSocket>>>();
    alice->connectionManager->connectDevice(
        bob->id.second,
        name,
        [connected](auto socket, const auto&) { connected->set_value(std::move(socket)); },
        options);
    return connected->get_future();
}

std::vector<dht::Value>
ConnectionManagerTest::peerValues(const ConnectionHandler& peer)
{
    // Push metadata is on the encrypted envelope, not on the decrypted value.
    const auto peerKey = dht::InfoHash::get("peer:" + peer.id.first->getPublicKey().getId().toString());
    std::vector<dht::Value> values;
    for (const auto& [key, data] : bootstrap_node->exportValues()) {
        if (key != peerKey)
            continue;
        auto packed = msgpack::unpack(reinterpret_cast<const char*>(data.data()), data.size());
        for (const auto& record : packed.get().as<std::vector<std::vector<msgpack::object>>>())
            values.emplace_back(record.at(1));
    }
    return values;
}

void
ConnectionManagerTest::checkConnectionPushPriority(const std::string& type, unsigned expected)
{
    bob->connectionManager->onChannelRequest([](const auto&, const auto&) { return true; });
    auto result = requestChannel("background", {.connType = type});
    CPPUNIT_ASSERT(result.wait_for(20s) == std::future_status::ready);
    CPPUNIT_ASSERT(result.get());
    const auto requests = peerValues(*bob);
    const auto replies = peerValues(*alice);
    CPPUNIT_ASSERT_EQUAL(size_t(1), requests.size());
    CPPUNIT_ASSERT_EQUAL(size_t(1), replies.size());
    CPPUNIT_ASSERT_EQUAL(expected, requests.front().priority);
    CPPUNIT_ASSERT_EQUAL(expected, replies.front().priority);
    CPPUNIT_ASSERT_EQUAL(type, requests.front().pushType);
    CPPUNIT_ASSERT(replies.front().pushType.empty());
}

void
ConnectionManagerTest::testMaintenancePushPriority()
{
    alice->connectionManager->getConfig()->maintenanceConnectionTypes.insert("maintenance");
    bob->connectionManager->getConfig()->maintenanceConnectionTypes.insert("maintenance");
    checkConnectionPushPriority("maintenance", 1);
}

void
ConnectionManagerTest::testDefaultPushPriority()
{
    checkConnectionPushPriority("maintenance", 0);
}

void
ConnectionManagerTest::testUntypedPushPriority()
{
    alice->connectionManager->getConfig()->maintenanceConnectionTypes.insert("");
    bob->connectionManager->getConfig()->maintenanceConnectionTypes.insert("");
    checkConnectionPushPriority("", 0);
}

void
ConnectionManagerTest::checkUrgentConnectionDuringMaintenance(bool unique)
{
    alice->connectionManager->getConfig()->maintenanceConnectionTypes.insert("maintenance");
    // Do not answer the first request, as if its normal push were deferred.
    auto first = std::make_shared<std::promise<void>>();
    auto pending = first->get_future();
    bob->connectionManager->onICERequest([first](const DeviceId&) mutable {
        if (auto initial = std::move(first)) {
            initial->set_value();
            return false;
        }
        return true;
    });
    std::promise<void> release;
    bob->connectionManager->onChannelRequest(
        [gate = release.get_future().share(), unique](const auto&, const auto& name) {
            if (!unique && name == "background")
                return gate.wait_for(45s) == std::future_status::ready;
            return true;
        });
    auto background = requestChannel("background", {.uniqueName = unique, .connType = "maintenance"});
    CPPUNIT_ASSERT(pending.wait_for(10s) == std::future_status::ready);

    auto result = requestChannel(unique ? "background" : "interactive", {.uniqueName = unique, .connType = "urgent"});
    CPPUNIT_ASSERT(result.wait_for(20s) == std::future_status::ready);
    auto socket = result.get();
    CPPUNIT_ASSERT(socket);
    if (!unique) {
        // Let the unanswered negotiation expire while the winning socket is
        // still waiting for the peer to accept the background channel.
        const auto pendingIce = [&] {
            const auto list = alice->connectionManager->getConnectionList(bob->id.second->getLongId());
            return std::any_of(list.begin(), list.end(), [](const auto& item) {
                return item.at("status") == std::to_string(static_cast<int>(ConnectionStatus::ICE));
            });
        };
        const auto deadline = std::chrono::steady_clock::now() + 35s;
        while (pendingIce() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(50ms);
        CPPUNIT_ASSERT(!pendingIce());
    }
    release.set_value();
    CPPUNIT_ASSERT(background.wait_for(10s) == std::future_status::ready);
    auto other = background.get();
    CPPUNIT_ASSERT(other);
    CPPUNIT_ASSERT((socket == other) == unique);
}

void
ConnectionManagerTest::testUrgentConnectionDuringMaintenance()
{
    checkUrgentConnectionDuringMaintenance(false);
}

void
ConnectionManagerTest::testUrgentUniqueChannelDuringMaintenance()
{
    checkUrgentConnectionDuringMaintenance(true);
}

void
ConnectionManagerTest::testUrgentUniqueChannelAlreadySent()
{
    alice->connectionManager->getConfig()->maintenanceConnectionTypes.insert("maintenance");
    auto sockets = connectMultiplexedSockets("initial");
    auto received = std::make_shared<std::promise<void>>();
    auto requests = std::make_shared<std::atomic_uint>(0);
    std::promise<void> accept;
    bob->connectionManager->onChannelRequest(
        [received, requests, gate = accept.get_future().share()](const auto&, const auto& name) {
            if (name == "shared" && ++*requests == 1) {
                received->set_value();
                return gate.wait_for(20s) == std::future_status::ready;
            }
            return true;
        });

    auto first = requestChannel("shared", {.uniqueName = true, .connType = "maintenance"});
    CPPUNIT_ASSERT(received->get_future().wait_for(10s) == std::future_status::ready);
    // The first socket already sent the request. Ignoring connected sockets
    // for a new negotiation must not move this channel to a second socket.
    auto urgent = requestChannel("shared", {.uniqueName = true, .connType = "urgent", .ignoreConnectedSockets = true});
    auto beforeReply = urgent.wait_for(1s);
    accept.set_value();

    CPPUNIT_ASSERT(beforeReply == std::future_status::timeout);
    CPPUNIT_ASSERT(first.wait_for(10s) == std::future_status::ready);
    CPPUNIT_ASSERT(urgent.wait_for(10s) == std::future_status::ready);
    auto channel = first.get();
    CPPUNIT_ASSERT(channel && channel->underlyingSocket() == sockets->localSocket);
    CPPUNIT_ASSERT(channel == urgent.get());
    CPPUNIT_ASSERT_EQUAL(1u, requests->load());
}

void
ConnectionManagerTest::testUrgentRetryAfterSocketFailure()
{
    alice->connectionManager->getConfig()->maintenanceConnectionTypes.insert("maintenance");
    auto sockets = connectMultiplexedSockets("initial");
    // Hold both requests on the same socket without delivering them.
    auto writes = std::make_shared<std::atomic_uint>(0);
    sockets->localSocket->setEndpointWriteCallback([writes](const uint8_t*, size_t len, std::error_code&) {
        ++*writes;
        return len;
    });
    auto waitForWrite = [&](unsigned count) {
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        while (*writes < count && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(10ms);
        CPPUNIT_ASSERT(*writes >= count);
    };
    auto background = requestChannel("background", {.connType = "maintenance"});
    waitForWrite(1);
    auto urgent = requestChannel("interactive", {.connType = "urgent"});
    waitForWrite(2);
    sockets->localSocket->shutdown();

    CPPUNIT_ASSERT(urgent.wait_for(20s) == std::future_status::ready);
    CPPUNIT_ASSERT(urgent.get());
    CPPUNIT_ASSERT(background.wait_for(10s) == std::future_status::ready);
    CPPUNIT_ASSERT(background.get());
    const auto requests = peerValues(*bob);
    CPPUNIT_ASSERT(std::any_of(requests.begin(), requests.end(), [](const auto& request) {
        return request.pushType == "urgent" && request.priority == 0;
    }));
}

void
ConnectionManagerTest::testConnectDeviceFromId()
{
    std::condition_variable bobConVar;
    bool isBobRecvChanlReq = false;
    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            std::lock_guard lock {mtx};
            isBobRecvChanlReq = name == "dummyName";
            bobConVar.notify_one();
            return true;
        });

    std::this_thread::sleep_for(std::chrono::seconds(2));
    std::condition_variable alicConVar;
    bool isAlicConnected = false;
    alice->connectionManager->connectDevice(bob->id.second->getLongId(),
                                            "dummyName",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    isAlicConnected = true;
                                                } else {
                                                    std::cout << "Connection failed" << std::endl;
                                                }
                                                alicConVar.notify_one();
                                            });

    std::unique_lock lock {mtx};
    CPPUNIT_ASSERT(bobConVar.wait_for(lock, 30s, [&] { return isBobRecvChanlReq; }));
    CPPUNIT_ASSERT(alicConVar.wait_for(lock, 30s, [&] { return isAlicConnected; }));
}

void
ConnectionManagerTest::testConnectDeviceLegacy()
{
    // Alice and bob are in legacy mode
    // Create two other handlers in non-legacy mode
    auto supportedId = dht::crypto::generateIdentity("supported", org1Id, 2048, true);
    auto noLegacyId = dht::crypto::generateIdentity("bob", org2Id, 2048, true);
    auto supportedDevice1 = dht::crypto::generateIdentity("aliceDevice1", supportedId);
    auto noLegacyDevice1 = dht::crypto::generateIdentity("bobDevice1", noLegacyId);
    const auto bootstrap = fmt::format("127.0.0.1:{}", bootstrap_node->getBoundPort(AF_INET));
    auto userSupported = setupHandler(supportedDevice1, bootstrap, LegacyMode::Supported);
    auto userNoLegacy = setupHandler(noLegacyDevice1, bootstrap, LegacyMode::Disabled);

    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    userSupported->connectionManager->onICERequest([](const DeviceId&) { return true; });
    userNoLegacy->connectionManager->onICERequest([](const DeviceId&) { return true; });

    alice->connectionManager->onChannelRequest([](const auto&, const auto&) { return true; });
    bob->connectionManager->onChannelRequest([](const auto&, const auto&) { return true; });
    userSupported->connectionManager->onChannelRequest([](const auto&, const auto&) { return true; });
    userNoLegacy->connectionManager->onChannelRequest([](const auto&, const auto&) { return true; });
    std::this_thread::sleep_for(std::chrono::seconds(5));

    // Test all supported combinations:
    // 1. legacy -> supported : should work
    {
        std::condition_variable conVar;
        bool isCompleted = false;
        bool isConnected = false;
        alice->connectionManager->connectDevice(userSupported->id.second->getLongId(),
                                                "dummyName",
                                                [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                    {
                                                        std::lock_guard lock {mtx};
                                                        isCompleted = true;
                                                        if (socket) {
                                                            isConnected = true;
                                                        }
                                                        conVar.notify_one();
                                                    }
                                                    if (socket)
                                                        socket->shutdown();
                                                });
        std::unique_lock lock {mtx};
        CPPUNIT_ASSERT(conVar.wait_for(lock, 30s, [&] { return isCompleted; }));
        CPPUNIT_ASSERT(isConnected);
    }
    // 2. legacy -> no legacy : should not work
    {
        std::condition_variable conVar;
        bool isCompleted = false;
        bool isConnected = false;
        alice->connectionManager->connectDevice(userNoLegacy->id.second->getLongId(),
                                                "dummyName",
                                                [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                    {
                                                        std::lock_guard lock {mtx};
                                                        isCompleted = true;
                                                        if (socket) {
                                                            isConnected = true;
                                                        }
                                                        conVar.notify_one();
                                                    }
                                                    if (socket)
                                                        socket->shutdown();
                                                });
        std::unique_lock lock {mtx};
        CPPUNIT_ASSERT(conVar.wait_for(lock, 60s, [&] { return isCompleted; })); // wait for callback
        CPPUNIT_ASSERT(!isConnected);
    }
    // 3. supported -> legacy : should work
    {
        std::condition_variable conVar;
        bool isConnected = false;
        userSupported->connectionManager->connectDevice(bob->id.second->getLongId(),
                                                        "dummyName",
                                                        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                            {
                                                                std::lock_guard lock {mtx};
                                                                if (socket) {
                                                                    isConnected = true;
                                                                }
                                                                conVar.notify_one();
                                                            }
                                                            if (socket)
                                                                socket->shutdown();
                                                        });
        std::unique_lock lock {mtx};
        CPPUNIT_ASSERT(conVar.wait_for(lock, 30s, [&] { return isConnected; }));
    }
    // 4. no legacy -> supported : should work
    {
        std::condition_variable conVar;
        bool isConnected = false;
        userNoLegacy->connectionManager->connectDevice(userSupported->id.second->getLongId(),
                                                       "dummyName",
                                                       [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                           {
                                                               std::lock_guard lock {mtx};
                                                               if (socket) {
                                                                   isConnected = true;
                                                               }
                                                               conVar.notify_one();
                                                           }
                                                           if (socket)
                                                               socket->shutdown();
                                                       });
        std::unique_lock lock {mtx};
        CPPUNIT_ASSERT(conVar.wait_for(lock, 30s, [&] { return isConnected; }));
    }
    // 5. supported -> no legacy: should work
    {
        std::condition_variable conVar;
        bool isConnected = false;
        userSupported->connectionManager->connectDevice(userNoLegacy->id.second->getLongId(),
                                                        "dummyName",
                                                        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                            {
                                                                std::lock_guard lock {mtx};
                                                                if (socket) {
                                                                    isConnected = true;
                                                                }
                                                                conVar.notify_one();
                                                            }
                                                            if (socket)
                                                                socket->shutdown();
                                                        });
        std::unique_lock lock {mtx};
        CPPUNIT_ASSERT(conVar.wait_for(lock, 30s, [&] { return isConnected; }));
    }
}

void
ConnectionManagerTest::testAcceptConnection()
{
    std::condition_variable cv;
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;

    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            std::lock_guard lock {mtx};
            successfullyReceive = name == "git://*";
            cv.notify_one();
            return true;
        });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            receiverConnected = socket && (name == "git://*");
            cv.notify_one();
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(
        cv.wait_for(lk, 60s, [&] { return successfullyReceive && successfullyConnected && receiverConnected; }));
}

void
ConnectionManagerTest::testDeclineConnection()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool connectCompleted = false;
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;

    bob->connectionManager->onChannelRequest([&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) {
        std::lock_guard lock {mtx};
        successfullyReceive = true;
        cv.notify_one();
        return false;
    });

    bob->connectionManager->onConnectionReady(
        [&receiverConnected](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            if (socket)
                receiverConnected = true;
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    successfullyConnected = true;
                                                }
                                                connectCompleted = true;
                                                cv.notify_one();
                                            });
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return successfullyReceive; }));
    CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return connectCompleted; }));
    CPPUNIT_ASSERT(!successfullyConnected);
    CPPUNIT_ASSERT(!receiverConnected);
}

void
ConnectionManagerTest::testManyChannels()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    unsigned successfullyConnected = 0;
    unsigned accepted = 0;
    unsigned receiverConnected = 0;
    unsigned successfullyReceived = 0;
    unsigned shutdownCount = 0;
    unsigned successfulShutdownCount = 0;

    auto acceptAll = [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
        if (name.empty())
            return false;
        std::lock_guard lk {mtx};
        accepted++;
        cv.notify_one();
        return true;
    };
    bob->connectionManager->onChannelRequest(acceptAll);
    alice->connectionManager->onChannelRequest(acceptAll);

    auto onReady = [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
        if (not socket or name.empty())
            return;
        if (socket->isInitiator())
            return;
        socket->setOnRecv([rxbuf = std::make_shared<std::vector<uint8_t>>(),
                           w = std::weak_ptr(socket)](const uint8_t* data, size_t size) {
            rxbuf->insert(rxbuf->end(), data, data + size);
            if (rxbuf->size() == 32) {
                if (auto socket = w.lock()) {
                    std::error_code ec;
                    socket->write(rxbuf->data(), rxbuf->size(), ec);
                    CPPUNIT_ASSERT(!ec);
                    return (size_t) 0;
                }
            }
            return size;
        });
        std::lock_guard lk {mtx};
        receiverConnected++;
        cv.notify_one();
    };
    bob->connectionManager->onConnectionReady(onReady);
    alice->connectionManager->onConnectionReady(onReady);

    // max supported number of channels per side (64k - 2 reserved channels)
    static constexpr unsigned N = 1024 * 32 - 1;

    auto onConnect = [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
        CPPUNIT_ASSERT(socket);
        if (socket) {
            std::lock_guard lk {mtx};
            successfullyConnected++;
            cv.notify_one();
        }
        auto data_sent = dht::PkId::get(socket->name());
        socket->setOnRecv(
            [&, data_sent, rxbuf = std::make_shared<std::vector<uint8_t>>()](const uint8_t* data, size_t size) {
                rxbuf->insert(rxbuf->end(), data, data + size);
                if (rxbuf->size() == 32) {
                    CPPUNIT_ASSERT(!std::memcmp(data_sent.data(), rxbuf->data(), data_sent.size()));
                    std::lock_guard lk {mtx};
                    successfullyReceived++;
                    cv.notify_one();
                }
                return size;
            });
        socket->onShutdown([&](const std::error_code& ec) {
            std::lock_guard lk {mtx};
            shutdownCount++;
            cv.notify_one();
            if (!ec) {
                successfulShutdownCount++;
            }
        });
        std::error_code ec;
        socket->write(data_sent.data(), data_sent.size(), ec);
        CPPUNIT_ASSERT(!ec);
    };

    for (unsigned i = 0; i < N; ++i) {
        alice->connectionManager->connectDevice(bob->id.second, fmt::format("git://{}", i + 1), onConnect);

        bob->connectionManager->connectDevice(alice->id.second, fmt::format("sip://{}", i + 1), onConnect);

        if (i % 128 == 0)
            std::this_thread::sleep_for(5ms);
    }

    std::unique_lock lk {mtx};
    cv.wait_for(lk, 30s, [&] { return successfullyConnected == N * 2; });
    CPPUNIT_ASSERT_EQUAL(N * 2, successfullyConnected);
    cv.wait_for(lk, 30s, [&] { return accepted >= N * 2; });
    CPPUNIT_ASSERT(accepted >= N * 2); // may exceed due to retries on socket failover
    cv.wait_for(lk, 20s, [&] { return receiverConnected == N * 2; });
    CPPUNIT_ASSERT_EQUAL(N * 2, receiverConnected);
    cv.wait_for(lk, 60s, [&] { return successfullyReceived == N * 2; });
    CPPUNIT_ASSERT_EQUAL(N * 2, successfullyReceived);
    cv.wait_for(lk, 60s, [&] { return shutdownCount == N * 2; });
    CPPUNIT_ASSERT_EQUAL(N * 2, shutdownCount);
    lk.unlock();

    // Wait a bit to let at least some channels shutdown
    std::this_thread::sleep_for(10ms);

    // Second time to make sure we can re-use the channels after shutdown
    for (size_t i = 0; i < N; ++i) {
        alice->connectionManager->connectDevice(bob->id.second, fmt::format("git://{}", N + i + 1), onConnect);

        bob->connectionManager->connectDevice(alice->id.second, fmt::format("sip://{}", N + i + 1), onConnect);

        if (i % 128 == 0)
            std::this_thread::sleep_for(5ms);
    }

    lk.lock();
    cv.wait_for(lk, 30s, [&] { return successfullyConnected == N * 4; });
    CPPUNIT_ASSERT_EQUAL(N * 4, successfullyConnected);
    cv.wait_for(lk, 30s, [&] { return accepted >= N * 4; });
    CPPUNIT_ASSERT(accepted >= N * 4); // may exceed due to retries on socket failover
    cv.wait_for(lk, 20s, [&] { return receiverConnected == N * 4; });
    CPPUNIT_ASSERT_EQUAL(N * 4, receiverConnected);
    cv.wait_for(lk, 60s, [&] { return successfullyReceived == N * 4; });
    CPPUNIT_ASSERT_EQUAL(N * 4, successfullyReceived);
    cv.wait_for(lk, 60s, [&] { return shutdownCount == N * 4; });
    CPPUNIT_ASSERT_EQUAL(N * 4, shutdownCount);
}

void
ConnectionManagerTest::testMassiveChannelShutdownSend()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    size_t accepted = 0;
    size_t connected = 0;
    size_t receiverCompleted = 0;
    size_t receiverShutdownCount = 0;
    size_t initiatorShutdownCount = 0;

    struct ChannelState
    {
        size_t expectedSize = 0;
        size_t received = 0;
        uint8_t expectedValue = 0;
        bool completedNotified = false;
    };

    static constexpr const char* channelPrefix = "bulk://";
    static constexpr size_t prefixLen = 7;
    static constexpr size_t N = 64u * 1024u - 2u; // Max number of channels minus reserved ones

    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            if (name.rfind(channelPrefix, 0) != 0)
                return false;
            std::lock_guard lk {mtx};
            accepted++;
            cv.notify_one();
            return true;
        });

    bob->connectionManager->onConnectionReady([&](const DeviceId&,
                                                  const std::string& name,
                                                  std::shared_ptr<ChannelSocket> socket) {
        if (not socket)
            return;
        CPPUNIT_ASSERT(name.size() > prefixLen);
        auto state = std::make_shared<ChannelState>();
        auto idx = std::stoul(name.substr(prefixLen));
        CPPUNIT_ASSERT(idx > 0);
        CPPUNIT_ASSERT(idx <= N);
        state->expectedSize = idx;
        state->expectedValue = static_cast<uint8_t>(idx & 0xFFu);
        socket->setOnRecv([&, state](const uint8_t* data, size_t size) {
            if (size == 0)
                return size_t {0};
            if (!std::all_of(data, data + size, [expected = state->expectedValue](uint8_t v) { return v == expected; }))
                CPPUNIT_FAIL("Received unexpected payload");
            state->received += size;
            CPPUNIT_ASSERT(state->received <= state->expectedSize);
            if (!state->completedNotified && state->received == state->expectedSize) {
                state->completedNotified = true;
                std::lock_guard lk {mtx};
                receiverCompleted++;
                cv.notify_one();
            }
            return size;
        });
        socket->onShutdown([&, state](const std::error_code& ec) {
            std::lock_guard lk {mtx};
            CPPUNIT_ASSERT(!ec);
            receiverShutdownCount++;
            cv.notify_one();
        });
    });

    auto onConnect = [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
        CPPUNIT_ASSERT(socket);
        if (not socket)
            return;

        socket->onShutdown([&](const std::error_code& ec) {
            std::lock_guard lk {mtx};
            CPPUNIT_ASSERT(!ec);
            initiatorShutdownCount++;
            cv.notify_one();
        });

        {
            std::lock_guard lk {mtx};
            connected++;
            cv.notify_one();
        }

        const auto& socketName = socket->name();
        CPPUNIT_ASSERT(socketName.size() > prefixLen);
        auto idx = std::stoul(socketName.substr(prefixLen));
        CPPUNIT_ASSERT(idx > 0);
        CPPUNIT_ASSERT(idx <= N);
        const auto payloadSize = static_cast<size_t>(idx);
        const auto fillValue = static_cast<uint8_t>(idx & 0xFFu);
        std::error_code ec;
        if (payloadSize > 0) {
            std::vector<uint8_t> payload(payloadSize, fillValue);
            socket->write(payload.data(), payload.size(), ec);
            CPPUNIT_ASSERT(!ec);
        }

        socket->shutdown();
    };

    for (size_t i = 1; i <= N; ++i) {
        alice->connectionManager->connectDevice(bob->id.second, fmt::format("bulk://{}", i), onConnect);
        std::this_thread::sleep_for(1us); // Yield
    }

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 180s, [&] { return accepted == N; }));
    CPPUNIT_ASSERT(cv.wait_for(lk, 180s, [&] { return connected == N; }));
    CPPUNIT_ASSERT(cv.wait_for(lk, 300s, [&] { return receiverCompleted == N; }));
    CPPUNIT_ASSERT(cv.wait_for(lk, 300s, [&] { return receiverShutdownCount == N; }));
    CPPUNIT_ASSERT(cv.wait_for(lk, 300s, [&] { return initiatorShutdownCount == N; }));
}

void
ConnectionManagerTest::testMultipleChannels()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;
    bool successfullyConnected2 = false;
    int receiverConnected = 0;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            if (not name.empty()) {
                std::lock_guard lk {mtx};
                if (socket)
                    receiverConnected += 1;
                cv.notify_one();
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    std::lock_guard lk {mtx};
                                                    successfullyConnected = true;
                                                    cv.notify_one();
                                                }
                                            });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "sip://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    std::lock_guard lk {mtx};
                                                    successfullyConnected2 = true;
                                                    cv.notify_one();
                                                }
                                            });

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] {
        return successfullyConnected && successfullyConnected2 && receiverConnected == 2;
    }));
    CPPUNIT_ASSERT(alice->connectionManager->activeSockets() == 1);
}

void
ConnectionManagerTest::testMultipleChannelsOneDeclined()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyNotConnected = false;
    bool successfullyConnected2 = false;
    int receiverConnected = 0;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            if (name == "git://*")
                return false;
            return true;
        });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lk {mtx};
            if (socket)
                receiverConnected += 1;
            cv.notify_one();
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (!socket)
                                                    successfullyNotConnected = true;
                                                cv.notify_one();
                                            });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "sip://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket)
                                                    successfullyConnected2 = true;
                                                cv.notify_one();
                                            });
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] {
        return successfullyNotConnected && successfullyConnected2 && receiverConnected == 1;
    }));
    CPPUNIT_ASSERT(alice->connectionManager->activeSockets() == 1);
}

void
ConnectionManagerTest::testMultipleChannelsSameName()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;
    bool successfullyConnected2 = false;
    int receiverConnected = 0;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    bob->connectionManager->onConnectionReady(
        [this, &receiverConnected](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lk {mtx};
            if (socket)
                receiverConnected += 1;
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket) {
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });

    // We can open two sockets with the same name, it will be two different channel
    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket) {
                                                    successfullyConnected2 = true;
                                                }
                                                cv.notify_one();
                                            });
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] {
        return successfullyConnected && successfullyConnected2 && receiverConnected == 2;
    }));
}

void
ConnectionManagerTest::testSendReceiveData()
{
    constexpr uint8_t buf_other[] = {0x64, 0x65, 0x66, 0x67};
    constexpr uint8_t buf_test[] = {0x68, 0x69, 0x70, 0x71};

    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    unsigned events(0);
    bool successfullyConnected = false, successfullyConnected2 = false, successfullyReceive = false,
         receiverConnected = false;
    bool dataOk = false, dataOk2 = false;

    bob->connectionManager->onChannelRequest([&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) {
        std::lock_guard lk {mtx};
        successfullyReceive = true;
        cv.notify_one();
        return true;
    });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            if (socket && (name == "test" || name == "other")) {
                {
                    std::lock_guard lk {mtx};
                    receiverConnected = true;
                    events++;
                    cv.notify_one();
                }
                std::error_code ec;
                auto res = socket->waitForData(std::chrono::milliseconds(5000), ec);
                if (res == 4) {
                    uint8_t buf[4];
                    socket->read(&buf[0], 4, ec);
                    std::lock_guard lk {mtx};
                    if (name == "test")
                        dataOk = std::equal(std::begin(buf), std::end(buf), std::begin(buf_test));
                    else
                        dataOk2 = std::equal(std::begin(buf), std::end(buf), std::begin(buf_other));
                    cv.notify_one();
                }
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "test",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    std::error_code ec;
                                                    socket->write(&buf_test[0], 4, ec);
                                                }
                                                std::lock_guard lk {mtx};
                                                if (socket)
                                                    successfullyConnected = true;
                                                events++;
                                                cv.notify_one();
                                            });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "other",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    std::error_code ec;
                                                    socket->write(&buf_other[0], 4, ec);
                                                }
                                                std::lock_guard lk {mtx};
                                                if (socket)
                                                    successfullyConnected2 = true;
                                                events++;
                                                cv.notify_one();
                                            });
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] {
        return events == 4 && successfullyReceive && receiverConnected && successfullyConnected
               && successfullyConnected2 && dataOk && dataOk2;
    }));
}

void
ConnectionManagerTest::testAcceptsICERequest()
{
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    bob->connectionManager->onICERequest([&](const DeviceId&) {
        std::lock_guard lock {mtx};
        successfullyReceive = true;
        cv.notify_one();
        return true;
    });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            receiverConnected = socket && (name == "git://*");
            cv.notify_one();
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(
        cv.wait_for(lk, 30s, [&] { return successfullyReceive && successfullyConnected && receiverConnected; }));
}

void
ConnectionManagerTest::testDeclineICERequest()
{
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool connectCompleted = false;
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    bob->connectionManager->onICERequest([&](const DeviceId&) {
        std::lock_guard lock {mtx};
        successfullyReceive = true;
        cv.notify_one();
        return false;
    });

    bob->connectionManager->onConnectionReady(
        [&receiverConnected](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            receiverConnected = socket && (name == "git://*");
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    successfullyConnected = true;
                                                }
                                                connectCompleted = true;
                                                cv.notify_one();
                                            });

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 35s, [&] { return successfullyReceive; }));
    CPPUNIT_ASSERT(cv.wait_for(lk, 35s, [&] { return connectCompleted; }));
    CPPUNIT_ASSERT(!receiverConnected);
    CPPUNIT_ASSERT(!successfullyConnected);
}

void
ConnectionManagerTest::testChannelRcvShutdown()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;
    bool shutdownReceived = false;

    std::shared_ptr<ChannelSocket> bobSock;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId& did, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            if (socket && name == "git://*" && did != bob->id.second->getLongId()) {
                bobSock = socket;
                cv.notify_one();
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    socket->onShutdown([&](const std::error_code& ec) {
                                                        std::lock_guard lock {mtx};
                                                        shutdownReceived = true;
                                                        cv.notify_one();
                                                    });
                                                    std::lock_guard lock {mtx};
                                                    successfullyConnected = true;
                                                    cv.notify_one();
                                                }
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return bobSock && successfullyConnected; }));
    }
    bobSock->shutdown();

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return shutdownReceived; }));
}

void
ConnectionManagerTest::testWaitForDataReportsShutdown()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    std::shared_ptr<ChannelSocket> aliceSock, bobSock;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId& did, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            if (socket && name == "git://*" && did != bob->id.second->getLongId()) {
                bobSock = socket;
                cv.notify_one();
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                aliceSock = socket;
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return bobSock && aliceSock; }));
    }

    // An idle but healthy channel is a timeout, which generic_io documents as
    // leaving the error code unset.
    std::error_code idleEc;
    CPPUNIT_ASSERT_EQUAL(0, aliceSock->waitForData(50ms, idleEc));
    CPPUNIT_ASSERT(!idleEc);

    bobSock->shutdown();

    // A cleanly closed channel is an end of stream, distinct both from the
    // timeout above and from an abnormal disconnection.
    std::error_code shutdownEc;
    CPPUNIT_ASSERT_EQUAL(0, aliceSock->waitForData(30s, shutdownEc));
    CPPUNIT_ASSERT(shutdownEc == asio::error::eof);
}

void
ConnectionManagerTest::testChannelSenderShutdown()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable rcv, scv;
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;
    bool shutdownReceived = false;

    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            std::lock_guard lk {mtx};
            successfullyReceive = name == "git://*";
            rcv.notify_one();
            return true;
        });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            if (socket) {
                socket->onShutdown([&](const std::error_code& ec) {
                    std::lock_guard lk {mtx};
                    shutdownReceived = true;
                    scv.notify_one();
                });
            }
            if (not name.empty()) {
                std::lock_guard lk {mtx};
                receiverConnected = socket && (name == "git://*");
                rcv.notify_one();
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    std::lock_guard lk {mtx};
                                                    successfullyConnected = true;
                                                    rcv.notify_one();
                                                    socket->shutdown();
                                                }
                                            });

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(
        rcv.wait_for(lk, 30s, [&] { return successfullyConnected && successfullyReceive && receiverConnected; }));
    CPPUNIT_ASSERT(scv.wait_for(lk, 30s, [&] { return shutdownReceived; }));
}

void
ConnectionManagerTest::testMultiChannelShutdown()
{
    std::condition_variable cv;
    size_t connectedCbCount = 0;
    size_t successfullyConnected = 0;
    size_t accepted = 0;
    size_t shutdownCount = 0;
    std::atomic_bool connected = false;
    std::set<std::shared_ptr<MultiplexedSocket>> sockets;
    bool shut = true;

    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });

    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            if (name.empty())
                return false;
            std::lock_guard lk {mtx};
            accepted++;
            cv.notify_one();
            return true;
        });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            if (not socket or name.empty())
                return;
            socket->setOnRecv([rxbuf = std::make_shared<std::vector<uint8_t>>(),
                               w = std::weak_ptr(socket)](const uint8_t* data, size_t size) {
                rxbuf->insert(rxbuf->end(), data, data + size);
                if (rxbuf->size() == 32) {
                    if (auto socket = w.lock()) {
                        std::error_code ec;
                        socket->write(rxbuf->data(), rxbuf->size(), ec);
                        CPPUNIT_ASSERT(!ec);

                        dht::ThreadPool::io().run([w]() {
                            if (auto socket = w.lock())
                                socket->shutdown();
                        });
                    }
                }
                return size;
            });
            std::lock_guard lk {mtx};
            sockets.emplace(socket->underlyingSocket());
        });

    auto onConnect = [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
        {
            std::lock_guard lk {mtx};
            connectedCbCount++;
            if (socket)
                successfullyConnected++;
            cv.notify_one();
        }
        if (socket) {
            auto data_sent = dht::PkId::get(socket->name());
            socket->setOnRecv(
                [&, data_sent, rxbuf = std::make_shared<std::vector<uint8_t>>()](const uint8_t* data, size_t size) {
                    rxbuf->insert(rxbuf->end(), data, data + size);
                    if (rxbuf->size() == 32) {
                        CPPUNIT_ASSERT(!std::memcmp(data_sent.data(), rxbuf->data(), data_sent.size()));
                    }
                    return size;
                });
            socket->onShutdown([&](const std::error_code& ec) {
                std::lock_guard lk {mtx};
                shutdownCount++;
                cv.notify_one();
            });
            connected = true;
            std::error_code ec;
            socket->write(data_sent.data(), data_sent.size(), ec);
        }
    };

    // max supported number of channels per side (64k - 2 reserved channels)
    static constexpr size_t N = 1024 * 48 - 1;

    for (size_t i = 1; i <= N; ++i) {
        alice->connectionManager->connectDevice(bob->id.second, fmt::format("git://{}", i), onConnect);

        if (i % 128 == 0)
            std::this_thread::sleep_for(15ms);
        if (i % 1000 == 0) {
            if (shut && connected.exchange(false)) {
                shut = false;
                decltype(sockets)::node_type toClose;
                {
                    std::lock_guard lk {mtx};
                    toClose = sockets.extract(sockets.begin());
                    sockets.clear();
                }
                fmt::print("Closing connections {} - {}\n", i, fmt::ptr(toClose.value().get()));
                toClose.value()->shutdown();
            }
        }
    }

    std::unique_lock lk {mtx};
    cv.wait_for(lk, 30s, [&] { return connectedCbCount == N; });
    CPPUNIT_ASSERT_EQUAL(N, connectedCbCount);
    CPPUNIT_ASSERT_EQUAL(N, successfullyConnected);
    CPPUNIT_ASSERT(successfullyConnected <= accepted);
    CPPUNIT_ASSERT(accepted < 2 * successfullyConnected);
    sockets.clear();
    cv.wait_for(lk, 60s, [&] { return shutdownCount == successfullyConnected; });
    CPPUNIT_ASSERT_EQUAL(successfullyConnected, shutdownCount);
    lk.unlock();
}

void
ConnectionManagerTest::testCloseConnectionWith()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    auto bobUri = bob->id.second->issuer->getId().toString();
    std::condition_variable rcv, scv;
    unsigned events(0);
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;

    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            std::lock_guard lk {mtx};
            successfullyReceive = name == "git://*";
            return true;
        });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<dhtnet::ChannelSocket> socket) {
            if (socket) {
                socket->onShutdown([&](const std::error_code& ec) {
                    std::lock_guard lk {mtx};
                    events++;
                    scv.notify_one();
                });
            }
            if (not name.empty()) {
                std::lock_guard lk {mtx};
                receiverConnected = socket && (name == "git://*");
                rcv.notify_one();
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    socket->onShutdown([&](const std::error_code& ec) {
                                                        std::lock_guard lk {mtx};
                                                        events++;
                                                        scv.notify_one();
                                                    });
                                                    std::lock_guard lk {mtx};
                                                    successfullyConnected = true;
                                                    rcv.notify_one();
                                                }
                                            });

    {
        std::unique_lock lk {mtx};
        rcv.wait_for(lk, 30s, [&] { return successfullyReceive && successfullyConnected && receiverConnected; });
    }
    std::this_thread::sleep_for(1s);
    // This should trigger onShutdown
    alice->connectionManager->closeConnectionsWith(bobUri);
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(scv.wait_for(lk, 10s, [&] { return events == 2; }));
}

// explain algorithm
void
ConnectionManagerTest::testShutdownCallbacks()
{
    auto aliceUri = alice->id.second->issuer->getId().toString();

    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable rcv, chan2cv;
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;
    int requestCount = 0;

    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            if (name == "1") {
                std::lock_guard lk {mtx};
                successfullyReceive = true;
                rcv.notify_one();
            } else {
                {
                    std::lock_guard lk {mtx};
                    requestCount++;
                    chan2cv.notify_one();
                }
                // Do not return directly. Let the connection be closed
                std::this_thread::sleep_for(10s);
            }
            return true;
        });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<dhtnet::ChannelSocket> socket) {
            if (name == "1") {
                std::lock_guard lk {mtx};
                receiverConnected = (bool) socket;
                rcv.notify_one();
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "1",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    std::lock_guard lk {mtx};
                                                    successfullyConnected = true;
                                                    rcv.notify_one();
                                                }
                                            });

    {
        std::unique_lock lk {mtx};
        // Connect first channel. This will initiate a mx sock
        CPPUNIT_ASSERT(
            rcv.wait_for(lk, 30s, [&] { return successfullyReceive && successfullyConnected && receiverConnected; }));
    }

    // Connect another channel, but close the connection
    int connectFinished = 0;
    bool channel2NotConnected = false;
    alice->connectionManager->connectDevice(bob->id.second,
                                            "2",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                connectFinished++;
                                                channel2NotConnected = !socket;
                                                rcv.notify_one();
                                            });
    // wait for requestCount == 1
    {
        std::unique_lock lk {mtx};
        chan2cv.wait_for(lk, 30s, [&] { return requestCount == 1; });
    }
    bob->connectionManager->closeConnectionsWith(aliceUri);

    {
        std::unique_lock lk {mtx};
        chan2cv.wait_for(lk, 30s, [&] { return requestCount == 2; });
    }
    // This should trigger onShutdown for second callback
    bob->connectionManager->closeConnectionsWith(aliceUri);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(rcv.wait_for(lk, 30s, [&] { return connectFinished; }));
    }

    // CPPUNIT_ASSERT(rcv.wait_for(lk, 30s, [&] { return channel2NotConnected; }));
    CPPUNIT_ASSERT_EQUAL(1, connectFinished);
    CPPUNIT_ASSERT(channel2NotConnected);
}

void
ConnectionManagerTest::testFloodSocket()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;
    std::shared_ptr<dhtnet::ChannelSocket> rcvSock1, rcvSock2, rcvSock3, sendSock, sendSock2, sendSock3;
    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            std::lock_guard lock {mtx};
            successfullyReceive = name == "1";
            cv.notify_one();
            return true;
        });
    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<dhtnet::ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            receiverConnected = socket != nullptr;
            if (name == "1")
                rcvSock1 = socket;
            else if (name == "2")
                rcvSock2 = socket;
            else if (name == "3")
                rcvSock3 = socket;
            cv.notify_one();
        });
    alice->connectionManager->connectDevice(bob->id.second,
                                            "1",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    sendSock = socket;
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(
            cv.wait_for(lk, 30s, [&] { return successfullyReceive && successfullyConnected && receiverConnected; }));
        CPPUNIT_ASSERT(receiverConnected);
        successfullyConnected = false;
        receiverConnected = false;
    }
    alice->connectionManager->connectDevice(bob->id.second,
                                            "2",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    sendSock2 = socket;
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return successfullyConnected && receiverConnected; }));
        successfullyConnected = false;
        receiverConnected = false;
    }
    alice->connectionManager->connectDevice(bob->id.second,
                                            "3",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    sendSock3 = socket;
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return successfullyConnected && receiverConnected; }));
    }
    constexpr size_t C = 8000;
    std::string alphabet, shouldRcv, rcv1, rcv2, rcv3;
    std::mutex mtx1, mtx2, mtx3;
    for (int i = 0; i < 100; ++i)
        alphabet += "QWERTYUIOPASDFGHJKLZXCVBNM";
    auto totSize = C * alphabet.size();
    shouldRcv.reserve(totSize);
    rcv1.reserve(totSize);
    rcv2.reserve(totSize);
    rcv3.reserve(totSize);
    rcvSock1->setOnRecv([&](const uint8_t* buf, size_t len) {
        std::lock_guard lk {mtx1};
        rcv1 += std::string_view((const char*) buf, len);
        if (rcv1.size() == totSize)
            cv.notify_one();
        return len;
    });
    rcvSock2->setOnRecv([&](const uint8_t* buf, size_t len) {
        std::lock_guard lk {mtx2};
        rcv2 += std::string_view((const char*) buf, len);
        if (rcv2.size() == totSize)
            cv.notify_one();
        return len;
    });
    rcvSock3->setOnRecv([&](const uint8_t* buf, size_t len) {
        std::lock_guard lk {mtx3};
        rcv3 += std::string_view((const char*) buf, len);
        if (rcv3.size() == totSize)
            cv.notify_one();
        return len;
    });
    for (uint64_t i = 0; i < alphabet.size(); ++i) {
        auto send = std::string(C, alphabet[i]);
        shouldRcv += send;
        std::error_code ec;
        sendSock->write(reinterpret_cast<unsigned char*>(send.data()), send.size(), ec);
        sendSock2->write(reinterpret_cast<unsigned char*>(send.data()), send.size(), ec);
        sendSock3->write(reinterpret_cast<unsigned char*>(send.data()), send.size(), ec);
        CPPUNIT_ASSERT(!ec);
    }
    {
        std::unique_lock lk {mtx1};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return shouldRcv == rcv1; }));
    }
    {
        std::unique_lock lk {mtx2};
        CPPUNIT_ASSERT(cv.wait_for(lk, 10s, [&] { return shouldRcv == rcv2; }));
    }
    {
        std::unique_lock lk {mtx3};
        CPPUNIT_ASSERT(cv.wait_for(lk, 10s, [&] { return shouldRcv == rcv3; }));
    }
}

void
ConnectionManagerTest::testDestroyWhileConnecting()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    auto bobUri = bob->id.second->issuer->getId().toString();
    std::condition_variable cv;
    unsigned open_events(0);
    unsigned close_events(0);
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;

    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            std::lock_guard lk {mtx};
            successfullyReceive = name == "test://test";
            return true;
        });

    std::shared_ptr<dhtnet::MultiplexedSocket> multiplexedSocket;
    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<dhtnet::ChannelSocket> socket) {
            if (socket) {
                socket->onShutdown([&](const std::error_code& ec) {
                    std::lock_guard lk {mtx};
                    close_events++;
                    cv.notify_one();
                });
                multiplexedSocket = socket->underlyingSocket();
            }
            if (not name.empty()) {
                std::lock_guard lk {mtx};
                open_events++;
                receiverConnected = socket && (name == "test://test");
                cv.notify_one();
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "test://test",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    socket->onShutdown([&](const std::error_code& ec) {
                                                        std::lock_guard lk {mtx};
                                                        close_events++;
                                                        cv.notify_one();
                                                    });
                                                    {
                                                        std::lock_guard lk {mtx};
                                                        successfullyConnected = true;
                                                        open_events++;
                                                        cv.notify_one();
                                                    }
                                                }
                                            });
    // connecting
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(
            cv.wait_for(lk, 30s, [&] { return successfullyReceive && successfullyConnected && receiverConnected; }));
    }

    multiplexedSocket->shutdown();
    alice->connectionManager->connectDevice(bob->id.second,
                                            "test://test",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                if (socket) {
                                                    socket->onShutdown([&](const std::error_code& ec) {
                                                        std::lock_guard lk {mtx};
                                                        close_events++;
                                                        cv.notify_one();
                                                    });
                                                    {
                                                        std::lock_guard lk {mtx};
                                                        open_events++;
                                                        cv.notify_one();
                                                    }
                                                    socket->shutdown();
                                                }
                                            });

    std::unique_lock lk {mtx};
    // === Shutdown
    CPPUNIT_ASSERT(cv.wait_for(lk, 10s, [&] { return close_events == 2; }));
    // === Open
    CPPUNIT_ASSERT(cv.wait_for(lk, 20s, [&] { return open_events == 4; }));
    // === Shutdown
    CPPUNIT_ASSERT(cv.wait_for(lk, 10s, [&] { return close_events == 4; }));
}

void
ConnectionManagerTest::testDestroyWhileSending()
{
    // Same as test before, but destroy the accounts while sending.
    // This test if a segfault occurs
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });
    std::condition_variable cv;
    bool successfullyConnected = false;
    bool successfullyReceive = false;
    bool receiverConnected = false;
    std::shared_ptr<ChannelSocket> rcvSock1, rcvSock2, rcvSock3, sendSock, sendSock2, sendSock3;
    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            std::lock_guard lk {mtx};
            successfullyReceive = name == "1";
            cv.notify_one();
            return true;
        });
    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lk {mtx};
            receiverConnected = socket != nullptr;
            if (name == "1")
                rcvSock1 = socket;
            else if (name == "2")
                rcvSock2 = socket;
            else if (name == "3")
                rcvSock3 = socket;
            cv.notify_one();
        });
    alice->connectionManager->connectDevice(bob->id.second,
                                            "1",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket) {
                                                    sendSock = socket;
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(
            cv.wait_for(lk, 30s, [&] { return successfullyReceive && successfullyConnected && receiverConnected; }));
        successfullyConnected = false;
        receiverConnected = false;
    }
    alice->connectionManager->connectDevice(bob->id.second,
                                            "2",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket) {
                                                    sendSock2 = socket;
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return successfullyConnected && receiverConnected; }));
        successfullyConnected = false;
        receiverConnected = false;
    }
    alice->connectionManager->connectDevice(bob->id.second,
                                            "3",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    sendSock3 = socket;
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return successfullyConnected && receiverConnected; }));
    }
    std::string alphabet;
    for (int i = 0; i < 100; ++i)
        alphabet += "QWERTYUIOPASDFGHJKLZXCVBNM";
    rcvSock1->setOnRecv([&](const uint8_t*, size_t len) { return len; });
    rcvSock2->setOnRecv([&](const uint8_t*, size_t len) { return len; });
    rcvSock3->setOnRecv([&](const uint8_t*, size_t len) { return len; });
    for (uint64_t i = 0; i < alphabet.size(); ++i) {
        auto send = std::string(8000, alphabet[i]);
        std::error_code ec;
        sendSock->write(reinterpret_cast<unsigned char*>(send.data()), send.size(), ec);
        sendSock2->write(reinterpret_cast<unsigned char*>(send.data()), send.size(), ec);
        sendSock3->write(reinterpret_cast<unsigned char*>(send.data()), send.size(), ec);
        CPPUNIT_ASSERT(!ec);
    }

    // No need to wait, immediately destroy, no segfault must occurs
}

void
ConnectionManagerTest::testIsConnecting()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false, successfullyReceive = false;

    bob->connectionManager->onChannelRequest([&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) {
        {
            std::lock_guard lock {mtx};
            successfullyReceive = true;
        }
        cv.notify_one();
        std::this_thread::sleep_for(2s);
        return true;
    });

    CPPUNIT_ASSERT(!alice->connectionManager->isConnecting(bob->id.second->getLongId(), "sip"));

    alice->connectionManager->connectDevice(bob->id.second,
                                            "sip",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    // connectDevice is full async, so isConnecting will be true after a few ms.
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] { return successfullyReceive; }));
    CPPUNIT_ASSERT(alice->connectionManager->isConnecting(bob->id.second->getLongId(), "sip"));
    CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] { return successfullyConnected; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(100)); // Just to wait for the callback to finish
    CPPUNIT_ASSERT(!alice->connectionManager->isConnecting(bob->id.second->getLongId(), "sip"));
}

void
ConnectionManagerTest::testIsConnected()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false, successfullyReceive = false;

    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "sip",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] { return successfullyConnected; }));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100)); // Just to wait for the callback to finish
    CPPUNIT_ASSERT(alice->connectionManager->isConnected(bob->id.second->getLongId()));
}

void
ConnectionManagerTest::testCanSendBeacon()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;

    std::shared_ptr<MultiplexedSocket> aliceSocket, bobSocket;
    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            if (socket && socket->name() == "sip")
                bobSocket = socket->underlyingSocket();
            cv.notify_one();
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "sip",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    aliceSocket = socket->underlyingSocket();
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    // connectDevice is full async, so isConnecting will be true after a few ms.
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return aliceSocket && bobSocket && successfullyConnected; }));
    }
    CPPUNIT_ASSERT(aliceSocket->canSendBeacon());

    // Because onConnectionReady is true before version is sent, we can wait a bit
    // before canSendBeacon is true.
    auto start = std::chrono::steady_clock::now();
    auto aliceCanSendBeacon = false;
    auto bobCanSendBeacon = false;
    do {
        aliceCanSendBeacon = aliceSocket->canSendBeacon();
        bobCanSendBeacon = bobSocket->canSendBeacon();
        if (!bobCanSendBeacon || !aliceCanSendBeacon)
            std::this_thread::sleep_for(1s);
    } while ((not bobCanSendBeacon or not aliceCanSendBeacon) and std::chrono::steady_clock::now() - start < 5s);

    CPPUNIT_ASSERT(bobCanSendBeacon && aliceCanSendBeacon);
}

void
ConnectionManagerTest::testCannotSendBeacon()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;

    std::shared_ptr<MultiplexedSocket> aliceSocket, bobSocket;
    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            if (socket && socket->name() == "sip")
                bobSocket = socket->underlyingSocket();
            cv.notify_one();
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "sip",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    aliceSocket = socket->underlyingSocket();
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    // connectDevice is full async, so isConnecting will be true after a few ms.
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return aliceSocket && bobSocket; }));
    }
    int version = 1412;
    bobSocket->setOnVersionCb([&](auto v) {
        std::lock_guard lock {mtx};
        version = v;
        cv.notify_one();
    });
    aliceSocket->setVersion(0);
    aliceSocket->sendVersion();
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return version == 0; }));
    CPPUNIT_ASSERT(!bobSocket->canSendBeacon());
}

void
ConnectionManagerTest::testConnectivityChangeTriggerBeacon()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;

    std::shared_ptr<MultiplexedSocket> aliceSocket, bobSocket;
    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            if (socket && socket->name() == "sip")
                bobSocket = socket->underlyingSocket();
            cv.notify_one();
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "sip",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    aliceSocket = socket->underlyingSocket();
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    // connectDevice is full async, so isConnecting will be true after a few ms.
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return aliceSocket && bobSocket; }));
    }

    bool hasRequest = false;
    bobSocket->setOnBeaconCb([&](auto p) {
        std::lock_guard lock {mtx};
        if (p)
            hasRequest = true;
        cv.notify_one();
    });
    alice->connectionManager->connectivityChanged();
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 10s, [&] { return hasRequest; }));
}

void
ConnectionManagerTest::testOnNoBeaconTriggersShutdown()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;

    std::shared_ptr<MultiplexedSocket> aliceSocket, bobSocket;
    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lock {mtx};
            if (socket && socket->name() == "sip")
                bobSocket = socket->underlyingSocket();
            cv.notify_one();
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "sip",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lock {mtx};
                                                if (socket) {
                                                    aliceSocket = socket->underlyingSocket();
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    // connectDevice is full async, so isConnecting will be true after a few ms.
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return aliceSocket && bobSocket; }));
    }

    bool isClosed = false;
    aliceSocket->onShutdown([&](const std::error_code& ec) {
        isClosed = true;
        cv.notify_one();
    });
    bobSocket->answerToBeacon(false);
    alice->connectionManager->connectivityChanged();
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 10s, [&] { return isClosed; }));
}

void
ConnectionManagerTest::testShutdownWhileNegotiating()
{
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyReceive = false;
    bool notConnected = false;

    bob->connectionManager->onICERequest([&](const DeviceId&) {
        std::lock_guard lk {mtx};
        successfullyReceive = true;
        cv.notify_one();
        return true;
    });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                notConnected = !socket;
                                                cv.notify_one();
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return successfullyReceive; }));
    }
    // Manager::instance().setAccountActive(alice->id.second, false, true);

    // Just move destruction on another thread.
    // dht::threadpool::io().run([conMgr =std::move(alice->connectionManager)] {});
    alice->connectionManager.reset();
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return notConnected; }));
}

void
ConnectionManagerTest::testShutdownDestroyingManager()
{
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    bob->connectionManager->onChannelRequest([](const auto&, const auto&) { return true; });

    std::condition_variable cv;
    std::shared_ptr<ChannelSocket> receivedSocket;
    bool shutdownCalled = false;

    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                receivedSocket = socket;
                                                cv.notify_one();
                                                receivedSocket->onShutdown([&](const std::error_code& ec) {
                                                    std::lock_guard lk {mtx};
                                                    shutdownCalled = true;
                                                    cv.notify_one();
                                                });
                                            });
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return (bool) receivedSocket; }));
    }
    alice->connectionManager.reset();
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return shutdownCalled; }));
}

void
ConnectionManagerTest::testIgnoreUnexpectedPeerResponseWithoutWait()
{
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    int callbackCount = 0;
    bool successfullyConnected = false;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "test://unexpected-answer",
                                            [&](std::shared_ptr<dhtnet::ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                callbackCount++;
                                                successfullyConnected = socket != nullptr;
                                                cv.notify_one();
                                            });

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] { return callbackCount == 1 && successfullyConnected; }));
    }

    std::string connectionId;
    auto deadline = std::chrono::steady_clock::now() + 5s;
    while (std::chrono::steady_clock::now() < deadline) {
        for (const auto& connection : alice->connectionManager->getConnectionList(bob->id.second->getLongId())) {
            auto status = connection.find("status");
            auto id = connection.find("id");
            if (status != connection.end() && id != connection.end()
                && status->second == std::to_string(static_cast<int>(ConnectionStatus::Connected))) {
                connectionId = id->second;
                break;
            }
        }
        if (!connectionId.empty())
            break;
        std::this_thread::sleep_for(10ms);
    }
    CPPUNIT_ASSERT(!connectionId.empty());

    auto sep = connectionId.find(' ');
    CPPUNIT_ASSERT(sep != std::string::npos);
    auto vid = static_cast<dht::Value::Id>(std::stoull(connectionId.substr(sep + 1)));

    FakePeerConnectionRequest answer;
    answer.id = vid;
    answer.ice_msg = "ufrag\npwd\n";
    answer.isAnswer = true;

    auto value = std::make_shared<dht::Value>(std::move(answer));
    value->user_type = "peer_request";

    auto alicePk = alice->id.first->getSharedPublicKey();
    auto aliceKey = dht::InfoHash::get("peer:" + alice->id.first->getPublicKey().getId().toString());
    bob->dht->putEncrypted(aliceKey, alicePk, value, [](bool) {});

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(!cv.wait_for(lk, 1s, [&] { return callbackCount > 1; }));

    alice->connectionManager.reset();
}

void
ConnectionManagerTest::testGetChannelList()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    std::condition_variable cv;
    bool successfullyConnected = false;
    int receiverConnected = 0;
    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lk {mtx};
            if (socket)
                receiverConnected += 1;
            cv.notify_one();
        });
    std::string channelId;
    alice->connectionManager->connectDevice(bob->id.second,
                                            "git://*",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket) {
                                                    channelId = fmt::format(FMT_COMPILE("{:x}"), socket->channel());
                                                    successfullyConnected = true;
                                                }
                                                cv.notify_one();
                                            });
    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] { return successfullyConnected && receiverConnected == 1; }));
    std::vector<std::map<std::string, std::string>> expectedList = {{{"id", channelId}, {"name", "git://*"}}};
    lk.unlock();
    auto connectionList = alice->connectionManager->getConnectionList();
    CPPUNIT_ASSERT(!connectionList.empty());
    const auto& connectionInfo = connectionList[0];
    auto it = connectionInfo.find("id");
    CPPUNIT_ASSERT(it != connectionInfo.end());
    auto actualList = alice->connectionManager->getChannelList(it->second);
    CPPUNIT_ASSERT(expectedList.size() == actualList.size());
    for (const auto& expectedMap : expectedList) {
        auto it = std::find_if(actualList.begin(), actualList.end(), [&](const auto& actualMap) {
            return actualMap.at("id") == expectedMap.at("id") && actualMap.at("name") == expectedMap.at("name");
        });
        CPPUNIT_ASSERT(it != actualList.end());
        CPPUNIT_ASSERT(it->find("tx") != it->end());
        CPPUNIT_ASSERT(it->find("rx") != it->end());
        CPPUNIT_ASSERT(it->find("created") != it->end());
    }
}

void
ConnectionManagerTest::testChannelTimeout()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool firstConnected = false;
    bool secondConnected = false;
    bool secondEnded = false;
    int receiverConnected = 0;
    std::atomic_int channelRequestsReceived {0};

    // Bob accepts the first channel normally
    bob->connectionManager->onChannelRequest(
        [&](const std::shared_ptr<dht::crypto::Certificate>&, const std::string& name) {
            int req = ++channelRequestsReceived;
            if (req == 1 && name == "channel2") {
                // First attempt at channel2 - block to simulate dead connection
                // Sleep longer than the timeout to ensure timeout triggers
                std::this_thread::sleep_for(std::chrono::seconds(10));
                return true;
            }
            return true;
        });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string& name, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lk {mtx};
            if (socket) {
                receiverConnected += 1;
            }
            cv.notify_one();
        });

    // First connection - should succeed normally
    alice->connectionManager->connectDevice(bob->id.second,
                                            "channel1",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket) {
                                                    firstConnected = true;
                                                }
                                                cv.notify_one();
                                            });

    // Wait for first channel to connect
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return firstConnected && receiverConnected >= 1; }));
    }

    // Now try second channel with a timeout
    ConnectDeviceOptions opts;
    opts.channelTimeout = std::chrono::seconds(2); // 2 second timeout

    channelRequestsReceived = 0;
    auto startTime = std::chrono::steady_clock::now();

    alice->connectionManager->connectDevice(
        bob->id.second,
        "channel2",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            auto elapsed = std::chrono::steady_clock::now() - startTime;
            std::lock_guard lk {mtx};
            secondEnded = true;
            if (socket) {
                secondConnected = true;
            }
            cv.notify_one();
        },
        opts);

    // Wait for timeout to trigger
    {
        std::unique_lock lk {mtx};
        // Must succeed quickly
        CPPUNIT_ASSERT(cv.wait_for(lk, 10s, [&] { return secondEnded; }));
        CPPUNIT_ASSERT(secondConnected);
    }
}

std::shared_ptr<ConnectionManagerTest::ConnectedSockets>
ConnectionManagerTest::connectMultiplexedSockets(const std::string& name)
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    auto sockets = std::make_shared<ConnectedSockets>();

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    bob->connectionManager->onConnectionReady(
        [this, sockets, name](const DeviceId&, const std::string& channelName, std::shared_ptr<ChannelSocket> channel) {
            if (channelName == name && channel) {
                std::lock_guard lk {mtx};
                sockets->remoteChannel = channel;
                sockets->remoteSocket = channel->underlyingSocket();
                sockets->cv.notify_one();
            }
        });

    alice->connectionManager->connectDevice(bob->id.second,
                                            name,
                                            [this, sockets](std::shared_ptr<ChannelSocket> channel, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (channel) {
                                                    sockets->localChannel = channel;
                                                    sockets->localSocket = channel->underlyingSocket();
                                                }
                                                sockets->cv.notify_one();
                                            });

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 30s, [&] { return sockets->localChannel && sockets->remoteChannel; }));
    }

    const auto versionDeadline = std::chrono::steady_clock::now() + 10s;
    while ((!sockets->localSocket->canSendBeacon() || !sockets->remoteSocket->canSendBeacon())
           && std::chrono::steady_clock::now() < versionDeadline)
        std::this_thread::sleep_for(10ms);
    CPPUNIT_ASSERT(sockets->localSocket->canSendBeacon());
    CPPUNIT_ASSERT(sockets->remoteSocket->canSendBeacon());
    return sockets;
}

void
ConnectionManagerTest::verifyChannelRequestTransportFailure(const std::string& requestName,
                                                            MultiplexedSocket::EndpointWriteCb writeCb)
{
    auto sockets = connectMultiplexedSockets("channel1");
    const auto txBytes = sockets->localSocket->txBytes();
    std::atomic_int failedWrites {0};
    sockets->localSocket->setEndpointWriteCallback(
        [&, writeCb = std::move(writeCb)](const uint8_t* data, std::size_t size, std::error_code& ec) {
            ++failedWrites;
            return writeCb(data, size, ec);
        });

    std::atomic_int callbackCount {0};
    bool requestFailed = false;
    ConnectDeviceOptions options;
    options.noNewSocket = true;
    alice->connectionManager->connectDevice(
        bob->id.second,
        requestName,
        [&](std::shared_ptr<ChannelSocket> channel, const DeviceId&) {
            std::lock_guard lk {mtx};
            ++callbackCount;
            requestFailed = !channel;
            sockets->cv.notify_one();
        },
        options);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 10s, [&] { return callbackCount == 1; }));
        CPPUNIT_ASSERT(requestFailed);
    }

    CPPUNIT_ASSERT_EQUAL(1, failedWrites.load());
    CPPUNIT_ASSERT(!sockets->localSocket->isRunning());
    CPPUNIT_ASSERT_EQUAL(txBytes, sockets->localSocket->txBytes());

    auto cleanedUp = [&] {
        return alice->connectionManager->getConnectionList(bob->id.second->getLongId()).empty();
    };
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!cleanedUp() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(10ms);
    CPPUNIT_ASSERT(cleanedUp());
    CPPUNIT_ASSERT_EQUAL(1, callbackCount.load());
}

void
ConnectionManagerTest::testChannelRequestWriteError()
{
    verifyChannelRequestTransportFailure("channel2", [](const uint8_t*, std::size_t, std::error_code& ec) {
        ec = std::make_error_code(std::errc::io_error);
        return std::size_t {0};
    });
}

void
ConnectionManagerTest::testChannelRequestShortWrite()
{
    std::atomic_size_t segmentSize {0};
    const std::string largeName(8192, 's');
    verifyChannelRequestTransportFailure(largeName, [&](const uint8_t*, std::size_t size, std::error_code& ec) {
        segmentSize = size;
        ec.clear();
        return size == 0 ? 0 : size - 1;
    });
    CPPUNIT_ASSERT(segmentSize < largeName.size());
}

void
ConnectionManagerTest::testChannelRequestLocalWriteError()
{
    auto sockets = connectMultiplexedSockets("channel1");
    int healthyShutdowns = 0;
    sockets->localChannel->onShutdown([&, sockets](const std::error_code&) {
        std::lock_guard lk {mtx};
        ++healthyShutdowns;
        sockets->cv.notify_one();
    });

    std::atomic_int callbackCount {0};
    bool requestFailed = false;
    bool failedChannelRemoved = false;
    const std::string oversizedName(static_cast<std::size_t>(UINT16_MAX) + 1, 'x');
    ConnectDeviceOptions options;
    options.noNewSocket = true;
    alice->connectionManager->connectDevice(
        bob->id.second,
        oversizedName,
        [&](std::shared_ptr<ChannelSocket> channel, const DeviceId&) {
            std::lock_guard lk {mtx};
            ++callbackCount;
            requestFailed = !channel;
            failedChannelRemoved = !sockets->localSocket->getChannelByName(oversizedName);
            sockets->cv.notify_one();
        },
        options);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 10s, [&] { return callbackCount == 1; }));
        CPPUNIT_ASSERT(requestFailed);
        CPPUNIT_ASSERT(failedChannelRemoved);
        CPPUNIT_ASSERT_EQUAL(0, healthyShutdowns);
    }

    const auto channelDeadline = std::chrono::steady_clock::now() + 10s;
    while (sockets->localSocket->getChannelByName(oversizedName) && std::chrono::steady_clock::now() < channelDeadline)
        std::this_thread::sleep_for(10ms);

    CPPUNIT_ASSERT(!sockets->localSocket->getChannelByName(oversizedName));
    CPPUNIT_ASSERT(sockets->localSocket->isRunning());
    CPPUNIT_ASSERT_EQUAL(sockets->localChannel, sockets->localSocket->getChannelByName("channel1"));
    CPPUNIT_ASSERT(!alice->connectionManager->getConnectionList(bob->id.second->getLongId()).empty());

    const std::array<uint8_t, 1> data {'x'};
    std::error_code ec;
    CPPUNIT_ASSERT_EQUAL(data.size(), sockets->localChannel->write(data.data(), data.size(), ec));
    CPPUNIT_ASSERT(!ec);

    sockets->localSocket->shutdown();
    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 10s, [&] { return healthyShutdowns == 1; }));
    }
    CPPUNIT_ASSERT_EQUAL(1, callbackCount.load());
}

// Writing from a receive callback used to tear the multiplexed socket down on the very thread
// that was inside the callback, which re-entered the channel and deadlocked.
void
ConnectionManagerTest::testWriteFailureInsideRecvCallback()
{
    auto sockets = connectMultiplexedSockets("channel1");

    std::atomic_int shutdowns {0};
    std::atomic_bool recvReturned {false};
    std::atomic_bool reentrant {false};
    std::atomic<std::thread::id> recvThread {};
    sockets->localChannel->onShutdown([&](const std::error_code&) {
        if (!recvReturned && std::this_thread::get_id() == recvThread.load())
            reentrant = true;
        std::lock_guard lk {mtx};
        ++shutdowns;
        sockets->cv.notify_one();
    });
    sockets->localChannel->setOnRecv([&](const uint8_t*, std::size_t len) -> ssize_t {
        recvThread = std::this_thread::get_id();
        sockets->localSocket->setEndpointWriteCallback([](const uint8_t*, std::size_t, std::error_code& ec) {
            ec = std::make_error_code(std::errc::io_error);
            return std::size_t {0};
        });
        const std::array<uint8_t, 1> data {'x'};
        std::error_code ec;
        sockets->localChannel->write(data.data(), data.size(), ec);
        std::lock_guard lk {mtx};
        recvReturned = true;
        sockets->cv.notify_one();
        return static_cast<ssize_t>(len);
    });

    const std::array<uint8_t, 1> ping {'p'};
    std::error_code ec;
    sockets->remoteChannel->write(ping.data(), ping.size(), ec);
    CPPUNIT_ASSERT(!ec);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 10s, [&] { return recvReturned.load(); }));
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 10s, [&] { return shutdowns == 1; }));
    }
    CPPUNIT_ASSERT(!reentrant.load());
    CPPUNIT_ASSERT(!sockets->localSocket->isRunning());

    // Let the deferred teardown settle and make sure it only ran once.
    std::this_thread::sleep_for(500ms);
    CPPUNIT_ASSERT_EQUAL(1, shutdowns.load());
}

// A peer EOF used to run the channel shutdown handler with socketsMutex held, so a handler
// opening a new channel - the usual reconnect pattern - deadlocked on that mutex.
void
ConnectionManagerTest::testAddChannelFromShutdownCallback()
{
    auto sockets = connectMultiplexedSockets("channel1");

    std::atomic_bool reconnected {false};
    auto socket = sockets->localSocket;
    sockets->localChannel->onShutdown([&, socket](const std::error_code&) {
        auto channel = socket->addChannel("reconnect");
        std::lock_guard lk {mtx};
        reconnected = channel != nullptr;
        sockets->cv.notify_one();
    });

    sockets->remoteChannel->shutdown();

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 10s, [&] { return reconnected.load(); }));
    }
}

// Models ~ChanneledSIPTransport: the shutdown handler clears the receive callback of the very
// channel whose dispatch triggered it, so setOnRecv() must be reentrant for that thread.
void
ConnectionManagerTest::testSetOnRecvFromShutdownCallback()
{
    auto sockets = connectMultiplexedSockets("channel1");

    std::atomic_int shutdowns {0};
    auto channel = sockets->localChannel;
    channel->setOnRecv([](const uint8_t*, std::size_t len) -> ssize_t { return static_cast<ssize_t>(len); });
    channel->onShutdown([&, channel](const std::error_code&) {
        channel->setOnRecv({});
        std::lock_guard lk {mtx};
        ++shutdowns;
        sockets->cv.notify_one();
    });

    sockets->remoteChannel->shutdown();

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 10s, [&] { return shutdowns == 1; }));
    }
}

// A channel torn down because the transport failed must not look like a peer that finished
// sending, otherwise a reader treats truncated data as a complete stream.
void
ConnectionManagerTest::testTransportFailureIsNotEof()
{
    auto sockets = connectMultiplexedSockets("channel1");

    std::error_code shutdownEc;
    std::atomic_bool gotShutdown {false};
    sockets->localChannel->onShutdown([&](const std::error_code& ec) {
        std::lock_guard lk {mtx};
        shutdownEc = ec;
        gotShutdown = true;
        sockets->cv.notify_one();
    });

    sockets->localSocket->setEndpointWriteCallback([](const uint8_t*, std::size_t, std::error_code& ec) {
        ec = std::make_error_code(std::errc::io_error);
        return std::size_t {0};
    });
    const std::array<uint8_t, 1> data {'x'};
    std::error_code ec;
    sockets->localChannel->write(data.data(), data.size(), ec);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(sockets->cv.wait_for(lk, 10s, [&] { return gotShutdown.load(); }));
    }
    CPPUNIT_ASSERT(shutdownEc == std::errc::io_error);

    std::error_code waitEc;
    CPPUNIT_ASSERT_EQUAL(0, sockets->localChannel->waitForData(10s, waitEc));
    CPPUNIT_ASSERT(waitEc != asio::error::eof);
    CPPUNIT_ASSERT(waitEc == std::errc::io_error);
}

void
ConnectionManagerTest::testNewDeviceConnectionCallback()
{
    std::condition_variable cv;
    bool aliceConnected = false;
    bool bobGotNewDevice = false;
    std::shared_ptr<dht::crypto::Certificate> receivedCert;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    bob->connectionManager->onNewDeviceConnection([&](const std::shared_ptr<dht::crypto::Certificate>& cert) {
        std::lock_guard lk {mtx};
        receivedCert = cert;
        bobGotNewDevice = true;
        cv.notify_one();
    });

    alice->connectionManager->connectDevice(bob->id.second,
                                            "dummyName",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket)
                                                    aliceConnected = true;
                                                cv.notify_one();
                                            });

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return aliceConnected && bobGotNewDevice; }));
    CPPUNIT_ASSERT(receivedCert);
    CPPUNIT_ASSERT(receivedCert->getLongId() == alice->id.second->getLongId());
}

void
ConnectionManagerTest::testNewDeviceConnectionCallbackOnlyOnce()
{
    std::condition_variable cv;
    int aliceConnected = 0;
    int bobGotNewDevice = 0;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    bob->connectionManager->onNewDeviceConnection([&](const std::shared_ptr<dht::crypto::Certificate>&) {
        std::lock_guard lk {mtx};
        bobGotNewDevice++;
        cv.notify_one();
    });

    // First channel
    alice->connectionManager->connectDevice(bob->id.second,
                                            "channel1",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket)
                                                    aliceConnected++;
                                                cv.notify_one();
                                            });

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return aliceConnected >= 1 && bobGotNewDevice == 1; }));
    }

    // Second channel to the same device — callback must NOT fire again
    alice->connectionManager->connectDevice(bob->id.second,
                                            "channel2",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                if (socket)
                                                    aliceConnected++;
                                                cv.notify_one();
                                            });

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return aliceConnected >= 2; }));
        // Give a small window for any spurious callback
        lk.unlock();
        std::this_thread::sleep_for(200ms);
        lk.lock();
        CPPUNIT_ASSERT_EQUAL(1, bobGotNewDevice);
    }
}

void
ConnectionManagerTest::testConnectDeviceWithOptions()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool successfullyConnected = false;
    bool receiverConnected = false;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            std::lock_guard lk {mtx};
            if (socket)
                receiverConnected = true;
            cv.notify_one();
        });

    ConnectDeviceOptions opts;
    opts.noNewSocket = false;
    opts.forceNewSocket = false;
    opts.uniqueName = false;
    opts.connType = "test";

    alice->connectionManager->connectDevice(
        bob->id.second,
        "testChannel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            if (socket) {
                successfullyConnected = true;
            }
            cv.notify_one();
        },
        opts);

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return successfullyConnected && receiverConnected; }));
}

void
ConnectionManagerTest::testChannelReadyCallbackNotUnderLock()
{
    // Verify that after the sendChannelRequest refactor, multiple channel
    // callbacks are executed correctly and the connection manager doesn't
    // deadlock (callbacks run outside the DeviceInfo lock).
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    std::atomic_int aliceConnected {0};
    std::atomic_int receiverConnected {0};
    constexpr int numChannels = 5;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    bob->connectionManager->onConnectionReady(
        [&](const DeviceId&, const std::string&, std::shared_ptr<ChannelSocket> socket) {
            if (socket) {
                receiverConnected++;
                cv.notify_one();
            }
        });

    for (int i = 0; i < numChannels; i++) {
        alice->connectionManager->connectDevice(bob->id.second,
                                                "channel" + std::to_string(i),
                                                [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                    if (socket) {
                                                        aliceConnected++;
                                                        cv.notify_one();
                                                    }
                                                });
    }

    std::unique_lock lk {mtx};
    CPPUNIT_ASSERT(
        cv.wait_for(lk, 60s, [&] { return aliceConnected >= numChannels && receiverConnected >= numChannels; }));
    CPPUNIT_ASSERT_EQUAL(numChannels, aliceConnected.load());
    CPPUNIT_ASSERT_EQUAL(numChannels, receiverConnected.load());
}

void
ConnectionManagerTest::testUniqueNameReturnsSameChannel()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool firstConnected = false;
    bool secondConnected = false;
    std::shared_ptr<ChannelSocket> firstSocket;
    std::shared_ptr<ChannelSocket> secondSocket;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    // First connection with uniqueName
    ConnectDeviceOptions opts;
    opts.uniqueName = true;

    alice->connectionManager->connectDevice(
        bob->id.second,
        "unique-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            firstSocket = socket;
            firstConnected = true;
            cv.notify_one();
        },
        opts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return firstConnected; }));
        CPPUNIT_ASSERT(firstSocket);
    }

    // Second connection with the same uniqueName — should return the same channel
    alice->connectionManager->connectDevice(
        bob->id.second,
        "unique-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            secondSocket = socket;
            secondConnected = true;
            cv.notify_one();
        },
        opts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return secondConnected; }));
        CPPUNIT_ASSERT(secondSocket);
        // Both calls should return the same channel instance
        CPPUNIT_ASSERT_EQUAL(firstSocket->channel(), secondSocket->channel());
    }
}

void
ConnectionManagerTest::testIgnoreConnectedSocketsCreatesNewSocket()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });
    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    std::condition_variable cv;
    std::shared_ptr<ChannelSocket> firstSocket, forcedSocket, replacementSocket;
    auto connect = [&](const std::string& name,
                       const ConnectDeviceOptions& options,
                       std::shared_ptr<ChannelSocket>& result) {
        alice->connectionManager->connectDevice(
            bob->id.second,
            name,
            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                std::lock_guard lk {mtx};
                result = socket;
                cv.notify_one();
            },
            options);
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return result != nullptr; }));
    };

    connect("first", {}, firstSocket);
    // Not waiting for a pending connection does not discard a connected one.
    connect("forced", {.forceNewSocket = true}, forcedSocket);
    CPPUNIT_ASSERT(firstSocket->underlyingSocket() == forcedSocket->underlyingSocket());

    connect("replacement", {.forceNewSocket = true, .ignoreConnectedSockets = true}, replacementSocket);
    CPPUNIT_ASSERT(firstSocket->underlyingSocket() != replacementSocket->underlyingSocket());

    // Ignoring connected sockets is enough to negotiate a new one.
    std::shared_ptr<ChannelSocket> ignoringSocket;
    connect("ignoring", {.ignoreConnectedSockets = true}, ignoringSocket);
    CPPUNIT_ASSERT(ignoringSocket->underlyingSocket() != firstSocket->underlyingSocket());
    CPPUNIT_ASSERT(ignoringSocket->underlyingSocket() != replacementSocket->underlyingSocket());
}

void
ConnectionManagerTest::testIgnoreConnectedSocketsBypassesPendingSocket()
{
    struct Pending
    {
        std::mutex mutex;
        std::condition_variable cv;
        bool firstRequestReceived {false};
        bool releaseFirst {false};
        std::shared_ptr<ChannelSocket> first;
        std::shared_ptr<ChannelSocket> replacement;
    };
    auto pending = std::make_shared<Pending>();
    bob->connectionManager->onICERequest([pending](const DeviceId&) {
        std::unique_lock lock(pending->mutex);
        if (not pending->firstRequestReceived) {
            pending->firstRequestReceived = true;
            pending->cv.notify_all();
            pending->cv.wait_for(lock, 10s, [&] { return pending->releaseFirst; });
        }
        return true;
    });
    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    auto connect = [&](const std::string& name, const ConnectDeviceOptions& options,
                       std::shared_ptr<ChannelSocket> Pending::* result) {
        alice->connectionManager->connectDevice(
            bob->id.second,
            name,
            [pending, result](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                std::lock_guard lock(pending->mutex);
                pending.get()->*result = std::move(socket);
                pending->cv.notify_all();
            },
            options);
    };
    connect("first", {}, &Pending::first);
    {
        std::unique_lock lock(pending->mutex);
        CPPUNIT_ASSERT(pending->cv.wait_for(lock, 10s, [&] { return pending->firstRequestReceived; }));
    }
    connect("replacement", {.ignoreConnectedSockets = true}, &Pending::replacement);
    auto deadline = std::chrono::steady_clock::now() + 5s;
    while (not alice->connectionManager->isConnecting(bob->id.second->getLongId(), "replacement")
           and std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(10ms);
    bool replacementPending = alice->connectionManager->isConnecting(bob->id.second->getLongId(), "replacement");
    {
        std::lock_guard lock(pending->mutex);
        pending->releaseFirst = true;
        pending->cv.notify_all();
    }
    CPPUNIT_ASSERT(replacementPending);
    std::unique_lock lock(pending->mutex);
    CPPUNIT_ASSERT(pending->cv.wait_for(lock, 30s, [&] { return pending->first and pending->replacement; }));
    CPPUNIT_ASSERT(pending->first->underlyingSocket() != pending->replacement->underlyingSocket());
}

void
ConnectionManagerTest::testPublishedAddressReset()
{
    auto& manager = *alice->connectionManager;
    manager.setPublishedAddress(IpAddr("192.0.2.1"));
    manager.setPublishedAddress(IpAddr("2001:db8::1"));
    CPPUNIT_ASSERT(manager.getPublishedIpAddress(AF_INET));
    CPPUNIT_ASSERT(manager.getPublishedIpAddress(AF_INET6));

    manager.setPublishedAddress({});
    CPPUNIT_ASSERT(not manager.getPublishedIpAddress(AF_INET));
    CPPUNIT_ASSERT(not manager.getPublishedIpAddress(AF_INET6));
}

void
ConnectionManagerTest::testUniqueNameDifferentFromNormal()
{
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    std::condition_variable cv;
    bool firstConnected = false;
    bool secondConnected = false;
    std::shared_ptr<ChannelSocket> firstSocket;
    std::shared_ptr<ChannelSocket> secondSocket;

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    // First connection without uniqueName
    alice->connectionManager->connectDevice(bob->id.second,
                                            "normal-channel",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                firstSocket = socket;
                                                firstConnected = true;
                                                cv.notify_one();
                                            });

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return firstConnected; }));
        CPPUNIT_ASSERT(firstSocket);
    }

    // Second connection with the same name, still without uniqueName — should create a new channel
    alice->connectionManager->connectDevice(bob->id.second,
                                            "normal-channel",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                secondSocket = socket;
                                                secondConnected = true;
                                                cv.notify_one();
                                            });

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return secondConnected; }));
        CPPUNIT_ASSERT(secondSocket);
        // Without uniqueName, two calls create different channel instances
        CPPUNIT_ASSERT(firstSocket->channel() != secondSocket->channel());
    }
}

void
ConnectionManagerTest::testUniqueNameManyCallsSameChannel()
{
    // Aggressively fire many connectDevice calls with uniqueName=true,
    // starting before the connection is established and continuing after.
    // All callbacks must receive the exact same channel instance.
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    constexpr int N = 20;
    std::condition_variable cv;
    std::atomic_int completed {0};
    std::vector<std::shared_ptr<ChannelSocket>> sockets(N);

    ConnectDeviceOptions opts;
    opts.uniqueName = true;

    // Fire all N calls as fast as possible — some will land before connection,
    // some during ICE negotiation, some after the channel is created.
    for (int i = 0; i < N; i++) {
        alice->connectionManager->connectDevice(
            bob->id.second,
            "aggressive-unique",
            [&, i](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                std::lock_guard lk {mtx};
                sockets[i] = socket;
                completed++;
                cv.notify_one();
            },
            opts);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] { return completed >= N; }));
    }

    // All must have received a valid socket
    for (int i = 0; i < N; i++) {
        CPPUNIT_ASSERT(sockets[i]);
    }
    // All must be the exact same channel
    auto expectedChannel = sockets[0]->channel();
    for (int i = 1; i < N; i++) {
        CPPUNIT_ASSERT_EQUAL(expectedChannel, sockets[i]->channel());
    }
}

void
ConnectionManagerTest::testUniqueNameBothSides()
{
    // Both alice and bob open channels with uniqueName=true and the same name.
    // Each side should get its own channel instance consistently.
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });
    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });
    alice->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    std::condition_variable cv;
    std::shared_ptr<ChannelSocket> aliceSocket1, aliceSocket2;
    std::shared_ptr<ChannelSocket> bobSocket1, bobSocket2;
    std::atomic_int completed {0};

    ConnectDeviceOptions opts;
    opts.uniqueName = true;

    // Alice opens a uniqueName channel to bob
    alice->connectionManager->connectDevice(
        bob->id.second,
        "shared-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            aliceSocket1 = socket;
            completed++;
            cv.notify_one();
        },
        opts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return completed >= 1; }));
        CPPUNIT_ASSERT(aliceSocket1);
    }

    // Bob opens a uniqueName channel to alice with the same name
    bob->connectionManager->connectDevice(
        alice->id.second,
        "shared-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            bobSocket1 = socket;
            completed++;
            cv.notify_one();
        },
        opts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return completed >= 2; }));
        CPPUNIT_ASSERT(bobSocket1);
    }

    // Alice again — should get same channel
    alice->connectionManager->connectDevice(
        bob->id.second,
        "shared-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            aliceSocket2 = socket;
            completed++;
            cv.notify_one();
        },
        opts);

    // Bob again — should get same channel
    bob->connectionManager->connectDevice(
        alice->id.second,
        "shared-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            bobSocket2 = socket;
            completed++;
            cv.notify_one();
        },
        opts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return completed >= 4; }));
        CPPUNIT_ASSERT(aliceSocket2);
        CPPUNIT_ASSERT(bobSocket2);
        // Repeat calls on same side return the same instance
        CPPUNIT_ASSERT_EQUAL(aliceSocket1->channel(), aliceSocket2->channel());
        CPPUNIT_ASSERT_EQUAL(bobSocket1->channel(), bobSocket2->channel());
    }
}

void
ConnectionManagerTest::testUniqueNameDistinctNames()
{
    // uniqueName channels with different names should each get distinct channels.
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    std::condition_variable cv;
    std::shared_ptr<ChannelSocket> socketA, socketB, socketC;
    std::atomic_int completed {0};

    ConnectDeviceOptions opts;
    opts.uniqueName = true;

    alice->connectionManager->connectDevice(
        bob->id.second,
        "unique-alpha",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            socketA = socket;
            completed++;
            cv.notify_one();
        },
        opts);

    alice->connectionManager->connectDevice(
        bob->id.second,
        "unique-beta",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            socketB = socket;
            completed++;
            cv.notify_one();
        },
        opts);

    alice->connectionManager->connectDevice(
        bob->id.second,
        "unique-gamma",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            socketC = socket;
            completed++;
            cv.notify_one();
        },
        opts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 60s, [&] { return completed >= 3; }));
        CPPUNIT_ASSERT(socketA);
        CPPUNIT_ASSERT(socketB);
        CPPUNIT_ASSERT(socketC);
        // All three should be different channels
        CPPUNIT_ASSERT(socketA->channel() != socketB->channel());
        CPPUNIT_ASSERT(socketA->channel() != socketC->channel());
        CPPUNIT_ASSERT(socketB->channel() != socketC->channel());
    }
}

void
ConnectionManagerTest::testUniqueNameMixedWithNormal()
{
    // A uniqueName channel and a non-uniqueName channel with the same name
    // should NOT share channels — the normal call must create a new one.
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    std::condition_variable cv;
    std::shared_ptr<ChannelSocket> uniqueSocket, normalSocket;
    std::atomic_int completed {0};

    ConnectDeviceOptions uniqueOpts;
    uniqueOpts.uniqueName = true;

    // First: open with uniqueName
    alice->connectionManager->connectDevice(
        bob->id.second,
        "mixed-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            uniqueSocket = socket;
            completed++;
            cv.notify_one();
        },
        uniqueOpts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return completed >= 1; }));
        CPPUNIT_ASSERT(uniqueSocket);
    }

    // Second: open with the same name but without uniqueName — should create a new channel
    alice->connectionManager->connectDevice(bob->id.second,
                                            "mixed-channel",
                                            [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
                                                std::lock_guard lk {mtx};
                                                normalSocket = socket;
                                                completed++;
                                                cv.notify_one();
                                            });

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return completed >= 2; }));
        CPPUNIT_ASSERT(normalSocket);
        CPPUNIT_ASSERT(uniqueSocket->channel() != normalSocket->channel());
    }
}

void
ConnectionManagerTest::testUniqueNameAfterChannelShutdown()
{
    // Open a uniqueName channel, shut it down, then open again.
    // After shutdown, the channel is removed from the socket, so a new one should be created.
    bob->connectionManager->onICERequest([](const DeviceId&) { return true; });
    alice->connectionManager->onICERequest([](const DeviceId&) { return true; });

    bob->connectionManager->onChannelRequest(
        [](const std::shared_ptr<dht::crypto::Certificate>&, const std::string&) { return true; });

    std::condition_variable cv;
    std::shared_ptr<ChannelSocket> firstSocket, secondSocket;
    bool firstConnected = false;
    bool firstShutdownDone = false;
    bool secondConnected = false;

    ConnectDeviceOptions opts;
    opts.uniqueName = true;

    // Open channel
    alice->connectionManager->connectDevice(
        bob->id.second,
        "reopen-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            firstSocket = socket;
            firstConnected = true;
            cv.notify_one();
        },
        opts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return firstConnected; }));
        CPPUNIT_ASSERT(firstSocket);
    }

    auto firstChannel = firstSocket->channel();

    // Shut it down and wait for shutdown to complete
    firstSocket->onShutdown([&](const std::error_code&) {
        std::lock_guard lk {mtx};
        firstShutdownDone = true;
        cv.notify_one();
    });
    firstSocket->shutdown();

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return firstShutdownDone; }));
    }

    // Give time for the channel to be removed from the socket's internal map
    std::this_thread::sleep_for(200ms);

    // Re-open with uniqueName — should get a new channel since the old one is gone
    alice->connectionManager->connectDevice(
        bob->id.second,
        "reopen-channel",
        [&](std::shared_ptr<ChannelSocket> socket, const DeviceId&) {
            std::lock_guard lk {mtx};
            secondSocket = socket;
            secondConnected = true;
            cv.notify_one();
        },
        opts);

    {
        std::unique_lock lk {mtx};
        CPPUNIT_ASSERT(cv.wait_for(lk, 30s, [&] { return secondConnected; }));
        CPPUNIT_ASSERT(secondSocket);
        // Should be a different channel since the first was shut down
        CPPUNIT_ASSERT(firstChannel != secondSocket->channel());
    }
}

} // namespace test
} // namespace dhtnet

JAMI_TEST_RUNNER(dhtnet::test::ConnectionManagerTest::name())
