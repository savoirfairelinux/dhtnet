/*
 * Copyright (C) 2026 Savoir-faire Linux Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
#include "tls_session.h"
#include "test_runner.h"

#include <cppunit/TestAssert.h>
#include <cppunit/TestFixture.h>
#include <cppunit/extensions/HelperMacros.h>
#include <opendht/log.h>
#include <asio/local/connect_pair.hpp>
#include <asio/local/stream_protocol.hpp>

#include <cerrno>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <type_traits>
#include <poll.h>

namespace dhtnet::test {
namespace {

class SilentDatagramSocket final : public GenericSocket<uint8_t>
{
public:
    explicit SilentDatagramSocket(bool initiator)
        : initiator_(initiator)
    {}

    void setOnRecv(RecvCb&&) override {}
    bool isReliable() const override { return false; }
    bool isInitiator() const override { return initiator_; }
    int maxPayload() const override { return 1200; }
    int waitForData(std::chrono::milliseconds, std::error_code& ec) const override
    {
        ec = std::make_error_code(std::errc::operation_not_supported);
        return -1;
    }
    std::size_t write(const uint8_t*, std::size_t len, std::error_code& ec) override
    {
        ec.clear();
        return len;
    }
    std::size_t read(uint8_t*, std::size_t, std::error_code& ec) override
    {
        ec = std::make_error_code(std::errc::operation_not_supported);
        return 0;
    }

private:
    bool initiator_;
};

using StreamSocket = asio::local::stream_protocol::socket;

class LocalStreamSocket final : public GenericSocket<uint8_t>
{
public:
    LocalStreamSocket(StreamSocket&& socket, bool initiator)
        : socket_(std::move(socket))
        , fd_(socket_.native_handle())
        , initiator_(initiator)
    {}

    void setOnRecv(RecvCb&&) override {}
    bool isReliable() const override { return true; }
    bool isInitiator() const override { return initiator_; }
    int maxPayload() const override { return 0; }
    int waitForData(std::chrono::milliseconds timeout, std::error_code& ec) const override
    {
        pollfd fd {fd_, POLLIN, 0};
        const auto ret = poll(&fd, 1, static_cast<int>(timeout.count()));
        if (ret < 0)
            ec.assign(errno, std::system_category());
        else
            ec.clear();
        return ret;
    }
    std::size_t write(const uint8_t* data, std::size_t len, std::error_code& ec) override
    {
        return socket_.write_some(asio::buffer(data, len), ec);
    }
    std::size_t read(uint8_t* data, std::size_t len, std::error_code& ec) override
    {
        const auto size = socket_.read_some(asio::buffer(data, len), ec);
        if (ec == asio::error::eof)
            ec.clear();
        return size;
    }

private:
    StreamSocket socket_;
    const int fd_;
    const bool initiator_;
};

void
checkGnuTls(int ret)
{
    CPPUNIT_ASSERT_EQUAL_MESSAGE(gnutls_strerror(ret), GNUTLS_E_SUCCESS, ret);
}

} // namespace

class TlsSessionTest : public CppUnit::TestFixture
{
public:
    static std::string name() { return "tls_session"; }
    void tearDown() override { std::filesystem::remove_all(testDir_); }

private:
    std::filesystem::path testDir_;
    void negotiatesClassicalFallback()
    {
        checkTlsGroup("NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519", GNUTLS_GROUP_X25519);
    }

    void negotiatesHybridGroup()
    {
        const auto hybrid = gnutls_group_get_id("X25519-MLKEM768");
        if (hybrid == GNUTLS_GROUP_INVALID)
            return;

        // Older GnuTLS servers can ignore hybrid groups when a peer also proposes EC but not FFDHE.
        std::string priority = "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519-MLKEM768";
        if (gnutls_check_version("3.8.14"))
            priority += ":+GROUP-X25519";
        checkTlsGroup(priority.c_str(), hybrid);
    }

    void checkTlsGroup(const char* peerPriority, gnutls_group_t expected)
    {
        using namespace std::chrono_literals;
        const auto identity = dht::crypto::generateEcIdentity("tls-group-test", {}, false);
        const auto logger = dht::log::getStdLogger();
        testDir_ = std::filesystem::temp_directory_path() / ("dhtnet-tls-group-" + identity.second->getId().toString());
        tls::CertificateStore store(testDir_, logger);
        auto io = std::make_shared<asio::io_context>();
        const tls::TlsParams params {{}, {}, identity.second, identity.first, store, 3s, {}, io, logger, {}};

        gnutls_certificate_credentials_t rawCredentials {};
        checkGnuTls(gnutls_certificate_allocate_credentials(&rawCredentials));
        std::unique_ptr<std::remove_pointer_t<gnutls_certificate_credentials_t>,
                        decltype(&gnutls_certificate_free_credentials)>
            credentials(rawCredentials, gnutls_certificate_free_credentials);
        auto cert = identity.second->cert;
        checkGnuTls(gnutls_certificate_set_x509_key(credentials.get(), &cert, 1, identity.first->x509_key));

        for (const bool initiator : {true, false}) {
            std::mutex mutex;
            std::condition_variable cv;
            auto state = tls::TlsSessionState::NONE;
            const tls::TlsSession::TlsSessionCallbacks callbacks {
                [&](tls::TlsSessionState next) {
                    std::lock_guard lock(mutex);
                    state = next;
                    cv.notify_one();
                },
                {},
                {},
                {},
            };
            std::optional<tls::TlsSession> session; // Close the peer socket first if an assertion fails.
            StreamSocket local(*io), remote(*io);
            asio::local::connect_pair(local, remote);
#ifdef SO_NOSIGPIPE
            const int enabled = 1;
            for (const int fd : {local.native_handle(), remote.native_handle()})
                CPPUNIT_ASSERT_EQUAL(0, setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)));
#endif

            gnutls_session_t rawPeer {};
            checkGnuTls(gnutls_init(&rawPeer, initiator ? GNUTLS_SERVER : GNUTLS_CLIENT));
            using PeerSession = std::unique_ptr<std::remove_pointer_t<gnutls_session_t>, decltype(&gnutls_deinit)>;
            PeerSession peer(rawPeer, gnutls_deinit);
            checkGnuTls(gnutls_priority_set_direct(peer.get(), peerPriority, nullptr));
            checkGnuTls(gnutls_credentials_set(peer.get(), GNUTLS_CRD_CERTIFICATE, credentials.get()));
            if (initiator)
                gnutls_certificate_server_set_request(peer.get(), GNUTLS_CERT_REQUIRE);
            gnutls_transport_set_int(peer.get(), remote.native_handle());
            gnutls_handshake_set_timeout(peer.get(), 3000);

            session.emplace(std::make_unique<LocalStreamSocket>(std::move(local), initiator),
                            params,
                            callbacks,
                            initiator);
            checkGnuTls(gnutls_handshake(peer.get()));
            {
                std::unique_lock lock(mutex);
                CPPUNIT_ASSERT(cv.wait_for(lock, 3s, [&] {
                    return state == tls::TlsSessionState::ESTABLISHED || state == tls::TlsSessionState::SHUTDOWN;
                }));
                CPPUNIT_ASSERT(state == tls::TlsSessionState::ESTABLISHED);
            }
            CPPUNIT_ASSERT_EQUAL(expected, gnutls_group_get(peer.get()));
            checkGnuTls(gnutls_bye(peer.get(), GNUTLS_SHUT_WR));
            session.reset();
        }
    }

    void shutdownInterruptsCookieWait() { checkShutdown(false); }
    void shutdownInterruptsHandshake() { checkShutdown(true); }
    void checkShutdown(bool initiator)
    {
        using namespace std::chrono_literals;
        const auto identity = dht::crypto::generateEcIdentity("tls-shutdown-test");
        const auto logger = dht::log::getStdLogger();
        testDir_ = std::filesystem::temp_directory_path()
                   / ("dhtnet-tls-shutdown-" + identity.second->getId().toString());
        tls::CertificateStore store(testDir_, logger);
        tls::TlsParams params {{},
                               {},
                               identity.second,
                               identity.first,
                               store,
                               40s,
                               {},
                               std::make_shared<asio::io_context>(),
                               logger,
                               "SRTP_AES128_CM_HMAC_SHA1_80"};
        std::mutex mutex;
        std::condition_variable cv;
        auto state = tls::TlsSessionState::NONE;
        tls::TlsSession::TlsSessionCallbacks callbacks {
            [&](tls::TlsSessionState next) {
                std::lock_guard lock(mutex);
                state = next;
                cv.notify_one();
            },
            {},
            {},
            {},
        };
        tls::TlsSession session(std::make_unique<SilentDatagramSocket>(initiator), params, callbacks, false);
        {
            std::unique_lock lock(mutex);
            const auto expected = initiator ? tls::TlsSessionState::HANDSHAKE : tls::TlsSessionState::COOKIE;
            CPPUNIT_ASSERT(cv.wait_for(lock, 3s, [&] { return state == expected; }));
        }
        const auto begin = std::chrono::steady_clock::now();
        session.shutdown();
        {
            std::unique_lock lock(mutex);
            CPPUNIT_ASSERT(cv.wait_for(lock, 100ms, [&] { return state == tls::TlsSessionState::SHUTDOWN; }));
        }
        CPPUNIT_ASSERT(std::chrono::steady_clock::now() - begin < 100ms);
    }

    CPPUNIT_TEST_SUITE(TlsSessionTest);
    CPPUNIT_TEST(negotiatesClassicalFallback);
    CPPUNIT_TEST(negotiatesHybridGroup);
    CPPUNIT_TEST(shutdownInterruptsCookieWait);
    CPPUNIT_TEST(shutdownInterruptsHandshake);
    CPPUNIT_TEST_SUITE_END();
};

CPPUNIT_TEST_SUITE_NAMED_REGISTRATION(TlsSessionTest, TlsSessionTest::name());
} // namespace dhtnet::test

JAMI_TEST_RUNNER(dhtnet::test::TlsSessionTest::name());
