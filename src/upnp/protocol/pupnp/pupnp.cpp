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
#include "pupnp.h"

#include <cstdint>
#include "string_utils.h"

#include <opendht/http.h>

#ifndef _WIN32
#include <ifaddrs.h>
#endif

namespace dhtnet {
namespace upnp {

// UPnP device descriptions.
constexpr static const char* UPNP_ROOT_DEVICE = "upnp:rootdevice";
constexpr static const char* UPNP_IGD_DEVICE = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
constexpr static const char* UPNP_WAN_DEVICE = "urn:schemas-upnp-org:device:WANDevice:1";
constexpr static const char* UPNP_WANCON_DEVICE = "urn:schemas-upnp-org:device:WANConnectionDevice:1";
constexpr static const char* UPNP_WANIP_SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1";
constexpr static const char* UPNP_WANPPP_SERVICE = "urn:schemas-upnp-org:service:WANPPPConnection:1";
// UPnP v2 support
constexpr static const char* UPNP_IGD_DEVICE_V2 = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
constexpr static const char* UPNP_WANIP_SERVICE_V2 = "urn:schemas-upnp-org:service:WANIPConnection:2";
constexpr static const char* UPNP_WANPPP_SERVICE_V2 = "urn:schemas-upnp-org:service:WANPPPConnection:2";

// Action identifiers.
constexpr static const char* ACTION_ADD_PORT_MAPPING {"AddPortMapping"};
constexpr static const char* ACTION_DELETE_PORT_MAPPING {"DeletePortMapping"};
constexpr static const char* ACTION_GET_SPECIFIC_PORT_MAPPING_ENTRY {"GetSpecificPortMappingEntry"};
constexpr static const char* ACTION_GET_GENERIC_PORT_MAPPING_ENTRY {"GetGenericPortMappingEntry"};
constexpr static const char* ACTION_GET_STATUS_INFO {"GetStatusInfo"};
constexpr static const char* ACTION_GET_EXTERNAL_IP_ADDRESS {"GetExternalIPAddress"};

// Error codes returned by router when attempting to remove ports.
constexpr static int ARRAY_IDX_INVALID = 713;
constexpr static int NO_SUCH_ENTRY_IN_ARRAY = 714;
constexpr static int CONFLICT_IN_MAPPING = 718;

// NewPortMappingIndex is a 16-bit unsigned integer.
constexpr static unsigned int MAX_MAPPING_ENTRIES {65536};

// Max number of IGD search attempts before failure.
constexpr static unsigned int PUPNP_MAX_RESTART_SEARCH_RETRIES {3};
// Maximum random response delay advertised in the SSDP M-SEARCH request.
constexpr static unsigned int SEARCH_TIMEOUT {5};
// Keep retries outside the 10 s discovery window while minimizing recovery delay.
constexpr static auto PUPNP_SEARCH_RETRY_UNIT {std::chrono::seconds(11)};

struct IXML_NodeListDestructor
{
    void operator()(IXML_NodeList* p) const { ixmlNodeList_free(p); }
};
using XMLNodeList = std::unique_ptr<IXML_NodeList, IXML_NodeListDestructor>;
struct IXML_DocumentDestructor
{
    void operator()(IXML_Document* p) const { ixmlDocument_free(p); }
};
using XMLDocument = std::unique_ptr<IXML_Document, IXML_DocumentDestructor>;

// libupnp may deliver queued callbacks after unregistering. Cookies are opaque
// registration IDs, not object pointers, so a stale callback cannot access an
// old object or a subsequent registration of the same object.
static std::mutex clientCookiesMutex;
static std::uintptr_t nextClientCookie {0};
static std::map<void*, std::weak_ptr<PUPnP>> clientCookies;

static std::shared_ptr<PUPnP>
getClientForCookie(void* cookie)
{
    std::lock_guard lock(clientCookiesMutex);
    auto it = clientCookies.find(cookie);
    return it == clientCookies.end() ? nullptr : it->second.lock();
}

// Helper functions for xml parsing.
static std::string_view
getElementText(IXML_Node* node)
{
    if (node) {
        if (IXML_Node* textNode = ixmlNode_getFirstChild(node))
            if (const char* value = ixmlNode_getNodeValue(textNode))
                return std::string_view(value);
    }
    return {};
}

static std::string_view
getFirstDocItem(IXML_Document* doc, const char* item)
{
    if (auto nodeList = XMLNodeList(ixmlDocument_getElementsByTagName(doc, item))) {
        // If there are several nodes which match the tag, we only want the first one.
        return getElementText(ixmlNodeList_item(nodeList.get(), 0));
    }
    return {};
}

static std::string_view
getFirstElementItem(IXML_Element* element, const char* item)
{
    if (auto nodeList = XMLNodeList(ixmlElement_getElementsByTagName(element, item))) {
        // If there are several nodes which match the tag, we only want the first one.
        return getElementText(ixmlNodeList_item(nodeList.get(), 0));
    }
    return {};
}

static bool
errorOnResponse(IXML_Document* doc, const std::shared_ptr<dht::log::Logger>& logger)
{
    if (not doc)
        return true;

    auto errorCode = getFirstDocItem(doc, "errorCode");
    if (not errorCode.empty()) {
        auto errorDescription = getFirstDocItem(doc, "errorDescription");
        if (logger)
            logger->warn("PUPnP: Response contains error: {:s}: {:s}", errorCode, errorDescription);
        return true;
    }
    return false;
}

// Name of the interface that owns addr, or empty if unknown.
static std::string
getInterfaceName(const IpAddr& addr)
{
    std::string name;
#ifndef _WIN32
    struct ifaddrs* ifap;
    if (getifaddrs(&ifap) != 0)
        return name;
    for (auto ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (not ifa->ifa_addr or ifa->ifa_addr->sa_family != addr.getFamily())
            continue;
        if (IpAddr(*ifa->ifa_addr) == addr) {
            name = ifa->ifa_name;
            break;
        }
    }
    freeifaddrs(ifap);
#else
    (void) addr;
#endif
    return name;
}

// Local address the kernel would use to reach dest, or an empty address if unknown.
static IpAddr
getSourceAddress(IpAddr dest)
{
    IpAddr src;
    dest.setPort(1900);
    auto sock = socket(dest.getFamily(), SOCK_DGRAM, 0);
    if (sock == INVALID_SOCKET)
        return src;
    sockaddr_storage ss {};
    socklen_t len = sizeof(ss);
    if (connect(sock, dest, dest.getLength()) == 0 and getsockname(sock, (sockaddr*) &ss, &len) == 0)
        src = IpAddr(ss);
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
    return src;
}

// UPnP class implementation

PUPnP::PUPnP(const std::shared_ptr<asio::io_context>& ctx, const std::shared_ptr<dht::log::Logger>& logger)
    : UPnPProtocol(logger)
    , ioContext(ctx)
    , searchForIgdTimer_(*ctx)
    , ongoingOpsThreadPool_(1, 64)
{
    if (logger_)
        logger_->debug("PUPnP: Creating instance [{}]…", fmt::ptr(this));
}

PUPnP::~PUPnP()
{
    if (logger_)
        logger_->debug("PUPnP: Instance [{}] destroyed", fmt::ptr(this));
}

void
PUPnP::initUpnpLib()
{
    assert(not initialized_);
    // libupnp must listen where mappings will point to (NewInternalClient is the host address).
    auto hostAddr = getHostAddress();
    auto ifName = getInterfaceName(hostAddr);
    if (ifName.empty())
        ifName = ip_utils::getHostName().interface;
    if (logger_)
        logger_->debug("PUPnP: Initializing libupnp on interface '{}' for host address {}", ifName, hostAddr.toString());
    int upnp_err = UpnpInit2(ifName.empty() ? nullptr : ifName.c_str(), 0);
    if (upnp_err != UPNP_E_SUCCESS) {
        if (upnp_err == UPNP_E_INIT) {
            if (logger_)
                logger_->warn("PUPnP: libupnp already initialized");
            initialized_ = true;
            return;
        } else {
            if (logger_)
                logger_->error("PUPnP: Unable to initialize libupnp: {}", UpnpGetErrorMessage(upnp_err));
            UpnpFinish();
            initialized_ = false;
            return;
        }
    }

    // Disable embedded Web server if any.
    if (UpnpIsWebserverEnabled() == 1) {
        if (logger_)
            logger_->warn("PUPnP: Web server is enabled. Disabling…");
        UpnpEnableWebserver(0);
        if (UpnpIsWebserverEnabled() == 1) {
            if (logger_)
                logger_->error("PUPnP: Unable to disable Web server!");
        } else {
            if (logger_)
                logger_->debug("PUPnP: Successfully disabled Web server");
        }
    }

    char* ip_address = UpnpGetServerIpAddress();
    char* ip_address6 = nullptr;
    unsigned short port = UpnpGetServerPort();
    unsigned short port6 = 0;
#if UPNP_ENABLE_IPV6
    ip_address6 = UpnpGetServerIp6Address();
    port6 = UpnpGetServerPort6();
#endif
    if (logger_) {
        if (ip_address6 and port6)
            logger_->debug("PUPnP: Initialized on {}:{:d} | {}:{:d}", ip_address, port, ip_address6, port6);
        else
            logger_->debug("PUPnP: Initialized on {}:{:d}", ip_address, port);
    }

    // Relax the parser to allow malformed XML text.
    ixmlRelaxParser(1);

    upnpLibAddress_ = hostAddr;
    initialized_ = true;
}

bool
PUPnP::isRunning() const
{
    std::unique_lock lk(pupnpMutex_);
    return not shutdownComplete_;
}

void
PUPnP::registerClient()
{
    assert(not clientRegistered_);

    std::unique_lock libLock(upnpLibMutex_);
    void* cookie;
    {
        std::lock_guard lock(clientCookiesMutex);
        cookie = reinterpret_cast<void*>(++nextClientCookie);
        clientCookies.emplace(cookie, weak());
    }
    // Register UPnP control point.
    int upnp_err = UpnpRegisterClient(ctrlPtCallback, cookie, &ctrlptHandle_);
    if (upnp_err != UPNP_E_SUCCESS) {
        {
            std::lock_guard lock(clientCookiesMutex);
            clientCookies.erase(cookie);
        }
        if (logger_)
            logger_->error("PUPnP: Unable to register client: {}", UpnpGetErrorMessage(upnp_err));
    } else {
        if (logger_)
            logger_->debug("PUPnP: Successfully registered client");
        clientCookie_ = cookie;
        clientRegistered_ = true;
    }
}

void
PUPnP::unregisterClient()
{
    {
        std::lock_guard lock(clientCookiesMutex);
        clientCookies.erase(clientCookie_.exchange(nullptr));
    }
    int upnp_err = UpnpUnRegisterClient(ctrlptHandle_);
    if (upnp_err != UPNP_E_SUCCESS) {
        if (logger_)
            logger_->error("PUPnP: Failed to unregister client: {}", UpnpGetErrorMessage(upnp_err));
    } else {
        if (logger_)
            logger_->debug("PUPnP: Successfully unregistered client");
        clientRegistered_ = false;
    }
}

void
PUPnP::deinitUpnpLib()
{
    std::unique_lock lk(upnpLibMutex_);
    if (clientRegistered_)
        unregisterClient();

    if (initialized_) {
        if (UpnpFinish() != UPNP_E_SUCCESS) {
            if (logger_)
                logger_->error("PUPnP: Failed to properly close lib-upnp");
        }

        initialized_ = false;
    }

    upnpLibAddress_ = {};
    ctrlptHandle_ = -1;
}

void
PUPnP::setObserver(UpnpMappingObserver* obs)
{
    observer_ = obs;
}

const IpAddr
PUPnP::getHostAddress() const
{
    std::lock_guard lock(pupnpMutex_);
    return hostAddress_;
}

void
PUPnP::terminate()
{
    if (logger_)
        logger_->debug("PUPnP: Terminate instance {}", fmt::ptr(this));

    searchForIgdTimer_.cancel();
    observer_ = nullptr;
    {
        std::lock_guard lk(ongoingOpsMtx_);
        destroying_ = true;
        if (ongoingOps_ > 0) {
            if (logger_)
                logger_->debug("PUPnP: {} ongoing operations, detaching corresponding threads", ongoingOps_);
            ongoingOpsThreadPool_.detach();
        }
    }

    deinitUpnpLib();

    // Clear all the lists.
    discoveredIgdList_.clear();

    std::lock_guard lock(pupnpMutex_);
    validIgdList_.clear();
    shutdownComplete_ = true;
    if (logger_)
        logger_->debug("PUPnP: Instance {} terminated", fmt::ptr(this));
}

void
PUPnP::searchForDeviceAsync(const char* deviceType)
{
    // Despite its name and the claim in the libupnp documentation that it "returns immediately",
    // the UpnpSearchAsync function isn't really async. This is because it tries to send multiple
    // copies of each search message and waits for a certain amount of time after sending each
    // copy. The number of copies is given by the NUM_SSDP_COPY macro, whose default value is 2,
    // and the waiting time is determined by the SSDP_PAUSE macro, whose default value is 100 (ms).
    // If both IPv4 and IPv6 are enabled, then UpnpSearchAsync sends 3 distinct messages (2 for IPv6
    // and 1 for IPv4), resulting in a total of 3 * 2 * 100 = 600 ms spent waiting by default.
    // This is why we put the call to UpnpSearchAsync on its own thread.
    dht::ThreadPool::io().run([w = weak_from_this(), deviceType, cookie = clientCookie_.load()] {
        auto sthis = std::static_pointer_cast<PUPnP>(w.lock());
        if (!sthis)
            return;
        std::shared_lock lk(sthis->upnpLibMutex_);
        if (!cookie || sthis->clientCookie_ != cookie)
            return;
        auto err = UpnpSearchAsync(sthis->ctrlptHandle_, SEARCH_TIMEOUT, deviceType, cookie);
        if (err != UPNP_E_SUCCESS) {
            if (sthis->logger_)
                sthis->logger_->warn("PUPnP: Send search for {} failed. Error {:d}: {}",
                                     deviceType,
                                     err,
                                     UpnpGetErrorMessage(err));
        }
    });
}
void
PUPnP::searchForDevices()
{
    if (logger_)
        logger_->debug("PUPnP: Send IGD search request");

    // Send out search for multiple types of devices, as some routers may possibly
    // only reply to one.
    searchForDeviceAsync(UPNP_ROOT_DEVICE);
    searchForDeviceAsync(UPNP_IGD_DEVICE);
    searchForDeviceAsync(UPNP_IGD_DEVICE_V2);
    searchForDeviceAsync(UPNP_WANIP_SERVICE);
    searchForDeviceAsync(UPNP_WANIP_SERVICE_V2);
    searchForDeviceAsync(UPNP_WANPPP_SERVICE);
    searchForDeviceAsync(UPNP_WANPPP_SERVICE_V2);
}

void
PUPnP::clearIgds(bool releaseResources)
{
    // JAMI_DBG("PUPnP: clearing IGDs and devices lists");

    // We need to unregister the client to make sure that we don't keep receiving and
    // processing IGD-related events unnecessarily, see:
    //     https://git.jami.net/savoirfairelinux/dhtnet/-/issues/29
    searchForIgdTimer_.cancel();
    if (releaseResources) {
        deinitUpnpLib();
    } else if (clientRegistered_) {
        std::unique_lock lock(upnpLibMutex_);
        unregisterClient();
    }

    igdSearchCounter_ = 0;

    {
        std::lock_guard lock(pupnpMutex_);
        for (auto const& igd : validIgdList_) {
            igd->setValid(false);
        }
        validIgdList_.clear();
        hostAddress_ = {};
    }

    discoveredIgdList_.clear();
}

void
PUPnP::searchForIgd()
{
    // Update local address before searching.
    updateHostAddress();

    if (isReady()) {
        if (logger_)
            logger_->debug("PUPnP: Already have a valid IGD. Skip the search request");
        return;
    }

    if (igdSearchCounter_++ >= PUPNP_MAX_RESTART_SEARCH_RETRIES) {
        if (logger_)
            logger_->warn("PUPnP: Setup failed after {:d} attempts. PUPnP will be disabled!",
                          PUPNP_MAX_RESTART_SEARCH_RETRIES);
        return;
    }

    if (logger_)
        logger_->debug("PUPnP: Start search for IGD. Attempt {:d}", igdSearchCounter_);

    // Do not init if the host is not valid. Otherwise, the init will fail
    // anyway and may put libupnp in an unstable state (mainly deadlocks)
    // even if the UpnpFinish() method is called.
    if (not hasValidHostAddress()) {
        if (logger_)
            logger_->warn("PUPnP: Host address is invalid. Skipping the IGD search");
    } else {
        // libupnp stays bound to the interface it was initialized on.
        auto hostAddr = getHostAddress();
        if (initialized_ and upnpLibAddress_ and upnpLibAddress_ != hostAddr) {
            if (logger_)
                logger_->warn("PUPnP: Host address changed from {} to {}, restarting libupnp",
                              upnpLibAddress_.toString(),
                              hostAddr.toString());
            deinitUpnpLib();
            discoveredIgdList_.clear();
        }
        // Init and register if needed
        if (not initialized_) {
            initUpnpLib();
        }
        if (initialized_ and not clientRegistered_) {
            registerClient();
        }
        // Start searching
        if (clientRegistered_) {
            assert(initialized_);
            searchForDevices();
            if (observer_)
                observer_->onIgdDiscoveryStarted();
        } else {
            if (logger_)
                logger_->warn("PUPnP: PUPnP not fully setup. Skipping the IGD search");
        }
    }

    // Cancel the current timer (if any) and re-schedule.
    // The connectivity change may be received while the the local
    // interface is not fully setup. The rescheduling typically
    // usefull to mitigate this race.
    searchForIgdTimer_.expires_after(PUPNP_SEARCH_RETRY_UNIT * igdSearchCounter_);
    searchForIgdTimer_.async_wait([w = weak()](const asio::error_code& ec) {
        if (not ec) {
            if (auto upnpThis = w.lock())
                upnpThis->searchForIgd();
        }
    });
}

std::list<std::shared_ptr<IGD>>
PUPnP::getIgdList() const
{
    std::lock_guard lock(pupnpMutex_);
    std::list<std::shared_ptr<IGD>> igdList;
    for (auto& it : validIgdList_) {
        // Return only active IGDs.
        if (it->isValid()) {
            igdList.emplace_back(it);
        }
    }
    return igdList;
}

bool
PUPnP::isReady() const
{
    // Must at least have a valid local address.
    if (not getHostAddress() or getHostAddress().isLoopback())
        return false;

    return hasValidIgd();
}

bool
PUPnP::hasValidIgd() const
{
    std::lock_guard lock(pupnpMutex_);
    for (auto& it : validIgdList_) {
        if (it->isValid()) {
            return true;
        }
    }
    return false;
}

void
PUPnP::updateHostAddress()
{
    std::lock_guard lock(pupnpMutex_);
    hostAddress_ = ip_utils::getLocalAddr(AF_INET);
}

bool
PUPnP::hasValidHostAddress()
{
    std::lock_guard lock(pupnpMutex_);
    return hostAddress_ and not hostAddress_.isLoopback();
}

void
PUPnP::incrementErrorsCounter(const std::shared_ptr<IGD>& igd)
{
    if (not igd or not igd->isValid())
        return;
    if (not igd->incrementErrorsCounter()) {
        // Disable this IGD.
        igd->setValid(false);
        // Notify the listener.
        if (observer_)
            observer_->onIgdUpdated(igd, UpnpIgdEvent::INVALID_STATE);
    }
}

bool
PUPnP::validateIgd(const std::string& location, IXML_Document* doc_container_ptr)
{
    assert(doc_container_ptr != nullptr);

    XMLDocument document(doc_container_ptr);
    auto descDoc = document.get();
    // Check device type.
    auto deviceType = getFirstDocItem(descDoc, "deviceType");
    if (deviceType != UPNP_IGD_DEVICE && deviceType != UPNP_IGD_DEVICE_V2) {
        // Device type not IGD.
        return false;
    }

    std::shared_ptr<UPnPIGD> igd_candidate = parseIgd(descDoc, location);
    if (not igd_candidate) {
        // No valid IGD candidate.
        return false;
    }

    if (logger_)
        logger_->debug("PUPnP: Validating the IGD candidate [UDN: {}]\n"
                       "    Name         : {}\n"
                       "    Service Type : {}\n"
                       "    Service ID   : {}\n"
                       "    Base URL     : {}\n"
                       "    Location URL : {}\n"
                       "    Control URL  : {}\n"
                       "    Event URL    : {}",
                       igd_candidate->getUID(),
                       igd_candidate->getFriendlyName(),
                       igd_candidate->getServiceType(),
                       igd_candidate->getServiceId(),
                       igd_candidate->getBaseURL(),
                       igd_candidate->getLocationURL(),
                       igd_candidate->getControlURL(),
                       igd_candidate->getEventSubURL());

    // Check if IGD is connected.
    if (not actionIsIgdConnected(*igd_candidate)) {
        if (logger_)
            logger_->warn("PUPnP: IGD candidate {} is not connected", igd_candidate->getUID().c_str());
        return false;
    }

    // Validate external Ip.
    igd_candidate->setPublicIp(actionGetExternalIP(*igd_candidate));
    if (igd_candidate->getPublicIp().toString().empty()) {
        if (logger_)
            logger_->warn("PUPnP: IGD candidate {} has no valid external Ip", igd_candidate->getUID().c_str());
        return false;
    }

    // Validate internal Ip.
    if (igd_candidate->getBaseURL().empty()) {
        if (logger_)
            logger_->warn("PUPnP: IGD candidate {} has no valid internal Ip", igd_candidate->getUID().c_str());
        return false;
    }

    // Prefer the address advertised in the device description; fall back to a local gateway guess.
    IpAddr igdLocalAddr;
    auto baseUrl = igd_candidate->getBaseURL();
    if (not baseUrl.empty()) {
        dht::http::Url parsedBase(baseUrl);
        if (not parsedBase.host.empty())
            igdLocalAddr = IpAddr(parsedBase.host);
    }

    if (not igdLocalAddr)
        igdLocalAddr = ip_utils::getLocalGateway();

    if (igdLocalAddr) {
        igd_candidate->setLocalIp(igdLocalAddr);
    } else {
        if (logger_)
            logger_->warn("PUPnP: Unable to set internal address for IGD candidate {}", igd_candidate->getUID().c_str());
        return false;
    }

    // Mappings point to the host address, so an IGD reached through another interface is unusable
    // (e.g. found through an SSDP announcement received on that interface).
    auto srcAddr = getSourceAddress(igdLocalAddr);
    auto hostAddr = getHostAddress();
    if (srcAddr and hostAddr and srcAddr.getFamily() == hostAddr.getFamily()
        and srcAddr.toString() != hostAddr.toString()) {
        if (logger_)
            logger_->warn("PUPnP: IGD candidate {} at {} is reached from {}, not from host address {}",
                          igd_candidate->getUID(),
                          igdLocalAddr.toString(),
                          srcAddr.toString(),
                          hostAddr.toString());
        return false;
    }

    // Store info for subscription.
    std::string eventSub = igd_candidate->getEventSubURL();

    {
        // Add the IGD if not already present in the list.
        std::lock_guard lock(pupnpMutex_);
        for (auto& igd : validIgdList_) {
            // Must not be a null pointer
            assert(igd.get() != nullptr);
            if (*igd == *igd_candidate) {
                if (logger_)
                    logger_->debug("PUPnP: Device [{}] with int/ext addresses [{}:{}] is already "
                                   "in the list of valid IGDs",
                                   igd_candidate->getUID(),
                                   igd_candidate->toString(),
                                   igd_candidate->getPublicIp().toString());
                return true;
            }
        }
    }

    // We have a valid IGD
    igd_candidate->setValid(true);

    if (logger_)
        logger_->debug("PUPnP: Added a new IGD [{}] to the list of valid IGDs", igd_candidate->getUID());

    if (logger_)
        logger_->debug("PUPnP: New IGD addresses [int: {} - ext: {}]",
                       igd_candidate->toString(),
                       igd_candidate->getPublicIp().toString());

    // Subscribe to IGD events.
    int upnp_err = UpnpSubscribeAsync(ctrlptHandle_,
                                      eventSub.c_str(),
                                      UPNP_INFINITE,
                                      subEventCallback,
                                      clientCookie_.load());
    if (upnp_err != UPNP_E_SUCCESS) {
        if (logger_)
            logger_->warn("PUPnP: Failed to send subscribe request to {}: error %i - {}",
                          igd_candidate->getUID(),
                          upnp_err,
                          UpnpGetErrorMessage(upnp_err));
        return false;
    }
    if (logger_)
        logger_->debug("PUPnP: Successfully subscribed to IGD {}", igd_candidate->getUID());

    {
        // This is a new (and hopefully valid) IGD.
        std::lock_guard lock(pupnpMutex_);
        validIgdList_.emplace_back(igd_candidate);
    }

    // Report to the listener.
    if (observer_)
        observer_->onIgdUpdated(igd_candidate, UpnpIgdEvent::ADDED);

    return true;
}

void
PUPnP::requestMappingAdd(const Mapping& mapping)
{
    asio::post(*ioContext, [w = weak(), mapping] {
        if (auto upnpThis = w.lock()) {
            if (not upnpThis->isRunning())
                return;
            Mapping mapRes(mapping);
            if (upnpThis->actionAddPortMapping(mapRes)) {
                auto now = sys_clock::now();
                mapRes.setRenewalTime(now + std::chrono::seconds(MAPPING_LEASE_DURATION / 2));
                mapRes.setExpiryTime(now + std::chrono::seconds(MAPPING_LEASE_DURATION));
                mapRes.setState(MappingState::OPEN);
                mapRes.setInternalAddress(upnpThis->getHostAddress().toString());
                upnpThis->processAddMapAction(mapRes);
            } else {
                upnpThis->incrementErrorsCounter(mapRes.getIgd());
                mapRes.setState(MappingState::FAILED);
                upnpThis->processRequestMappingFailure(mapRes);
            }
        }
    });
}

void
PUPnP::requestMappingRenew(const Mapping& mapping)
{
    asio::post(*ioContext, [w = weak(), mapping] {
        if (auto upnpThis = w.lock()) {
            if (not upnpThis->isRunning())
                return;
            Mapping mapRes(mapping);
            if (upnpThis->actionAddPortMapping(mapRes)) {
                if (upnpThis->logger_)
                    upnpThis->logger_->debug("PUPnP: Renewal request for mapping {} on {} succeeded",
                                             mapRes.toString(),
                                             mapRes.getIgd()->toString());
                auto now = sys_clock::now();
                mapRes.setRenewalTime(now + std::chrono::seconds(MAPPING_LEASE_DURATION / 2));
                mapRes.setExpiryTime(now + std::chrono::seconds(MAPPING_LEASE_DURATION));
                mapRes.setState(MappingState::OPEN);
                mapRes.setInternalAddress(upnpThis->getHostAddress().toString());
                upnpThis->processMappingRenewed(mapRes);
            } else {
                if (upnpThis->logger_)
                    upnpThis->logger_->debug("PUPnP: Renewal request for mapping {} on {} failed",
                                             mapRes.toString(),
                                             mapRes.getIgd()->toString());
                upnpThis->incrementErrorsCounter(mapRes.getIgd());
                mapRes.setState(MappingState::FAILED);
                upnpThis->processRequestMappingFailure(mapRes);
            }
        }
    });
}

void
PUPnP::requestMappingRemove(const Mapping& mapping)
{
    // Send remove request using the matching IGD
    asio::post(*ioContext, [w = weak(), mapping] {
        if (auto upnpThis = w.lock()) {
            // Abort if we are shutting down.
            if (not upnpThis->clientRegistered_)
                return;
            if (upnpThis->actionDeletePortMapping(mapping)) {
                upnpThis->processRemoveMapAction(mapping);
            } else {
                assert(mapping.getIgd());
                // Dont need to report in case of failure.
                upnpThis->incrementErrorsCounter(mapping.getIgd());
            }
        }
    });
}

std::shared_ptr<UPnPIGD>
PUPnP::findMatchingIgd(const std::string& ctrlURL) const
{
    std::lock_guard lock(pupnpMutex_);

    auto iter = std::find_if(validIgdList_.begin(), validIgdList_.end(), [&ctrlURL](const std::shared_ptr<IGD>& igd) {
        if (auto upnpIgd = std::dynamic_pointer_cast<UPnPIGD>(igd)) {
            return upnpIgd->getControlURL() == ctrlURL;
        }
        return false;
    });

    if (iter == validIgdList_.end()) {
        if (logger_)
            logger_->warn("PUPnP: Did not find the IGD matching ctrl URL [{}]", ctrlURL);
        return {};
    }

    return std::dynamic_pointer_cast<UPnPIGD>(*iter);
}

void
PUPnP::processAddMapAction(const Mapping& map)
{
    if (observer_)
        observer_->onMappingAdded(map.getIgd(), std::move(map));
}

void
PUPnP::processMappingRenewed(const Mapping& map)
{
    if (observer_)
        observer_->onMappingRenewed(map.getIgd(), std::move(map));
}

void
PUPnP::processRequestMappingFailure(const Mapping& map)
{
    if (observer_)
        observer_->onMappingRequestFailed(map);
}

void
PUPnP::processRemoveMapAction(const Mapping& map)
{
    if (observer_)
        observer_->onMappingRemoved(map.getIgd(), map);
}

const char*
PUPnP::eventTypeToString(Upnp_EventType eventType)
{
    switch (eventType) {
    case UPNP_CONTROL_ACTION_REQUEST:
        return "UPNP_CONTROL_ACTION_REQUEST";
    case UPNP_CONTROL_ACTION_COMPLETE:
        return "UPNP_CONTROL_ACTION_COMPLETE";
    case UPNP_CONTROL_GET_VAR_REQUEST:
        return "UPNP_CONTROL_GET_VAR_REQUEST";
    case UPNP_CONTROL_GET_VAR_COMPLETE:
        return "UPNP_CONTROL_GET_VAR_COMPLETE";
    case UPNP_DISCOVERY_ADVERTISEMENT_ALIVE:
        return "UPNP_DISCOVERY_ADVERTISEMENT_ALIVE";
    case UPNP_DISCOVERY_ADVERTISEMENT_BYEBYE:
        return "UPNP_DISCOVERY_ADVERTISEMENT_BYEBYE";
    case UPNP_DISCOVERY_SEARCH_RESULT:
        return "UPNP_DISCOVERY_SEARCH_RESULT";
    case UPNP_DISCOVERY_SEARCH_TIMEOUT:
        return "UPNP_DISCOVERY_SEARCH_TIMEOUT";
    case UPNP_EVENT_SUBSCRIPTION_REQUEST:
        return "UPNP_EVENT_SUBSCRIPTION_REQUEST";
    case UPNP_EVENT_RECEIVED:
        return "UPNP_EVENT_RECEIVED";
    case UPNP_EVENT_RENEWAL_COMPLETE:
        return "UPNP_EVENT_RENEWAL_COMPLETE";
    case UPNP_EVENT_SUBSCRIBE_COMPLETE:
        return "UPNP_EVENT_SUBSCRIBE_COMPLETE";
    case UPNP_EVENT_UNSUBSCRIBE_COMPLETE:
        return "UPNP_EVENT_UNSUBSCRIBE_COMPLETE";
    case UPNP_EVENT_AUTORENEWAL_FAILED:
        return "UPNP_EVENT_AUTORENEWAL_FAILED";
    case UPNP_EVENT_SUBSCRIPTION_EXPIRED:
        return "UPNP_EVENT_SUBSCRIPTION_EXPIRED";
    default:
        return "Unknown UPNP Event";
    }
}

int
PUPnP::ctrlPtCallback(Upnp_EventType event_type, const void* event, void* user_data)
{
    if (auto pupnp = getClientForCookie(user_data); pupnp && pupnp->clientCookie_ == user_data)
        return pupnp->handleCtrlPtUPnPEvents(event_type, event, user_data);
    return UPNP_E_SUCCESS;
}

PUPnP::CtrlAction
PUPnP::getAction(const char* xmlNode)
{
    if (strstr(xmlNode, ACTION_ADD_PORT_MAPPING)) {
        return CtrlAction::ADD_PORT_MAPPING;
    } else if (strstr(xmlNode, ACTION_DELETE_PORT_MAPPING)) {
        return CtrlAction::DELETE_PORT_MAPPING;
    } else if (strstr(xmlNode, ACTION_GET_GENERIC_PORT_MAPPING_ENTRY)) {
        return CtrlAction::GET_GENERIC_PORT_MAPPING_ENTRY;
    } else if (strstr(xmlNode, ACTION_GET_STATUS_INFO)) {
        return CtrlAction::GET_STATUS_INFO;
    } else if (strstr(xmlNode, ACTION_GET_EXTERNAL_IP_ADDRESS)) {
        return CtrlAction::GET_EXTERNAL_IP_ADDRESS;
    } else {
        return CtrlAction::UNKNOWN;
    }
}

void
PUPnP::processDiscoverySearchResult(const std::string& cpDeviceId,
                                    const std::string& igdLocationUrl,
                                    const IpAddr& dstAddr)
{
    // Update host address if needed.
    if (not hasValidHostAddress())
        updateHostAddress();

    // The host address must be valid to proceed.
    if (not hasValidHostAddress()) {
        if (logger_)
            logger_->warn("PUPnP: Local address is invalid. Ignore search result for now!");
        return;
    }

    // Use the device ID and the URL as ID. This is necessary as some
    // IGDs may have the same device ID but different URLs.

    auto igdId = cpDeviceId + " url: " + igdLocationUrl;

    if (not discoveredIgdList_.emplace(igdId).second) {
        // if (logger_) logger_->debug("PUPnP: IGD [{}] already in the list", igdId);
        return;
    }

    if (logger_)
        logger_->debug("PUPnP: Discovered a new IGD [{}]", igdId);

    // NOTE: here, we check if the location given is related to the source address.
    // If it's not the case, it's certainly a router plugged in the network, but not
    // related to this network. So the given location will be unreachable and this
    // will cause some timeout.

    // Only check the IP address (ignore the port number).
    dht::http::Url url(igdLocationUrl);
    if (IpAddr(url.host).toString(false) != dstAddr.toString(false)) {
        if (logger_)
            logger_->debug("PUPnP: Returned location {} does not match the source address {}",
                           IpAddr(url.host).toString(true, true),
                           dstAddr.toString(true, true));
        return;
    }

    // Run a separate thread to prevent blocking this thread
    // if the IGD HTTP server is not responsive.
    ongoingOpsThreadPool_.run([w = weak(), url = igdLocationUrl, cookie = clientCookie_.load()] {
        if (auto upnpThis = w.lock(); upnpThis && cookie && upnpThis->clientCookie_ == cookie) {
            upnpThis->downLoadIgdDescription(url, cookie);
        }
    });
}

void
PUPnP::downLoadIgdDescription(const std::string& locationUrl, void* cookie)
{
    if (logger_)
        logger_->debug("PUPnP: downLoadIgdDescription {}", locationUrl);
    {
        std::lock_guard lk(ongoingOpsMtx_);
        if (destroying_)
            return;
        ongoingOps_++;
    }
    IXML_Document* doc_container_ptr = nullptr;
    int upnp_err = UpnpDownloadXmlDoc(locationUrl.c_str(), &doc_container_ptr);
    XMLDocument document(doc_container_ptr);

    std::lock_guard lk(ongoingOpsMtx_);
    // Attempting to use libupnp functions after UpnpFinish has been called (which may
    // be the case if destroying_ is true) can cause errors. It's probably not a
    // problem here, but return early just in case.
    if (destroying_)
        return;

    if (upnp_err != UPNP_E_SUCCESS or not doc_container_ptr) {
        if (logger_)
            logger_->warn("PUPnP: Error downloading device XML document from {} -> {}",
                          locationUrl,
                          UpnpGetErrorMessage(upnp_err));
    } else {
        if (logger_)
            logger_->debug("PUPnP: Succeeded to download device XML document from {}", locationUrl);
        asio::post(*ioContext, [w = weak(), url = locationUrl, document = std::move(document), cookie]() mutable {
            if (auto upnpThis = w.lock(); upnpThis && upnpThis->clientCookie_ == cookie) {
                upnpThis->validateIgd(url, document.release());
            }
        });
    }
    ongoingOps_--;
}

void
PUPnP::processDiscoveryAdvertisementByebye(const std::string& cpDeviceId)
{
    discoveredIgdList_.erase(cpDeviceId);

    std::shared_ptr<IGD> igd;
    {
        std::lock_guard lk(pupnpMutex_);
        for (auto it = validIgdList_.begin(); it != validIgdList_.end();) {
            if ((*it)->getUID() == cpDeviceId) {
                igd = *it;
                if (logger_)
                    logger_->debug("PUPnP: Received [{}] for IGD [{}] {}. Will be removed.",
                                   PUPnP::eventTypeToString(UPNP_DISCOVERY_ADVERTISEMENT_BYEBYE),
                                   igd->getUID(),
                                   igd->toString());
                igd->setValid(false);
                // Remove the IGD.
                it = validIgdList_.erase(it);
                break;
            } else {
                it++;
            }
        }
    }

    // Notify the listener.
    if (observer_ and igd) {
        observer_->onIgdUpdated(igd, UpnpIgdEvent::REMOVED);
    }
}

void
PUPnP::processDiscoverySubscriptionExpired(Upnp_EventType event_type, const std::string& eventSubUrl)
{
    std::shared_ptr<IGD> matchedIgd;
    {
        std::lock_guard lk(pupnpMutex_);
        for (auto& it : validIgdList_) {
            if (auto igd = std::dynamic_pointer_cast<UPnPIGD>(it)) {
                if (igd->getEventSubURL() == eventSubUrl) {
                    if (logger_)
                        logger_->debug("PUPnP: Received [{}] event for IGD [{}] {}. Request a new subscribe.",
                                       PUPnP::eventTypeToString(event_type),
                                       igd->getUID(),
                                       igd->toString());
                    UpnpSubscribeAsync(ctrlptHandle_,
                                       eventSubUrl.c_str(),
                                       UPNP_INFINITE,
                                       subEventCallback,
                                       clientCookie_.load());
                    matchedIgd = igd;
                    break;
                }
            }
        }
    }
    if (observer_ and matchedIgd) {
        observer_->onIgdUpdated(matchedIgd, UpnpIgdEvent::ADDED);
    }
}

int
PUPnP::handleCtrlPtUPnPEvents(Upnp_EventType event_type, const void* event, void* cookie)
{
    switch (event_type) {
    // "ALIVE" events are processed as "SEARCH RESULT". It might be usefull
    // if "SEARCH RESULT" was missed.
    case UPNP_DISCOVERY_ADVERTISEMENT_ALIVE:
    case UPNP_DISCOVERY_SEARCH_RESULT: {
        const UpnpDiscovery* d_event = (const UpnpDiscovery*) event;

        // First check the error code.
        auto upnp_status = UpnpDiscovery_get_ErrCode(d_event);
        if (upnp_status != UPNP_E_SUCCESS) {
            if (logger_)
                logger_->error("PUPnP: UPNP discovery is in erroneous state: %s", UpnpGetErrorMessage(upnp_status));
            break;
        }

        // Parse the event's data.
        std::string deviceId {UpnpDiscovery_get_DeviceID_cstr(d_event)};
        std::string location {UpnpDiscovery_get_Location_cstr(d_event)};
        IpAddr dstAddr(*(const pj_sockaddr*) (UpnpDiscovery_get_DestAddr(d_event)));
        asio::post(*ioContext,
                   [w = weak(),
                    cookie,
                    deviceId = std::move(deviceId),
                    location = std::move(location),
                    dstAddr = std::move(dstAddr)] {
                       if (auto upnpThis = w.lock(); upnpThis && upnpThis->clientCookie_ == cookie) {
                           upnpThis->processDiscoverySearchResult(deviceId, location, dstAddr);
                       }
                   });
        break;
    }
    case UPNP_DISCOVERY_ADVERTISEMENT_BYEBYE: {
        const UpnpDiscovery* d_event = (const UpnpDiscovery*) event;

        std::string deviceId(UpnpDiscovery_get_DeviceID_cstr(d_event));

        // Process the response on the main thread.
        asio::post(*ioContext, [w = weak(), cookie, deviceId = std::move(deviceId)] {
            if (auto upnpThis = w.lock(); upnpThis && upnpThis->clientCookie_ == cookie) {
                upnpThis->processDiscoveryAdvertisementByebye(deviceId);
            }
        });
        break;
    }
    case UPNP_DISCOVERY_SEARCH_TIMEOUT: {
        // Even if the discovery search is successful, it's normal to receive
        // time-out events. This because we send search requests using various
        // device types, which some of them may not return a response.
        break;
    }
    case UPNP_EVENT_RECEIVED: {
        // Nothing to do.
        break;
    }
    // Treat failed autorenewal like an expired subscription.
    case UPNP_EVENT_AUTORENEWAL_FAILED:
    case UPNP_EVENT_SUBSCRIPTION_EXPIRED: // This event will occur only if autorenewal is disabled.
    {
        if (logger_)
            logger_->warn("PUPnP: Received Subscription Event {}", eventTypeToString(event_type));
        const UpnpEventSubscribe* es_event = (const UpnpEventSubscribe*) event;
        if (es_event == nullptr) {
            if (logger_)
                logger_->warn("PUPnP: Received Subscription Event with null pointer");
            break;
        }
        std::string publisherUrl(UpnpEventSubscribe_get_PublisherUrl_cstr(es_event));

        // Process the response on the main thread.
        asio::post(*ioContext, [w = weak(), cookie, event_type, publisherUrl = std::move(publisherUrl)] {
            if (auto upnpThis = w.lock(); upnpThis && upnpThis->clientCookie_ == cookie) {
                upnpThis->processDiscoverySubscriptionExpired(event_type, publisherUrl);
            }
        });
        break;
    }
    case UPNP_EVENT_SUBSCRIBE_COMPLETE:
    case UPNP_EVENT_UNSUBSCRIBE_COMPLETE: {
        UpnpEventSubscribe* es_event = (UpnpEventSubscribe*) event;
        if (es_event == nullptr) {
            if (logger_)
                logger_->warn("PUPnP: Received Subscription Event with null pointer");
        } else {
            UpnpEventSubscribe_delete(es_event);
        }
        break;
    }
    case UPNP_CONTROL_ACTION_COMPLETE: {
        const UpnpActionComplete* a_event = (const UpnpActionComplete*) event;
        if (a_event == nullptr) {
            if (logger_)
                logger_->warn("PUPnP: Received Action Complete Event with null pointer");
            break;
        }
        auto res = UpnpActionComplete_get_ErrCode(a_event);
        if (res != UPNP_E_SUCCESS and res != UPNP_E_TIMEDOUT) {
            auto err = UpnpActionComplete_get_ErrCode(a_event);
            if (logger_)
                logger_->warn("PUPnP: Received Action Complete error %i %s", err, UpnpGetErrorMessage(err));
        } else {
            auto actionRequest = UpnpActionComplete_get_ActionRequest(a_event);
            // Abort if there is no action to process.
            if (actionRequest == nullptr) {
                if (logger_)
                    logger_->warn("PUPnP: Unable to get the Action Request data from the event");
                break;
            }

            auto actionResult = UpnpActionComplete_get_ActionResult(a_event);
            if (actionResult != nullptr) {
                ixmlDocument_free(actionResult);
            } else {
                if (logger_)
                    logger_->warn("PUPnP: Action Result document not found");
            }
        }
        break;
    }
    default: {
        if (logger_)
            logger_->warn("PUPnP: Unhandled Control Point event");
        break;
    }
    }

    return UPNP_E_SUCCESS;
}

int
PUPnP::subEventCallback(Upnp_EventType event_type, const void* event, void* user_data)
{
    if (auto pupnp = getClientForCookie(user_data); pupnp && pupnp->clientCookie_ == user_data)
        return pupnp->handleSubscriptionUPnPEvent(event_type, event);
    return UPNP_E_SUCCESS;
}

int
PUPnP::handleSubscriptionUPnPEvent(Upnp_EventType, const void* event)
{
    UpnpEventSubscribe* es_event = static_cast<UpnpEventSubscribe*>(const_cast<void*>(event));

    if (es_event == nullptr) {
        // JAMI_ERR("PUPnP: Unexpected null pointer!");
        return UPNP_E_INVALID_ARGUMENT;
    }
    std::string publisherUrl(UpnpEventSubscribe_get_PublisherUrl_cstr(es_event));
    int upnp_err = UpnpEventSubscribe_get_ErrCode(es_event);
    if (upnp_err != UPNP_E_SUCCESS) {
        if (logger_)
            logger_->warn("PUPnP: Subscription error {} from {}", UpnpGetErrorMessage(upnp_err), publisherUrl);
        return upnp_err;
    }

    return UPNP_E_SUCCESS;
}

std::unique_ptr<UPnPIGD>
PUPnP::parseIgd(IXML_Document* doc, std::string locationUrl)
{
    if (not(doc and !locationUrl.empty()))
        return nullptr;

    // Check the UDN to see if its already in our device list.
    std::string UDN(getFirstDocItem(doc, "UDN"));
    if (UDN.empty()) {
        if (logger_)
            logger_->warn("PUPnP: Unable to find UDN in description document of device");
        return nullptr;
    } else {
        std::lock_guard lk(pupnpMutex_);
        for (auto& it : validIgdList_) {
            if (it->getUID() == UDN) {
                // We already have this device in our list.
                return nullptr;
            }
        }
    }

    if (logger_)
        logger_->debug("PUPnP: Found new device [{}]", UDN);

    std::unique_ptr<UPnPIGD> new_igd;
    int upnp_err;

    // Get friendly name.
    std::string friendlyName(getFirstDocItem(doc, "friendlyName"));

    // Get base URL.
    std::string baseURL(getFirstDocItem(doc, "URLBase"));
    if (baseURL.empty())
        baseURL = locationUrl;

    // Get list of services defined by serviceType.
    XMLNodeList serviceList(ixmlDocument_getElementsByTagName(doc, "serviceType"));
    unsigned long list_length = ixmlNodeList_length(serviceList.get());

    // Go through the "serviceType" nodes until we find the the correct service type.
    for (unsigned long node_idx = 0; node_idx < list_length; node_idx++) {
        IXML_Node* serviceType_node = ixmlNodeList_item(serviceList.get(), node_idx);
        std::string serviceType(getElementText(serviceType_node));

        // Only check serviceType of WANIPConnection or WANPPPConnection.
        if (serviceType != UPNP_WANIP_SERVICE && serviceType != UPNP_WANPPP_SERVICE
            && serviceType != UPNP_WANIP_SERVICE_V2 && serviceType != UPNP_WANPPP_SERVICE_V2) {
            // IGD is not WANIP or WANPPP service. Going to next node.
            continue;
        }

        // Get parent node.
        IXML_Node* service_node = ixmlNode_getParentNode(serviceType_node);
        if (not service_node) {
            // IGD serviceType has no parent node. Going to next node.
            continue;
        }

        // Perform sanity check. The parent node should be called "service".
        if (strcmp(ixmlNode_getNodeName(service_node), "service") != 0) {
            // IGD "serviceType" parent node is not called "service". Going to next node.
            continue;
        }

        // Get serviceId.
        IXML_Element* service_element = (IXML_Element*) service_node;
        std::string serviceId(getFirstElementItem(service_element, "serviceId"));
        if (serviceId.empty()) {
            // IGD "serviceId" is empty. Going to next node.
            continue;
        }

        // Get the relative controlURL and turn it into absolute address using the URLBase.
        std::string controlURL(getFirstElementItem(service_element, "controlURL"));
        if (controlURL.empty()) {
            // IGD control URL is empty. Going to next node.
            continue;
        }

        char* absolute_control_url = nullptr;
        upnp_err = UpnpResolveURL2(baseURL.c_str(), controlURL.c_str(), &absolute_control_url);
        if (upnp_err == UPNP_E_SUCCESS)
            controlURL = absolute_control_url;
        else if (logger_)
            logger_->warn("PUPnP: Error resolving absolute controlURL -> {}", UpnpGetErrorMessage(upnp_err));

        std::free(absolute_control_url);

        // Get the relative eventSubURL and turn it into absolute address using the URLBase.
        std::string eventSubURL(getFirstElementItem(service_element, "eventSubURL"));
        if (eventSubURL.empty()) {
            if (logger_)
                logger_->warn("PUPnP: IGD event sub URL is empty.");
            continue;
        }

        char* absolute_event_sub_url = nullptr;
        upnp_err = UpnpResolveURL2(baseURL.c_str(), eventSubURL.c_str(), &absolute_event_sub_url);
        if (upnp_err == UPNP_E_SUCCESS)
            eventSubURL = absolute_event_sub_url;
        else if (logger_)
            logger_->warn("PUPnP: Error resolving absolute eventSubURL -> {}", UpnpGetErrorMessage(upnp_err));

        std::free(absolute_event_sub_url);

        new_igd.reset(new UPnPIGD(std::move(UDN),
                                  std::move(baseURL),
                                  std::move(friendlyName),
                                  std::move(serviceType),
                                  std::move(serviceId),
                                  std::move(locationUrl),
                                  std::move(controlURL),
                                  std::move(eventSubURL)));

        return new_igd;
    }

    return nullptr;
}

bool
PUPnP::actionIsIgdConnected(const UPnPIGD& igd)
{
    if (not clientRegistered_)
        return false;

    // Set action name.
    IXML_Document* action_container_ptr = UpnpMakeAction("GetStatusInfo", igd.getServiceType().c_str(), 0, nullptr);
    if (not action_container_ptr) {
        if (logger_)
            logger_->warn("PUPnP: Failed to make GetStatusInfo action");
        return false;
    }
    XMLDocument action(action_container_ptr); // Action pointer.

    IXML_Document* response_container_ptr = nullptr;
    int upnp_err = UpnpSendAction(ctrlptHandle_,
                                  igd.getControlURL().c_str(),
                                  igd.getServiceType().c_str(),
                                  nullptr,
                                  action.get(),
                                  &response_container_ptr);
    if (upnp_err == 401) {
        // YET ANOTHER UPNP HACK: MiniUpnp on some routers seems to not recognize this action,
        // sending a 401: Invalid Action. So even if mapping succeeds, the router was considered as
        // not connected. Returning true here works around this issue. E.g.
        // https://community.tp-link.com/us/home/forum/topic/577840
        return true;
    }
    if (not response_container_ptr or upnp_err != UPNP_E_SUCCESS) {
        if (logger_)
            logger_->warn("PUPnP: Failed to send GetStatusInfo action -> {}", UpnpGetErrorMessage(upnp_err));
        return false;
    }
    XMLDocument response(response_container_ptr);

    if (errorOnResponse(response.get(), logger_)) {
        if (logger_)
            logger_->warn("PUPnP: Failed to get GetStatusInfo from {} -> {:d}: {}",
                          igd.getServiceType().c_str(),
                          upnp_err,
                          UpnpGetErrorMessage(upnp_err));
        return false;
    }

    // Parse response.
    auto status = getFirstDocItem(response.get(), "NewConnectionStatus");
    return status == "Connected";
}

IpAddr
PUPnP::actionGetExternalIP(const UPnPIGD& igd)
{
    if (not clientRegistered_)
        return {};

    // Action and response pointers.
    XMLDocument action(nullptr);   // Action pointer.
    XMLDocument response(nullptr); // Response pointer.

    // Set action name.
    static constexpr const char* action_name {"GetExternalIPAddress"};

    IXML_Document* action_container_ptr = nullptr;
    action_container_ptr = UpnpMakeAction(action_name, igd.getServiceType().c_str(), 0, nullptr);
    action.reset(action_container_ptr);

    if (not action) {
        if (logger_)
            logger_->warn("PUPnP: Failed to make GetExternalIPAddress action");
        return {};
    }

    IXML_Document* response_container_ptr = nullptr;
    int upnp_err = UpnpSendAction(ctrlptHandle_,
                                  igd.getControlURL().c_str(),
                                  igd.getServiceType().c_str(),
                                  nullptr,
                                  action.get(),
                                  &response_container_ptr);
    response.reset(response_container_ptr);

    if (not response or upnp_err != UPNP_E_SUCCESS) {
        if (logger_)
            logger_->warn("PUPnP: Failed to send GetExternalIPAddress action -> {}", UpnpGetErrorMessage(upnp_err));
        return {};
    }

    if (errorOnResponse(response.get(), logger_)) {
        if (logger_)
            logger_->warn("PUPnP: Failed to get GetExternalIPAddress from {} -> {:d}: {}",
                          igd.getServiceType(),
                          upnp_err,
                          UpnpGetErrorMessage(upnp_err));
        return {};
    }

    return {getFirstDocItem(response.get(), "NewExternalIPAddress")};
}

struct PUPnP::MappingsListRequest
{
    std::shared_ptr<UPnPIGD> igd;
    std::string description;
    MappingsListCallback cb;
    unsigned index {0};
    MappingsList result {};
};

void
PUPnP::requestMappingsList(const std::shared_ptr<IGD>& igd, const std::string& description, MappingsListCallback cb)
{
    auto request = std::make_shared<MappingsListRequest>();
    request->igd = std::dynamic_pointer_cast<UPnPIGD>(igd);
    assert(request->igd);
    request->description = description;
    request->cb = std::move(cb);

    asio::post(*ioContext, [w = weak(), request] {
        if (auto sthis = w.lock())
            sthis->fetchNextMappingEntry(request);
    });
}

void
PUPnP::fetchNextMappingEntry(const std::shared_ptr<MappingsListRequest>& request)
{
    const auto& igd = request->igd;
    auto finish = [&](bool complete) {
        request->result.complete = complete;
        if (logger_)
            logger_->debug("PUPnP: Found {:d} allocated mappings on IGD {:s} ({:d} entries read, {:s})",
                           request->result.mappings.size(),
                           igd->toString(),
                           request->index,
                           complete ? "complete" : "incomplete");
        request->cb(std::move(request->result));
    };

    // The IGD may have been cleared or invalidated since the previous entry.
    if (not clientRegistered_ or not igd->isValid() or not igd->getLocalIp())
        return finish(false);

    if (request->index >= MAX_MAPPING_ENTRIES) {
        if (logger_)
            logger_->warn("PUPnP: IGD {} did not report the end of its mapping list", igd->toString());
        return finish(false);
    }

    IXML_Document* action_container_ptr = nullptr;
    UpnpAddToAction(&action_container_ptr,
                    ACTION_GET_GENERIC_PORT_MAPPING_ENTRY,
                    igd->getServiceType().c_str(),
                    "NewPortMappingIndex",
                    std::to_string(request->index).c_str());
    XMLDocument action(action_container_ptr);
    if (not action)
        return finish(false);

    auto timeIgdRequestSent = sys_clock::now();
    IXML_Document* response_container_ptr = nullptr;
    int upnp_err = UpnpSendAction(ctrlptHandle_,
                                  igd->getControlURL().c_str(),
                                  igd->getServiceType().c_str(),
                                  nullptr,
                                  action.get(),
                                  &response_container_ptr);
    XMLDocument response(response_container_ptr);

    // Positive values are error codes sent by the IGD, negative values are local or network errors.
    int errorCode = upnp_err;
    if (upnp_err == UPNP_E_SUCCESS) {
        if (not response)
            return finish(false);
        auto errorCodeStr = getFirstDocItem(response.get(), "errorCode");
        if (not errorCodeStr.empty())
            errorCode = to_int<int>(errorCodeStr, UPNP_E_BAD_RESPONSE);
    }
    if (errorCode != UPNP_E_SUCCESS) {
        bool endOfList = errorCode == ARRAY_IDX_INVALID or errorCode == NO_SUCH_ENTRY_IN_ARRAY
                         or errorCode == CONFLICT_IN_MAPPING;
        if (not endOfList and logger_)
            logger_->warn("PUPnP: {} failed at index {:d} with error {:d}",
                          ACTION_GET_GENERIC_PORT_MAPPING_ENTRY,
                          request->index,
                          errorCode);
        return finish(endOfList);
    }

    auto client_ip = getFirstDocItem(response.get(), "NewInternalClient");
    auto desc_actual = getFirstDocItem(response.get(), "NewPortMappingDescription");
    if (client_ip == getHostAddress().toString() and desc_actual.find(request->description) != std::string::npos) {
        auto iPort = to_int<uint16_t>(getFirstDocItem(response.get(), "NewInternalPort"), 0);
        auto ePort = to_int<uint16_t>(getFirstDocItem(response.get(), "NewExternalPort"), 0);
        std::string transport(getFirstDocItem(response.get(), "NewProtocol"));

        // Ignore invalid entries.
        if (iPort != 0 and ePort != 0 and not transport.empty()) {
            std::transform(transport.begin(), transport.end(), transport.begin(), ::toupper);
            PortType type = transport.find("TCP") != std::string::npos ? PortType::TCP : PortType::UDP;
            auto leaseDuration = to_int<uint32_t>(getFirstDocItem(response.get(), "NewLeaseDuration"), 0);

            Mapping map(type, ePort, iPort);
            map.setIgd(igd);
            map.setExpiryTime(leaseDuration == 0 ? sys_clock::time_point::max()
                                                 : timeIgdRequestSent + std::chrono::seconds(leaseDuration));
            map.setLabel(request->description);
            request->result.mappings.emplace(map.getMapKey(), map);
        }
    }

    request->index++;
    asio::post(*ioContext, [w = weak(), request] {
        if (auto sthis = w.lock())
            sthis->fetchNextMappingEntry(request);
    });
}

std::vector<MappingInfo>
PUPnP::getMappingsInfo(const std::shared_ptr<IGD>& igd) const
{
    auto upnpIgd = std::dynamic_pointer_cast<UPnPIGD>(igd);
    assert(upnpIgd);

    std::vector<MappingInfo> mappingInfoList;

    if (not clientRegistered_ or not upnpIgd->isValid() or not upnpIgd->getLocalIp())
        return mappingInfoList;

    static constexpr const char* action_name {"GetGenericPortMappingEntry"};

    for (int entry_idx = 0;; entry_idx++) {
        IXML_Document* action_container_ptr = nullptr;
        UpnpAddToAction(&action_container_ptr,
                        action_name,
                        upnpIgd->getServiceType().c_str(),
                        "NewPortMappingIndex",
                        std::to_string(entry_idx).c_str());
        XMLDocument action(action_container_ptr);

        IXML_Document* response_container_ptr = nullptr;
        int upnp_err = UpnpSendAction(ctrlptHandle_,
                                      upnpIgd->getControlURL().c_str(),
                                      upnpIgd->getServiceType().c_str(),
                                      nullptr,
                                      action.get(),
                                      &response_container_ptr);
        XMLDocument response(response_container_ptr);

        if (!response || upnp_err != UPNP_E_SUCCESS) {
            break;
        }

        auto errorCode = getFirstDocItem(response.get(), "errorCode");
        if (not errorCode.empty()) {
            auto error = to_int<int>(errorCode);
            if (error == ARRAY_IDX_INVALID or error == CONFLICT_IN_MAPPING) {
                // No more port mapping entries in the response.
                break;
            } else {
                auto errorDescription = getFirstDocItem(response.get(), "errorDescription");
                if (logger_)
                    logger_->error("PUPnP: GetGenericPortMappingEntry returned with error: {:s}: {:s}",
                                   errorCode,
                                   errorDescription);
                break;
            }
        }

        // Parse the response.
        MappingInfo info;
        info.remoteHost = getFirstDocItem(response.get(), "NewRemoteHost");
        info.protocol = getFirstDocItem(response.get(), "NewProtocol");
        info.internalClient = getFirstDocItem(response.get(), "NewInternalClient");
        info.enabled = getFirstDocItem(response.get(), "NewEnabled");
        info.description = getFirstDocItem(response.get(), "NewPortMappingDescription");

        auto externalPort = getFirstDocItem(response.get(), "NewExternalPort");
        info.externalPort = to_int<uint16_t>(externalPort);

        auto internalPort = getFirstDocItem(response.get(), "NewInternalPort");
        info.internalPort = to_int<uint16_t>(internalPort);

        auto leaseDuration = getFirstDocItem(response.get(), "NewLeaseDuration");
        info.leaseDuration = to_int<uint32_t>(leaseDuration);

        mappingInfoList.push_back(std::move(info));
    }

    return mappingInfoList;
}

void
PUPnP::deleteMappingsByDescription(const std::shared_ptr<IGD>& igd, const std::string& description)
{
    if (not(clientRegistered_ and igd->getLocalIp()))
        return;

    if (logger_)
        logger_->debug("PUPnP: Remove all mappings (if any) on IGD {} matching description prefix {}",
                       igd->toString(),
                       description);

    requestMappingsList(igd, description, [w = weak()](MappingsList list) {
        if (auto sthis = w.lock()) {
            for (auto const& [_, map] : list.mappings) {
                sthis->requestMappingRemove(map);
            }
        }
    });
}

bool
PUPnP::actionAddPortMapping(const Mapping& mapping)
{
    if (not clientRegistered_)
        return false;

    auto igdIn = std::dynamic_pointer_cast<UPnPIGD>(mapping.getIgd());
    if (not igdIn)
        return false;

    // The requested IGD must be present in the list of local valid IGDs.
    auto igd = findMatchingIgd(igdIn->getControlURL());

    if (not igd or not igd->isValid())
        return false;

    // Action and response pointers.
    XMLDocument action(nullptr);
    IXML_Document* action_container_ptr = nullptr;
    XMLDocument response(nullptr);
    IXML_Document* response_container_ptr = nullptr;

    // Set action sequence.
    UpnpAddToAction(&action_container_ptr, ACTION_ADD_PORT_MAPPING, igd->getServiceType().c_str(), "NewRemoteHost", "");
    UpnpAddToAction(&action_container_ptr,
                    ACTION_ADD_PORT_MAPPING,
                    igd->getServiceType().c_str(),
                    "NewExternalPort",
                    mapping.getExternalPortStr().c_str());
    UpnpAddToAction(&action_container_ptr,
                    ACTION_ADD_PORT_MAPPING,
                    igd->getServiceType().c_str(),
                    "NewProtocol",
                    mapping.getTypeStr());
    UpnpAddToAction(&action_container_ptr,
                    ACTION_ADD_PORT_MAPPING,
                    igd->getServiceType().c_str(),
                    "NewInternalPort",
                    mapping.getInternalPortStr().c_str());
    UpnpAddToAction(&action_container_ptr,
                    ACTION_ADD_PORT_MAPPING,
                    igd->getServiceType().c_str(),
                    "NewInternalClient",
                    getHostAddress().toString().c_str());
    UpnpAddToAction(&action_container_ptr, ACTION_ADD_PORT_MAPPING, igd->getServiceType().c_str(), "NewEnabled", "1");
    UpnpAddToAction(&action_container_ptr,
                    ACTION_ADD_PORT_MAPPING,
                    igd->getServiceType().c_str(),
                    "NewPortMappingDescription",
                    mapping.toString().c_str());
    UpnpAddToAction(&action_container_ptr,
                    ACTION_ADD_PORT_MAPPING,
                    igd->getServiceType().c_str(),
                    "NewLeaseDuration",
                    std::to_string(MAPPING_LEASE_DURATION).c_str());

    action.reset(action_container_ptr);

    int upnp_err = UpnpSendAction(ctrlptHandle_,
                                  igd->getControlURL().c_str(),
                                  igd->getServiceType().c_str(),
                                  nullptr,
                                  action.get(),
                                  &response_container_ptr);
    response.reset(response_container_ptr);

    bool success = true;

    if (upnp_err != UPNP_E_SUCCESS) {
        if (logger_) {
            logger_->warn("PUPnP: Failed to send action {} for mapping {}. {:d}: {}",
                          ACTION_ADD_PORT_MAPPING,
                          mapping.toString(),
                          upnp_err,
                          UpnpGetErrorMessage(upnp_err));
            logger_->warn("PUPnP: IGD ctrlUrl {}", igd->getControlURL());
            logger_->warn("PUPnP: IGD service type {}", igd->getServiceType());
        }

        success = false;
    }

    // Check if an error has occurred.
    auto errorCode = getFirstDocItem(response.get(), "errorCode");
    if (not errorCode.empty()) {
        success = false;
        // Attempt to get the error description.
        std::string errorDescription;
        if (response) {
            errorDescription = getFirstDocItem(response.get(), "errorDescription");
        }

        if (logger_)
            logger_->warn("PUPnP: {:s} returned with error: {:s} {:s}",
                          ACTION_ADD_PORT_MAPPING,
                          errorCode,
                          errorDescription);
    }
    return success;
}

bool
PUPnP::actionDeletePortMapping(const Mapping& mapping)
{
    if (not clientRegistered_)
        return false;

    auto igdIn = std::dynamic_pointer_cast<UPnPIGD>(mapping.getIgd());
    if (not igdIn)
        return false;

    // The requested IGD must be present in the list of local valid IGDs.
    auto igd = findMatchingIgd(igdIn->getControlURL());

    if (not igd or not igd->isValid())
        return false;

    auto mappingAction = [&](const char* name) {
        IXML_Document* doc = nullptr;
        auto service = igd->getServiceType().c_str();
        UpnpAddToAction(&doc, name, service, "NewRemoteHost", "");
        UpnpAddToAction(&doc, name, service, "NewExternalPort", mapping.getExternalPortStr().c_str());
        UpnpAddToAction(&doc, name, service, "NewProtocol", mapping.getTypeStr());
        return XMLDocument(doc);
    };

    // An add queued before stop may have failed or collided with a mapping we
    // do not own. Check the router entry before deleting an unconfirmed add.
    if (mapping.getState() == MappingState::IN_PROGRESS) {
        auto query = mappingAction(ACTION_GET_SPECIFIC_PORT_MAPPING_ENTRY);
        IXML_Document* doc = nullptr;
        auto err = UpnpSendAction(ctrlptHandle_,
                                  igd->getControlURL().c_str(),
                                  igd->getServiceType().c_str(),
                                  nullptr,
                                  query.get(),
                                  &doc);
        XMLDocument result(doc);
        if (err == NO_SUCH_ENTRY_IN_ARRAY
            || (err == UPNP_E_SUCCESS && result
                && to_int<int>(getFirstDocItem(result.get(), "errorCode"), 0) == NO_SUCH_ENTRY_IN_ARRAY))
            return true;
        if (err != UPNP_E_SUCCESS || !result || errorOnResponse(result.get(), logger_)) {
            if (logger_)
                logger_->warn("PUPnP: Could not verify ownership before removing {}: {}", mapping.toString(), err);
            return false;
        }
        if (getFirstDocItem(result.get(), "NewInternalClient") != getHostAddress().toString()
            || getFirstDocItem(result.get(), "NewInternalPort") != mapping.getInternalPortStr()
            || getFirstDocItem(result.get(), "NewPortMappingDescription") != mapping.toString())
            return true;
    }

    auto action = mappingAction(ACTION_DELETE_PORT_MAPPING);
    IXML_Document* response_container_ptr = nullptr;
    int upnp_err = UpnpSendAction(ctrlptHandle_,
                                  igd->getControlURL().c_str(),
                                  igd->getServiceType().c_str(),
                                  nullptr,
                                  action.get(),
                                  &response_container_ptr);
    XMLDocument response(response_container_ptr);

    bool success = true;

    if (upnp_err != UPNP_E_SUCCESS) {
        if (logger_) {
            logger_->warn("PUPnP: Failed to send action {} for mapping from {}. {:d}: {}",
                          ACTION_DELETE_PORT_MAPPING,
                          mapping.toString(),
                          upnp_err,
                          UpnpGetErrorMessage(upnp_err));
            logger_->warn("PUPnP: IGD ctrlUrl {}", igd->getControlURL());
            logger_->warn("PUPnP: IGD service type {}", igd->getServiceType());
        }
        success = false;
    }

    if (not response) {
        if (logger_)
            logger_->warn("PUPnP: Failed to get response for {}", ACTION_DELETE_PORT_MAPPING);
        success = false;
    }

    // Check if there is an error code.
    auto errorCode = getFirstDocItem(response.get(), "errorCode");
    if (not errorCode.empty()) {
        auto errorDescription = getFirstDocItem(response.get(), "errorDescription");
        if (logger_)
            logger_->warn("PUPnP: {:s} returned with error: {:s}: {:s}",
                          ACTION_DELETE_PORT_MAPPING,
                          errorCode,
                          errorDescription);
        success = false;
    }

    return success;
}

} // namespace upnp
} // namespace dhtnet
