#include <ext/doctest/doctest.h>

#include <algorithm>
#include <unistd.h>

#include <nr/gnb/gtp/proto.hpp>
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/rls/task.hpp>
#include <test/support/nts_driver.hpp>

namespace
{
using namespace nr::gnb;

class GtpFixture
{
    static GnbConfig localConfig()
    {
        GnbConfig config{};
        unsigned id = static_cast<unsigned>(getpid());
        config.linkIp = "127.77." + std::to_string((id >> 8) & 255) + "." + std::to_string(id & 255);
        config.name = "nr-gnb-gtp-test";
        return config;
    }

    GnbConfig config{localConfig()};
    LogBase log{""};
    TaskBase base{&config, &log};
    GnbRlsTask rls{&base};
    GtpTask gtp{&base};

    void dispatch(std::unique_ptr<NtsMessage> message)
    {
        gtp.push(std::move(message));
        REQUIRE(NtsTaskDriver::runOnce(gtp));
    }

  public:
    GtpFixture()
    {
        base.rlsTask = &rls;
    }

    ~GtpFixture()
    {
        NtsTaskDriver::quit(rls);
    }

    void context(int ue, uint64_t ul = 0, uint64_t dl = 0)
    {
        AggregateMaximumBitRate limit{};
        limit.ulAmbr = ul;
        limit.dlAmbr = dl;
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_UPDATE);
        message->update = std::make_unique<GtpUeContextUpdate>(true, ue, limit);
        dispatch(std::move(message));
    }

    void session(int ue, int psi, uint32_t teid, uint64_t ul = 0, uint64_t dl = 0)
    {
        auto resource = std::make_unique<PduSessionResource>(ue, psi);
        resource->sessionType = PduSessionType::IPv4;
        resource->downTunnel.teid = teid;
        resource->sessionAmbr.ulAmbr = ul;
        resource->sessionAmbr.dlAmbr = dl;
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::SESSION_CREATE);
        message->resource = std::move(resource);
        dispatch(std::move(message));
    }

    void release(int ue, int psi)
    {
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::SESSION_RELEASE);
        message->ueId = ue;
        message->psi = psi;
        dispatch(std::move(message));
    }

    void erase(int ue)
    {
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
        message->ueId = ue;
        dispatch(std::move(message));
    }

    void receive(OctetString packet)
    {
        dispatch(std::make_unique<udp::NwUdpServerReceive>(std::move(packet), InetAddress("127.0.0.1", 2152)));
    }

    void uplink(int ue, int psi, OctetString packet)
    {
        auto message = std::make_unique<NmGnbRlsToGtp>(NmGnbRlsToGtp::DATA_PDU_DELIVERY);
        message->ueId = ue;
        message->psi = psi;
        message->pdu = std::move(packet);
        dispatch(std::move(message));
    }

    std::unique_ptr<NtsMessage> downlink(uint32_t teid, uint16_t size)
    {
        REQUIRE(size >= 20);
        auto ip = OctetString::FromHex("450000000001000040110000c0000201c0000202");
        ip.data()[2] = static_cast<uint8_t>(size >> 8);
        ip.data()[3] = static_cast<uint8_t>(size);
        ip.appendPadding(size - 20);
        gtp::GtpMessage gpdu{};
        gpdu.msgType = gtp::GtpMessage::MT_G_PDU;
        gpdu.teid = teid;
        gpdu.payload = std::move(ip);
        OctetString bytes;
        REQUIRE(gtp::EncodeGtpMessage(gpdu, bytes));
        receive(std::move(bytes));
        return NtsTaskDriver::take(rls);
    }

    std::unique_ptr<NtsMessage> radioMessage()
    {
        return NtsTaskDriver::take(rls);
    }
};
} // namespace

TEST_CASE("nr/gnb/gtp: one session release preserves UE AMBR and its sibling")
{
    GtpFixture f;
    f.context(11, 0, 256);
    f.session(11, 1, 101);
    f.session(11, 2, 102);
    f.context(12);
    f.session(12, 2, 202);
    CHECK(f.downlink(101, 300) == nullptr);
    CHECK(f.downlink(102, 300) == nullptr);
    f.release(11, 1);
    CHECK(f.downlink(101, 20) == nullptr);
    CHECK(f.downlink(102, 300) == nullptr);
    auto message = f.downlink(102, 20);
    REQUIRE(message);
    const auto &delivery = dynamic_cast<const nr::gnb::NmGnbGtpToRls &>(*message);
    CHECK(delivery.ueId == 11);
    CHECK(delivery.psi == 2);
    CHECK(f.downlink(202, 300) != nullptr);
    f.release(11, 1);
    f.release(11, 88);
    f.release(99, 2);
    CHECK(f.downlink(102, 300) == nullptr);
}

TEST_CASE("nr/gnb/gtp: context deletion clears all owned TEIDs and allows recreation")
{
    GtpFixture f;
    f.context(11, 500, 500);
    f.session(11, 1, 101, 128, 128);
    f.session(11, 2, 102, 128, 128);
    f.context(12);
    f.session(12, 1, 201);
    CHECK(f.downlink(101, 20) != nullptr);
    CHECK(f.downlink(102, 20) != nullptr);
    f.erase(11);
    CHECK(f.downlink(101, 20) == nullptr);
    CHECK(f.downlink(102, 20) == nullptr);
    CHECK(f.downlink(201, 300) != nullptr);
    f.erase(11);
    f.erase(99);
    f.context(11);
    f.session(11, 1, 103);
    CHECK(f.downlink(101, 20) == nullptr);
    CHECK(f.downlink(103, 600) != nullptr);
}

TEST_CASE("nr/gnb/gtp: reverse index enumerates by UE and preserves independent PSI")
{
    PduSessionTree index;
    const auto a = MakeSessionResInd(11, 1);
    const auto b = MakeSessionResInd(11, 2);
    const auto c = MakeSessionResInd(12, 1);
    index.insert(a, 101);
    index.insert(b, 102);
    index.insert(c, 201);
    CHECK(index.findByDownTeid(101) == a);
    CHECK(index.findBySessionId(11, 1) == a);
    CHECK(index.findBySessionId(12, 1) == c);
    std::vector<uint64_t> sessions;
    index.enumerateByUe(11, sessions);
    std::sort(sessions.begin(), sessions.end());
    CHECK(sessions == std::vector<uint64_t>{a, b});
    index.remove(a, 101);
    sessions.clear();
    index.enumerateByUe(11, sessions);
    CHECK(sessions == std::vector<uint64_t>{b});
    CHECK(index.findByDownTeid(101) == 0);
    index.remove(b, 102);
    sessions.clear();
    index.enumerateByUe(11, sessions);
    CHECK(sessions.empty());
    CHECK(index.findByDownTeid(201) == c);
}

TEST_CASE("nr/gnb/gtp: duplicate PSI and TEID do not replace live mappings or limits")
{
    GtpFixture f;
    f.context(11);
    f.context(12);
    f.session(11, 1, 101, 128, 128);
    f.session(11, 1, 102);
    f.session(12, 1, 101);
    CHECK(f.downlink(102, 20) == nullptr);
    CHECK(f.downlink(101, 129) == nullptr);
    auto sent = f.downlink(101, 20);
    REQUIRE(sent);
    CHECK(dynamic_cast<const NmGnbGtpToRls &>(*sent).ueId == 11);
    f.release(12, 1);
    CHECK(f.downlink(101, 20) != nullptr);
    f.release(11, 1);
    f.session(11, 1, 103);
    CHECK(f.downlink(101, 20) == nullptr);
    CHECK(f.downlink(103, 300) != nullptr);
}

TEST_CASE("nr/gnb/gtp: limiter isolates both directions, scopes and cleanup")
{
    RateLimiter limits;
    const auto a = MakeSessionResInd(11, 1);
    const auto b = MakeSessionResInd(11, 2);
    const auto c = MakeSessionResInd(12, 1);

    // A packet larger than capacity cannot pass regardless of wall-clock refill.
    limits.updateUeUplinkLimit(11, 100);
    limits.updateUeDownlinkLimit(11, 200);
    CHECK_FALSE(limits.allowUplinkPacket(b, 101));
    CHECK(limits.allowDownlinkPacket(b, 101));
    CHECK_FALSE(limits.allowDownlinkPacket(b, 201));
    CHECK(limits.allowUplinkPacket(c, 200));
    CHECK(limits.allowDownlinkPacket(c, 201));

    limits.updateSessionUplinkLimit(a, 10);
    limits.updateSessionDownlinkLimit(a, 20);
    CHECK_FALSE(limits.allowUplinkPacket(a, 11));
    CHECK_FALSE(limits.allowDownlinkPacket(a, 21));
    CHECK(limits.allowUplinkPacket(b, 11));
    CHECK(limits.allowDownlinkPacket(b, 21));

    for (int i = 0; i < 2; ++i)
    {
        limits.updateSessionUplinkLimit(a, 0);
        limits.updateSessionDownlinkLimit(a, 0);
    }
    CHECK(limits.allowUplinkPacket(a, 11));
    CHECK(limits.allowDownlinkPacket(a, 21));
    CHECK_FALSE(limits.allowUplinkPacket(b, 101));
    CHECK_FALSE(limits.allowDownlinkPacket(b, 201));
    for (int i = 0; i < 2; ++i)
    {
        limits.updateUeUplinkLimit(11, 0);
        limits.updateUeDownlinkLimit(11, 0);
    }
    CHECK(limits.allowUplinkPacket(a, 101));
    CHECK(limits.allowDownlinkPacket(b, 201));
}

TEST_CASE("nr/gnb/gtp: production decoder and task drop incomplete IPv4 or GTP-U")
{
    GtpFixture f;
    f.context(11);
    f.session(11, 1, 101);
    for (auto hex : {"", "30ff0000000000", "30ff001400000065", "30ff000000000065",
                     "30ff00010000006545", "30ff001400000065450000280001000040110000c0000201c0000202",
                     "30ff001400000065650000140001000040110000c0000201c0000202",
                     "34ff0008000000650000008500080000"})
    {
        CAPTURE(hex);
        f.receive(OctetString::FromHex(hex));
        CHECK(f.radioMessage() == nullptr);
    }
    f.uplink(99, 1, OctetString::Empty());
    CHECK(f.radioMessage() == nullptr);
    CHECK(f.downlink(101, 20) != nullptr);
}

TEST_CASE("nr/gnb/gtp: fixed UL session-container vector round trips through the production codec")
{
    auto wire = OctetString::FromHex("34ff001c123400010000008501100900450000140001000040110000c0000201c0000202");
    auto decoded = gtp::DecodeGtpMessage(OctetView(wire));
    REQUIRE(decoded);
    CHECK(decoded->teid == 0x12340001);
    REQUIRE(decoded->extHeaders.size() == 1);
    auto &container = dynamic_cast<gtp::PduSessionContainerExtHeader &>(*decoded->extHeaders[0]);
    auto *ul = dynamic_cast<gtp::UlPduSessionInformation *>(container.pduSessionInformation.get());
    REQUIRE(ul);
    CHECK(ul->qfi == 9);
    OctetString encoded;
    REQUIRE(gtp::EncodeGtpMessage(*decoded, encoded));
    CHECK(encoded.toHexString() == wire.toHexString());
}
