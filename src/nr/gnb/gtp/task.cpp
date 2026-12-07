//
// This file is a part of UERANSIM project.
// Copyright (c) 2027 ALİ GÜNGÖR.
//
// https://github.com/aligungr/UERANSIM/
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#include "task.hpp"

#include <nr/gnb/gtp/proto.hpp>
#include <nr/gnb/rls/task.hpp>
#include <nr/gnb/ngap/task.hpp>
#include <platform/ip/packet.hpp>
#include <utils/common.hpp>
#include <utils/constants.hpp>
#include <utils/libc_error.hpp>

#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestItem.h>

namespace nr::gnb
{
namespace
{
bool AcceptsPacket(PduSessionType sessionType, const OctetString &pdu)
{
    const auto packet = platform::ip::Parse(pdu.data(), pdu.length());
    if (!packet)
        return false;
    return sessionType == PduSessionType::IPv4v6 ||
           (sessionType == PduSessionType::IPv4 && packet->family == platform::ip::Family::IPv4) ||
           (sessionType == PduSessionType::IPv6 && packet->family == platform::ip::Family::IPv6);
}
} // namespace

GtpTask::GtpTask(TaskBase *base)
    : m_base{base}, m_udpServer{}, m_ueContexts{}, m_rateLimiter(std::make_unique<RateLimiter>()), m_pduSessions{},
      m_sessionTree{}
{
    m_logger = m_base->logBase->makeUniqueLogger("gtp");
}

void GtpTask::onStart()
{
    try
    {
        m_udpServer = new udp::UdpServerTask(m_base->config->gtpIp, cons::GtpPort, this);
        m_udpServer->start();
    }
    catch (const LibError &e)
    {
        m_logger->err("GTP/UDP task could not be created. %s", e.what());
    }
}

void GtpTask::onQuit()
{
    if (m_udpServer)
    {
        m_udpServer->quit();
        delete m_udpServer;
    }

    m_ueContexts.clear();
}

void GtpTask::onLoop()
{
    auto msg = take();
    if (!msg)
        return;

    switch (msg->msgType)
    {
    case NtsMessageType::GNB_NGAP_TO_GTP: {
        auto &w = dynamic_cast<NmGnbNgapToGtp &>(*msg);
        switch (w.present)
        {
        case NmGnbNgapToGtp::UE_CONTEXT_UPDATE: {
            handleUeContextUpdate(*w.update);
            break;
        }
        case NmGnbNgapToGtp::UE_CONTEXT_RELEASE: {
            handleUeContextDelete(w.ueId);
            break;
        }
        case NmGnbNgapToGtp::SESSION_CREATE: {
            handleSessionCreate(std::move(w.resource));
            break;
        }
        case NmGnbNgapToGtp::DATA_TRANSACTION:
            handleDataTransaction(w);
            break;
        case NmGnbNgapToGtp::SESSION_RELEASE: {
            handleSessionRelease(w.ueId, w.psi);
            break;
        }
        }
        break;
    }
    case NtsMessageType::GNB_RLS_TO_GTP: {
        auto &w = dynamic_cast<NmGnbRlsToGtp &>(*msg);
        switch (w.present)
        {
        case NmGnbRlsToGtp::DATA_PDU_DELIVERY: {
            handleUplinkData(w.ueId, w.psi, std::move(w.pdu), w.drb, w.qfi);
            break;
        }
        }
        break;
    }
    case NtsMessageType::UDP_SERVER_RECEIVE:
        handleUdpReceive(dynamic_cast<udp::NwUdpServerReceive &>(*msg));
        break;
    default:
        m_logger->unhandledNts(*msg);
        break;
    }
}

void GtpTask::handleUeContextUpdate(const GtpUeContextUpdate &msg)
{
    if (!m_ueContexts.count(msg.ueId))
        m_ueContexts[msg.ueId] = std::make_unique<GtpUeContext>(msg.ueId);

    auto &ue = m_ueContexts[msg.ueId];
    ue->ueAmbr = msg.ueAmbr;

    updateAmbrForUe(ue->ueId);
}

void GtpTask::handleDataTransaction(NmGnbNgapToGtp &message)
{
    auto result = std::make_unique<NmGnbGtpToNgap>();
    result->ueId = message.ueId;
    result->epoch = message.epoch;
    result->transaction = message.transaction;
    if (message.flowChange)
    {
        const auto &[old, candidate] = *message.flowChange;
        const auto active = m_pduSessions.find(MakeSessionResInd(message.ueId, old.map.session));
        if (active != m_pduSessions.end() && message.additions.empty() && message.releases.empty() &&
            old.epoch == message.epoch && old.sameBearer(active->second->radioBinding) &&
            old.map.additionalFlow == active->second->radioBinding.map.additionalFlow &&
            old.sameBearer(candidate) && candidate.map.valid())
        {
            active->second->radioBinding = candidate;
            result->accepted = true;
        }
        m_base->ngapTask->push(std::move(result));
        return;
    }
    bool valid = m_udpServer && m_ueContexts.count(message.ueId) &&
                 message.additions.empty() != message.releases.empty();
    std::set<uint32_t> teids;
    std::set<int> sessions;
    for (const auto &resource : message.additions)
        valid = valid && resource && resource->ueId == message.ueId && resource->downTunnel.teid &&
                resource->radioBinding.epoch == message.epoch && resource->radioBinding.map.valid() &&
                resource->radioBinding.map.session == resource->psi &&
                sessions.insert(resource->psi).second && teids.insert(resource->downTunnel.teid).second &&
                !m_sessionTree.findBySessionId(message.ueId, resource->psi) &&
                !m_sessionTree.findByDownTeid(resource->downTunnel.teid);
    for (int psi : message.releases)
    {
        const auto it = m_pduSessions.find(MakeSessionResInd(message.ueId, psi));
        valid = valid && it != m_pduSessions.end() && it->second->radioBinding.epoch == message.epoch;
    }
    if (valid)
    {
        for (auto &resource : message.additions)
            handleSessionCreate(std::move(resource));
        for (int psi : message.releases)
            handleSessionRelease(message.ueId, psi);
    }
    result->accepted = valid;
    m_base->ngapTask->push(std::move(result));
}

void GtpTask::handleSessionCreate(std::unique_ptr<PduSessionResource> session)
{
    if (!session)
        return;

    if (!m_ueContexts.count(session->ueId))
    {
        m_logger->err("PDU session resource could not be created, UE context with ID[%d] not found", session->ueId);
        return;
    }

    const auto sessionInd = MakeSessionResInd(session->ueId, session->psi);
    if (!m_sessionTree.insert(sessionInd, session->downTunnel.teid))
    {
        m_logger->err("Duplicate or invalid PDU session or downlink TEID for UE[%d] PSI[%d]", session->ueId,
                      session->psi);
        return;
    }

    m_pduSessions.emplace(sessionInd, std::move(session));
    updateAmbrForSession(sessionInd);
}

void GtpTask::handleSessionRelease(int ueId, int psi)
{
    if (!m_ueContexts.count(ueId))
    {
        m_logger->err("PDU session resource could not be released, UE context with ID[%d] not found", ueId);
        return;
    }

    const auto sessionInd = MakeSessionResInd(ueId, psi);
    auto session = m_pduSessions.find(sessionInd);
    if (session == m_pduSessions.end())
        return;

    m_rateLimiter->updateSessionUplinkLimit(sessionInd, 0);
    m_rateLimiter->updateSessionDownlinkLimit(sessionInd, 0);
    m_sessionTree.remove(sessionInd, session->second->downTunnel.teid);
    m_pduSessions.erase(session);
}

void GtpTask::handleUeContextDelete(int ueId)
{
    std::vector<uint64_t> sessions;
    m_sessionTree.enumerateByUe(ueId, sessions);
    for (const auto session : sessions)
        handleSessionRelease(ueId, GetPsi(session));

    // Remove all user information from rate limiter
    m_rateLimiter->updateUeUplinkLimit(ueId, 0);
    m_rateLimiter->updateUeDownlinkLimit(ueId, 0);

    // Remove UE context
    m_ueContexts.erase(ueId);
}

void GtpTask::handleUplinkData(int ueId, int psi, OctetString &&pdu, const bearer::Binding &binding, uint8_t selectedQfi)
{
    if (!m_udpServer)
        return;

    uint64_t sessionInd = MakeSessionResInd(ueId, psi);

    if (!m_pduSessions.count(sessionInd))
    {
        m_logger->err("Uplink data failure, PDU session not found. UE[%d] PSI[%d]", ueId, psi);
        return;
    }

    auto &pduSession = m_pduSessions[sessionInd];
    if (!AcceptsPacket(pduSession->sessionType, pdu))
        return;
    int qfi = 0;
    if (m_base->config->rlsFullBearer)
    {
        const auto &expected = pduSession->radioBinding;
        if (!expected.map.valid() || expected.epoch != binding.epoch || expected.generation != binding.generation ||
            expected.map.session != binding.map.session || expected.map.bearer != binding.map.bearer ||
            expected.map.channel != binding.map.channel || expected.map.flow != binding.map.flow ||
            !expected.map.contains(selectedQfi))
            return;
        qfi = selectedQfi;
    }
    else
    {
        const auto &flows = pduSession->qosFlows;
        if (!flows || flows->list.count == 0 || !flows->list.array || !flows->list.array[0])
            return;
        qfi = static_cast<int>(flows->list.array[0]->qosFlowIdentifier);
    }

    if (m_rateLimiter->allowUplinkPacket(sessionInd, static_cast<int64_t>(pdu.length())))
    {
        gtp::GtpMessage gtp{};
        gtp.payload = std::move(pdu);
        gtp.msgType = gtp::GtpMessage::MT_G_PDU;
        gtp.teid = pduSession->upTunnel.teid;

        auto ul = std::make_unique<gtp::UlPduSessionInformation>();
        ul->qfi = qfi;

        auto cont = std::make_unique<gtp::PduSessionContainerExtHeader>();
        cont->pduSessionInformation = std::move(ul);
        gtp.extHeaders.push_back(std::move(cont));

        OctetString gtpPdu;
        if (!gtp::EncodeGtpMessage(gtp, gtpPdu))
            m_logger->err("Uplink data failure, GTP encoding failed");
        else
            m_udpServer->send(InetAddress(pduSession->upTunnel.address, cons::GtpPort), gtpPdu);
    }
}

void GtpTask::handleUdpReceive(const udp::NwUdpServerReceive &msg)
{
    OctetView buffer{msg.packet};
    auto gtp = gtp::DecodeGtpMessage(buffer);

    if (!gtp)
    {
        m_logger->warn("Ignoring malformed GTP-U packet");
        return;
    }

    switch (gtp->msgType)
    {
    case gtp::GtpMessage::MT_G_PDU: {
        auto sessionInd = m_sessionTree.findByDownTeid(gtp->teid);
        if (sessionInd == 0)
        {
            m_logger->err("TEID %d not found on GTP-U Downlink", gtp->teid);
            return;
        }

        const auto session = m_pduSessions.find(sessionInd);
        if (session == m_pduSessions.end() || !AcceptsPacket(session->second->sessionType, gtp->payload))
            return;

        bearer::Binding binding{};
        uint8_t qfi{};
        if (m_base->config->rlsFullBearer)
        {
            binding = session->second->radioBinding;
            if (!binding.map.valid() || msg.fromAddress != InetAddress(session->second->upTunnel.address, cons::GtpPort) ||
                gtp->extHeaders.size() != 1 ||
                gtp->extHeaders.front()->type != gtp::ExtHeaderType::PduSessionContainerExtHeader)
            {
                m_logger->debug("NR full profile refused N3 peer or PDU Session Container");
                return;
            }
            const auto &container = static_cast<const gtp::PduSessionContainerExtHeader &>(*gtp->extHeaders.front());
            const auto *dl = dynamic_cast<const gtp::DlPduSessionInformation *>(container.pduSessionInformation.get());
            if (!dl || !binding.map.contains(dl->qfi) || dl->rqi || dl->qmp || dl->ppi || dl->dlQfiSeq)
            {
                m_logger->debug("NR full profile refused inconsistent N3 QFI");
                return;
            }
            qfi = dl->qfi;
        }
        if (m_rateLimiter->allowDownlinkPacket(sessionInd, gtp->payload.length()))
        {
            auto w = std::make_unique<NmGnbGtpToRls>(NmGnbGtpToRls::DATA_PDU_DELIVERY);
            w->ueId = GetUeId(sessionInd);
            w->psi = GetPsi(sessionInd);
            w->drb = binding;
            w->qfi = qfi;
            w->pdu = std::move(gtp->payload);
            m_base->rlsTask->push(std::move(w));
        }
        return;
    }
    case gtp::GtpMessage::MT_ECHO_REQUEST: {
        if (!m_udpServer)
            return;

        gtp::GtpMessage gtpResponse{};
        gtpResponse.msgType = gtp::GtpMessage::MT_ECHO_RESPONSE;
        gtpResponse.seq = gtp->seq;
        gtpResponse.payload = OctetString::FromOctet2({14, 0});

        OctetString gtpPdu;
        if (gtp::EncodeGtpMessage(gtpResponse, gtpPdu))
            m_udpServer->send(msg.fromAddress, gtpPdu);
        else
            m_logger->err("Uplink data failure, GTP encoding failed");
        return;
    }
    default: {
        m_logger->err("Unhandled GTP-U message type: %d", gtp->msgType);
        return;
    }
    }
}

void GtpTask::updateAmbrForUe(int ueId)
{
    if (!m_ueContexts.count(ueId))
        return;

    auto &ue = m_ueContexts[ueId];
    m_rateLimiter->updateUeUplinkLimit(ueId, ue->ueAmbr.ulAmbr);
    m_rateLimiter->updateUeDownlinkLimit(ueId, ue->ueAmbr.dlAmbr);
}

void GtpTask::updateAmbrForSession(uint64_t pduSession)
{
    if (!m_pduSessions.count(pduSession))
        return;

    auto &sess = m_pduSessions[pduSession];
    m_rateLimiter->updateSessionUplinkLimit(pduSession, sess->sessionAmbr.ulAmbr);
    m_rateLimiter->updateSessionDownlinkLimit(pduSession, sess->sessionAmbr.dlAmbr);
}

} // namespace nr::gnb
