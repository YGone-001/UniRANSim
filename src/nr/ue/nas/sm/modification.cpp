#include "sm.hpp"

#include <nr/ue/nas/mm/mm.hpp>

namespace nr::ue
{
namespace
{

bool ApplyFlowDescription(const nas::IEQoSFlowDescriptions &descriptions, uint8_t oldFlow, uint8_t newFlow,
                          std::optional<uint8_t> &fiveQi)
{
    if (descriptions.list.size() != 1)
        return false;
    const auto &description = descriptions.list.front();
    if (description.qfi != (newFlow ? newFlow : oldFlow) || !description.qfi)
        return false;

    using Operation = nas::EQoSOperationCode;
    if (!newFlow)
    {
        if (description.opCode != Operation::DELETE_EXISTING || description.eBit || description.numOfParameters ||
            !description.parameterList.empty())
            return false;
        fiveQi.reset();
        return true;
    }

    const auto expected = oldFlow ? Operation::MODIFY_EXISTING : Operation::CREATE_NEW;
    if (description.opCode != expected || (!oldFlow && !description.eBit) || description.numOfParameters != 1 ||
        description.parameterList.size() != 1)
        return false;
    const auto &parameter = description.parameterList.front();
    if (!parameter || parameter->identifier != 1 || parameter->content.length() != 1 ||
        !sdap::SupportedNonGbr5Qi(parameter->content.data()[0]))
        return false;
    fiveQi = parameter->content.data()[0];
    return true;
}

} // namespace

void NasSm::receiveModification(const nas::PduSessionModificationCommand &msg)
{
    if (!m_base->config->rlsFullBearer)
    {
        sendSmCause(nas::ESmCause::MESSAGE_TYPE_NON_EXISTENT_OR_NOT_IMPLEMENTED, msg.pti, msg.pduSessionId);
        return;
    }

    const int psi = msg.pduSessionId;
    if (msg.pti != 0)
    {
        // This profile never initiates a UE-requested modification.
        sendSmCause(msg.pti == 255 ? nas::ESmCause::INVALID_PTI_VALUE : nas::ESmCause::PTI_MISMATCH, msg.pti, psi);
        return;
    }
    if (m_modificationProposal && m_modificationProposal->map.session != psi)
        return;

    const auto reject = [&](nas::ESmCause cause) {
        nas::PduSessionModificationCommandReject response;
        response.pduSessionId = psi;
        response.pti = 0;
        response.smCause.value = cause;
        sendSmMessage(psi, response);
    };
    const auto active = m_drbBindings.find(psi);
    const auto policy = m_qosPolicies.find(psi);
    if (m_pduSessions[psi]->psState != EPsState::ACTIVE || active == m_drbBindings.end() ||
        policy == m_qosPolicies.end() || active->second.epoch != m_mm->m_connectedRadioEpoch)
    {
        reject(nas::ESmCause::PDU_SESSION_DOES_NOT_EXIST);
        return;
    }
    const auto &binding = m_modificationProposal ? *m_modificationProposal : active->second;
    if (!binding.sameBearer(active->second) || m_stagedModification || msg.smCause || msg.sessionAmbr ||
        msg.rqTimerValue || msg.alwaysOnPduSessionIndication || msg.mappedEpsBearerContexts ||
        msg.extendedProtocolConfigurationOptions || (!msg.authorizedQoSRules && !msg.authorizedQoSFlowDescriptions))
    {
        reject(nas::ESmCause::SEMANTIC_ERROR_IN_THE_QOS_OPERATION);
        return;
    }

    const auto oldFlow = active->second.map.additionalFlow;
    const auto newFlow = binding.map.additionalFlow;
    auto fiveQi = newFlow ? policy->second.additional5Qi : std::nullopt;
    const auto families = platform::ip::SessionFamilies(static_cast<unsigned>(m_pduSessions[psi]->sessionType));
    const OctetString empty;
    auto rules = families ? policy->second.rules.modified(msg.authorizedQoSRules ? msg.authorizedQoSRules->data : empty,
                                                          *families, newFlow) : std::nullopt;
    if (!rules || (msg.authorizedQoSFlowDescriptions &&
                   !ApplyFlowDescription(*msg.authorizedQoSFlowDescriptions, oldFlow, newFlow, fiveQi)))
    {
        reject(nas::ESmCause::SEMANTIC_ERROR_IN_THE_QOS_OPERATION);
        return;
    }
    if (m_modificationProposal)
        m_stagedModification = PolicyChange{m_modificationToken, binding, {std::move(*rules), fiveQi}};
    else
    {
        policy->second = {std::move(*rules), fiveQi};
        sendModificationComplete(psi);
    }
}

void NasSm::finishModification(const NmUeRrcToNas &message)
{
    if (!m_stagedModification || message.dataTransaction != m_stagedModification->token ||
        message.radioEpoch != m_mm->m_connectedRadioEpoch || !message.drb.sameBearer(m_stagedModification->binding) ||
        message.drb.map.additionalFlow != m_stagedModification->binding.map.additionalFlow)
        return;
    auto changed = std::move(*m_stagedModification);
    m_stagedModification.reset();
    const int psi = changed.binding.map.session;
    const auto active = m_drbBindings.find(psi);
    const auto policy = m_qosPolicies.find(psi);
    if (active == m_drbBindings.end() || policy == m_qosPolicies.end() || !active->second.sameBearer(changed.binding))
        return;
    active->second = changed.binding;
    policy->second = std::move(changed.policy);
    sendModificationComplete(psi);
}

void NasSm::sendModificationComplete(int psi)
{
    nas::PduSessionModificationComplete response;
    response.pduSessionId = psi;
    response.pti = 0;
    sendSmMessage(psi, response);
}

} // namespace nr::ue
