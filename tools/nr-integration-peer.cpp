#include "nr-fixture-user-plane.hpp"
#include "nr-fixture-rrc.hpp"

#include <asn/ngap/ASN_NGAP_AllowedNSSAI-Item.h>
#include <asn/ngap/ASN_NGAP_AssociatedQosFlowItem.h>
#include <asn/ngap/ASN_NGAP_GTPTunnel.h>
#include <asn/ngap/ASN_NGAP_FiveG-S-TMSI.h>
#include <asn/ngap/ASN_NGAP_TAIListForPagingItem.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemSUReq.h>
#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestItem.h>
#include <asn/ngap/ASN_NGAP_NonDynamic5QIDescriptor.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleasedItemRelRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemSURes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceToReleaseItemRelCmd.h>
#include <asn/ngap/ASN_NGAP_PLMNSupportItem.h>
#include <asn/ngap/ASN_NGAP_ServedGUAMIItem.h>
#include <asn/ngap/ASN_NGAP_SecurityResult.h>
#include <asn/ngap/ASN_NGAP_SliceSupportItem.h>
#include <asn/ngap/ASN_NGAP_UE-NGAP-ID-pair.h>
#include <asn/ngap/ASN_NGAP_UEContextReleaseRequest.h>

#include <lib/crypt/crypt.hpp>
#include <lib/crypt/milenage.hpp>
#include <asn/ngap/ASN_NGAP_UnsuccessfulOutcome.h>
#include <asn/ngap/ASN_NGAP_InitialContextSetupFailure.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <nr/ue/nas/enc.hpp>
#include <nr/ue/nas/keys.hpp>

namespace nr_fixture
{
constexpr uint32_t ulTeid(int psi) { return 0x12340000u + psi; }
constexpr int sessionQfi(int psi, bool full) { return full && psi == 2 ? 17 : 9; }

bool ipFixture()
{
    const auto *scenario = std::getenv("UNIRANSIM_NR_FIXTURE_DATA_SCENARIO");
    return scenario && (std::strcmp(scenario, "ipv6") == 0 || std::strcmp(scenario, "ipv4v6") == 0);
}

void N2::initialContext(const OctetString &securityKey, const OctetString &nas, const std::string &scenario) const
{
    auto pdu = makePdu<ASN_NGAP_InitialContextSetupRequest>();
    addIds(*pdu);
    addIe<ASN_NGAP_UEAggregateMaximumBitRate_t>(*pdu, asn_DEF_ASN_NGAP_UEAggregateMaximumBitRate,
        ASN_NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate, ASN_NGAP_Criticality_reject, [](auto &value) {
            asn::SetUnsigned64(ipFixture() ? 65536 : 960, value.uEAggregateMaximumBitRateDL);
            asn::SetUnsigned64(ipFixture() ? 65536 : 4096, value.uEAggregateMaximumBitRateUL);
        });
    addIe<ASN_NGAP_GUAMI_t>(*pdu, asn_DEF_ASN_NGAP_GUAMI, ASN_NGAP_ProtocolIE_ID_id_GUAMI,
        ASN_NGAP_Criticality_reject, [](auto &v) {
            asn::SetOctetString3(v.pLMNIdentity, octet3{0x99f907});
            asn::SetBitStringInt<8>(1, v.aMFRegionID);
            asn::SetBitStringInt<10>(1, v.aMFSetID);
            asn::SetBitStringInt<6>(1, v.aMFPointer);
        });
    addIe<ASN_NGAP_AllowedNSSAI_t>(*pdu, asn_DEF_ASN_NGAP_AllowedNSSAI, ASN_NGAP_ProtocolIE_ID_id_AllowedNSSAI,
        ASN_NGAP_Criticality_reject, [](auto &v) {
            auto *item = asn::New<ASN_NGAP_AllowedNSSAI_Item>();
            asn::SetOctetString1(item->s_NSSAI.sST, 1);
            asn::SequenceAdd(v, item);
        });
    addIe<ASN_NGAP_UESecurityCapabilities_t>(*pdu, asn_DEF_ASN_NGAP_UESecurityCapabilities,
        ASN_NGAP_ProtocolIE_ID_id_UESecurityCapabilities, ASN_NGAP_Criticality_reject, [&](auto &v) {
            asn::SetBitStringInt<16>(scenario == "capability" ? 0x8000 : 0x4000, v.nRencryptionAlgorithms);
            asn::SetBitStringInt<16>(0x4000, v.nRintegrityProtectionAlgorithms);
            asn::SetBitStringInt<16>(0, v.eUTRAencryptionAlgorithms);
            asn::SetBitStringInt<16>(0, v.eUTRAintegrityProtectionAlgorithms);
        });
    if (scenario != "missing-key")
        addIe<ASN_NGAP_SecurityKey_t>(*pdu, asn_DEF_ASN_NGAP_SecurityKey, ASN_NGAP_ProtocolIE_ID_id_SecurityKey,
            ASN_NGAP_Criticality_reject, [&](auto &v) { asn::SetBitString(v, securityKey); });
    if (nas.length())
        addNas(*pdu, nas);
    send(pdu, ueStream);
    if (scenario.empty() || (scenario == "success" || scenario == "full") || scenario == "protected-mac")
    {
        auto response = outcome(14);
        checkIds(response->choice.successfulOutcome->value.choice.InitialContextSetupResponse);
        return;
    }
    uint16_t stream{};
    auto response = receive(0x40, 14, stream);
    auto &failure = response->choice.unsuccessfulOutcome->value.choice.InitialContextSetupFailure;
    checkIds(failure);
    const auto *cause = asn::ngap::GetProtocolIe(&failure, ASN_NGAP_ProtocolIE_ID_id_Cause);
    require(stream == ueStream && cause && cause->Cause.present == ASN_NGAP_Cause_PR_radioNetwork,
            "Initial Context Setup did not produce a UE-associated radio-network failure");
    std::cout << "NR-INITIAL-CONTEXT-SECURITY-FAILURE scenario=" << scenario << std::endl;
}

static OctetString setupTransfer(int psi, bool full, bool requireProtection, int ipType)
{
    ASN_NGAP_PDUSessionResourceSetupRequestTransfer_t transfer{};
    auto *ambr = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
    ambr->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate;
    ambr->criticality = ASN_NGAP_Criticality_reject;
    ambr->value.present =
        ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_PDUSessionAggregateMaximumBitRate;
    auto &rate = ambr->value.choice.PDUSessionAggregateMaximumBitRate;
    asn::SetUnsigned64(ipFixture() ? 65536 : 4096, rate.pDUSessionAggregateMaximumBitRateDL);
    asn::SetUnsigned64(ipFixture() ? 65536 : 1024, rate.pDUSessionAggregateMaximumBitRateUL);
    asn::ngap::AddProtocolIe(transfer, ambr);

    auto *tunnel = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
    tunnel->id = ASN_NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation;
    tunnel->criticality = ASN_NGAP_Criticality_reject;
    tunnel->value.present = ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_UPTransportLayerInformation;
    auto &transport = tunnel->value.choice.UPTransportLayerInformation;
    transport.present = ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    transport.choice.gTPTunnel = asn::New<ASN_NGAP_GTPTunnel>();
    asn::SetBitString(transport.choice.gTPTunnel->transportLayerAddress, OctetString::FromHex("7f000003"));
    asn::SetOctetString4(transport.choice.gTPTunnel->gTP_TEID, octet4{ulTeid(psi)});
    asn::ngap::AddProtocolIe(transfer, tunnel);

    auto *type = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
    type->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionType;
    type->criticality = ASN_NGAP_Criticality_reject;
    type->value.present = ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_PDUSessionType;
    type->value.choice.PDUSessionType = ipType == 1 ? ASN_NGAP_PDUSessionType_ipv4 :
        ipType == 2 ? ASN_NGAP_PDUSessionType_ipv6 : ASN_NGAP_PDUSessionType_ipv4v6;
    asn::ngap::AddProtocolIe(transfer, type);

    if (full)
    {
        auto *security = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
        security->id = ASN_NGAP_ProtocolIE_ID_id_SecurityIndication;
        security->criticality = ASN_NGAP_Criticality_reject;
        security->value.present = ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_SecurityIndication;
        auto &policy = security->value.choice.SecurityIndication;
        policy.integrityProtectionIndication = requireProtection ? ASN_NGAP_IntegrityProtectionIndication_required
                                                               : ASN_NGAP_IntegrityProtectionIndication_not_needed;
        policy.confidentialityProtectionIndication = ASN_NGAP_ConfidentialityProtectionIndication_required;
        asn::ngap::AddProtocolIe(transfer, security);
    }

    auto *flows = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
    flows->id = ASN_NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList;
    flows->criticality = ASN_NGAP_Criticality_reject;
    flows->value.present = ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_QosFlowSetupRequestList;
    auto *flow = asn::New<ASN_NGAP_QosFlowSetupRequestItem>();
    flow->qosFlowIdentifier = sessionQfi(psi, full);
    auto &params = flow->qosFlowLevelQosParameters;
    params.qosCharacteristics.present = ASN_NGAP_QosCharacteristics_PR_nonDynamic5QI;
    params.qosCharacteristics.choice.nonDynamic5QI = asn::New<ASN_NGAP_NonDynamic5QIDescriptor>();
    params.qosCharacteristics.choice.nonDynamic5QI->fiveQI = 9;
    params.allocationAndRetentionPriority.priorityLevelARP = 8;
    asn::SequenceAdd(flows->value.choice.QosFlowSetupRequestList, flow);
    asn::ngap::AddProtocolIe(transfer, flows);

    auto result = codec::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, &transfer);
    ASN_STRUCT_RESET(asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, &transfer);
    require(result.length() > 0, "unable to encode setup transfer");
    return result;
}

uint32_t N2::sessionSetup(int psi, const OctetString &nas, bool reject, bool full, bool requireProtection,
                          bool releaseWhilePending, int ipType) const
{
    auto pdu = makePdu<ASN_NGAP_PDUSessionResourceSetupRequest>();
    addIds(*pdu);
    addIe<ASN_NGAP_PDUSessionResourceSetupListSUReq_t>(*pdu, asn_DEF_ASN_NGAP_PDUSessionResourceSetupListSUReq,
        ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListSUReq, ASN_NGAP_Criticality_reject, [&](auto &list) {
            auto *item = asn::New<ASN_NGAP_PDUSessionResourceSetupItemSUReq>();
            item->pDUSessionID = psi;
            asn::SetOctetString1(item->s_NSSAI.sST, 1);
            if (nas.length())
            {
                item->pDUSessionNAS_PDU = asn::New<ASN_NGAP_NAS_PDU_t>();
                asn::SetOctetString(*item->pDUSessionNAS_PDU, nas);
            }
            asn::SetOctetString(item->pDUSessionResourceSetupRequestTransfer, setupTransfer(psi, full, requireProtection, ipType));
            asn::SequenceAdd(list, item);
        });
    send(pdu, ueStream);
    if (releaseWhilePending)
    {
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (!std::filesystem::exists("rrc-config-pending"))
        {
            require(std::chrono::steady_clock::now() < deadline, "relay did not observe pending DRB configuration");
            std::this_thread::sleep_for(5ms);
        }
        sendSessionRelease(psi);
    }
    auto response = outcome(29);
    auto &msg = response->choice.successfulOutcome->value.choice.PDUSessionResourceSetupResponse;
    checkIds(msg);
    auto *success = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListSURes);
    auto *failure = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListSURes);
    if (reject)
    {
        require(!success && failure && failure->PDUSessionResourceFailedToSetupListSURes.list.count == 1,
                "invalid NGAP setup was not refused");
        return 0;
    }
    require(!failure && success && success->PDUSessionResourceSetupListSURes.list.count == 1,
            "NGAP setup did not accept one session");
    const auto *item = success->PDUSessionResourceSetupListSURes.list.array[0];
    require(item->pDUSessionID == psi, "NGAP setup response PSI mismatch");
    auto transfer = asn::WrapUnique(codec::Decode<ASN_NGAP_PDUSessionResourceSetupResponseTransfer>(
        asn_DEF_ASN_NGAP_PDUSessionResourceSetupResponseTransfer, item->pDUSessionResourceSetupResponseTransfer),
        asn_DEF_ASN_NGAP_PDUSessionResourceSetupResponseTransfer);
    require(transfer != nullptr, "setup response transfer decode failed");
    const auto &info = transfer->dLQosFlowPerTNLInformation;
    const auto &tunnel = info.uPTransportLayerInformation;
    require(tunnel.present == ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel &&
                asn::GetOctetString(tunnel.choice.gTPTunnel->transportLayerAddress) == OctetString::FromHex("7f000002") &&
                info.associatedQosFlowList.list.count == 1 &&
                info.associatedQosFlowList.list.array[0]->qosFlowIdentifier == sessionQfi(psi, full),
            "NGAP setup response DL address or QFI mismatch");
    if (full)
        require(transfer->securityResult &&
                    transfer->securityResult->integrityProtectionResult == ASN_NGAP_IntegrityProtectionResult_performed &&
                    transfer->securityResult->confidentialityProtectionResult == ASN_NGAP_ConfidentialityProtectionResult_performed,
                "protected setup did not report both security results");
    auto teid = static_cast<uint32_t>(asn::GetOctet4(tunnel.choice.gTPTunnel->gTP_TEID));
    require(teid != 0, "NGAP returned zero DL TEID");
    return teid;
}

void N2::sendSessionRelease(int psi, const OctetString &nas) const
{
    auto pdu = makePdu<ASN_NGAP_PDUSessionResourceReleaseCommand>();
    addIds(*pdu);
    if (nas.length())
        addNas(*pdu, nas);
    addIe<ASN_NGAP_PDUSessionResourceToReleaseListRelCmd_t>(*pdu, asn_DEF_ASN_NGAP_PDUSessionResourceToReleaseListRelCmd,
        ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceToReleaseListRelCmd, ASN_NGAP_Criticality_reject, [&](auto &list) {
            auto *item = asn::New<ASN_NGAP_PDUSessionResourceToReleaseItemRelCmd>();
            item->pDUSessionID = psi;
            ASN_NGAP_PDUSessionResourceReleaseCommandTransfer_t transfer{};
            transfer.cause.present = ASN_NGAP_Cause_PR_nas;
            transfer.cause.choice.nas = ASN_NGAP_CauseNas_normal_release;
            auto data = codec::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceReleaseCommandTransfer, &transfer);
            require(data.length() > 0, "unable to encode release transfer");
            asn::SetOctetString(item->pDUSessionResourceReleaseCommandTransfer, data);
            asn::SequenceAdd(list, item);
        });
    send(pdu, ueStream);
}

void N2::receiveSessionRelease(int psi) const
{
    auto pdu = outcome(28);
    auto &msg = pdu->choice.successfulOutcome->value.choice.PDUSessionResourceReleaseResponse;
    checkIds(msg);
    const auto *list = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceReleasedListRelRes);
    require(list && list->PDUSessionResourceReleasedListRelRes.list.count == 1 &&
                list->PDUSessionResourceReleasedListRelRes.list.array[0]->pDUSessionID == psi,
            "NGAP session release response PSI mismatch");
}

void N2::paging() const
{
    auto pdu = makePdu<ASN_NGAP_Paging>();
    addIe<ASN_NGAP_UEPagingIdentity_t>(*pdu, asn_DEF_ASN_NGAP_UEPagingIdentity,
        ASN_NGAP_ProtocolIE_ID_id_UEPagingIdentity, ASN_NGAP_Criticality_ignore, [](auto &identity) {
            identity.present = ASN_NGAP_UEPagingIdentity_PR_fiveG_S_TMSI;
            auto *tmsi = identity.choice.fiveG_S_TMSI = asn::New<ASN_NGAP_FiveG_S_TMSI>();
            asn::SetBitStringInt<10>(0x143, tmsi->aMFSetID);
            asn::SetBitStringInt<6>(0x2b, tmsi->aMFPointer);
            asn::SetOctetString4(tmsi->fiveG_TMSI, octet4{0x11223345});
        });
    addIe<ASN_NGAP_TAIListForPaging_t>(*pdu, asn_DEF_ASN_NGAP_TAIListForPaging,
        ASN_NGAP_ProtocolIE_ID_id_TAIListForPaging, ASN_NGAP_Criticality_ignore, [](auto &list) {
            auto *item = asn::New<ASN_NGAP_TAIListForPagingItem>();
            asn::SetOctetString3(item->tAI.pLMNIdentity, octet3{0x99f907});
            asn::SetOctetString3(item->tAI.tAC, octet3{1});
            asn::SequenceAdd(list, item);
        });
    send(pdu, 0);
}

void N2::waitForContextReleaseRequest() const
{
    uint16_t stream{};
    auto pdu = receive(0x00, 42, stream);
    auto &request = pdu->choice.initiatingMessage->value.choice.UEContextReleaseRequest;
    checkIds(request);
    const auto *cause = asn::ngap::GetProtocolIe(&request, ASN_NGAP_ProtocolIE_ID_id_Cause);
    require(stream == ueStream && cause && cause->Cause.present == ASN_NGAP_Cause_PR_radioNetwork,
            "expected UE context release request after failed DRB configuration");
}

void N2::releaseContext() const
{
    auto pdu = makePdu<ASN_NGAP_UEContextReleaseCommand>();
    addIe<ASN_NGAP_UE_NGAP_IDs_t>(*pdu, asn_DEF_ASN_NGAP_UE_NGAP_IDs,
        ASN_NGAP_ProtocolIE_ID_id_UE_NGAP_IDs, ASN_NGAP_Criticality_reject, [&](auto &v) {
            v.present = ASN_NGAP_UE_NGAP_IDs_PR_uE_NGAP_ID_pair;
            v.choice.uE_NGAP_ID_pair = asn::New<ASN_NGAP_UE_NGAP_ID_pair>();
            v.choice.uE_NGAP_ID_pair->rAN_UE_NGAP_ID = ranId;
            asn::SetUnsigned64(amfId, v.choice.uE_NGAP_ID_pair->aMF_UE_NGAP_ID);
        });
    addIe<ASN_NGAP_Cause_t>(*pdu, asn_DEF_ASN_NGAP_Cause, ASN_NGAP_ProtocolIE_ID_id_Cause,
        ASN_NGAP_Criticality_ignore, [](auto &v) {
            v.present = ASN_NGAP_Cause_PR_nas;
            v.choice.nas = ASN_NGAP_CauseNas_normal_release;
        });
    send(pdu, ueStream);
    auto response = outcome(41);
    checkIds(response->choice.successfulOutcome->value.choice.UEContextReleaseComplete);
}

namespace security = nr::ue::nas_enc;
namespace keys = nr::ue::keys;

constexpr char supi[] = "imsi-999700000070001";
constexpr char testKey[] = "00112233445566778899aabbccddeeff";
constexpr char testOpc[] = "ffeeddccbbaa99887766554433221100";
constexpr Plmn plmn{999, 70, false};
constexpr auto nia2 = nas::ETypeOfIntegrityProtectionAlgorithm::IA2_128;
constexpr auto nea2 = nas::ETypeOfCipheringAlgorithm::EA2_128;

static OctetString encodeNas(const nas::NasMessage &msg)
{
    OctetString result;
    nas::EncodeNasMessage(msg, result);
    return result;
}

template <typename T> std::unique_ptr<T> expectNas(const OctetString &bytes)
{
    auto base = nas::DecodeNasMessage(OctetView(bytes));
    auto *typed = dynamic_cast<T *>(base.get());
    require(typed != nullptr, "unexpected NAS message type");
    base.release();
    return std::unique_ptr<T>(typed);
}

class NasPeer
{
    N2 &n2;
    nr::ue::NasSecurityContext securityContext{};
    uint8_t dlCount{};
    uint8_t ulCount{};

    OctetString protectedDownlink(const nas::PlainMmMessage &msg, bool newContext = false)
    {
        nr::ue::NasCount count{};
        count.sqn = dlCount++;
        auto bytes = encodeNas(msg);
        if (!newContext)
            crypto::EncryptEea2(static_cast<uint32_t>(count.toOctet4()), 1, 1, bytes, securityContext.keys.kNasEnc);
        nas::SecuredMmMessage envelope{};
        envelope.epd = nas::EExtendedProtocolDiscriminator::MOBILITY_MANAGEMENT_MESSAGES;
        envelope.sht = newContext ? nas::ESecurityHeaderType::INTEGRITY_PROTECTED_WITH_NEW_SECURITY_CONTEXT
                                  : nas::ESecurityHeaderType::INTEGRITY_PROTECTED_AND_CIPHERED;
        envelope.sequenceNumber = count.sqn;
        envelope.messageAuthenticationCode =
            octet4{security::ComputeMac(nia2, count, true, false, securityContext.keys.kNasInt, bytes)};
        envelope.plainNasMessage = std::move(bytes);
        return encodeNas(envelope);
    }

    template <typename T> std::unique_ptr<T> protectedUplink(bool newContext = false)
    {
        auto envelope = expectNas<nas::SecuredMmMessage>(n2.uplink());
        auto expected = newContext ? nas::ESecurityHeaderType::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_SECURITY_CONTEXT
                                   : nas::ESecurityHeaderType::INTEGRITY_PROTECTED_AND_CIPHERED;
        nr::ue::NasCount count{};
        count.sqn = ulCount++;
        require(envelope->sht == expected && envelope->sequenceNumber == count.sqn, "unexpected NAS security header or COUNT");
        auto mac = security::ComputeMac(nia2, count, true, true, securityContext.keys.kNasInt, envelope->plainNasMessage);
        require(mac == static_cast<uint32_t>(envelope->messageAuthenticationCode), "uplink NAS integrity check failed");
        crypto::DecryptEea2(static_cast<uint32_t>(count.toOctet4()), 1, 0, envelope->plainNasMessage,
                            securityContext.keys.kNasEnc);
        return expectNas<T>(envelope->plainNasMessage);
    }

    OctetString wrapSm(const nas::SmMessage &msg)
    {
        nas::DlNasTransport transport;
        transport.payloadContainerType.payloadContainerType = nas::EPayloadContainerType::N1_SM_INFORMATION;
        transport.payloadContainer = nas::IEPayloadContainer{encodeNas(msg)};
        transport.pduSessionId = nas::IEPduSessionIdentity2{static_cast<uint8_t>(msg.pduSessionId)};
        return protectedDownlink(transport);
    }

  public:
    explicit NasPeer(N2 &n2) : n2(n2) {}

    bool registerUe(const std::string &scenario)
    {
        auto registration = expectNas<nas::RegistrationRequest>(n2.initial());
        require(registration->registrationType.registrationType == nas::ERegistrationType::INITIAL_REGISTRATION &&
                    registration->mobileIdentity.type == nas::EIdentityType::SUCI && registration->ueSecurityCapability &&
                    !registration->requestedNSSAI,
                "unexpected Initial Registration Request after gNB slice selection");

        auto rand = OctetString::FromHex("6f584897e4e3b7a52317dbb50a9442e1");
        auto sqn = OctetString::FromHex("000000000021");
        auto amf = OctetString::FromHex("8000");
        auto milenage = crypto::milenage::Calculate(OctetString::FromHex(testOpc), OctetString::FromHex(testKey),
                                                    rand, sqn, amf);
        auto sqnMasked = OctetString::Xor(sqn, milenage.ak);
        auto autn = sqnMasked.copy();
        autn.append(amf);
        autn.append(milenage.mac_a);
        nas::AuthenticationRequest authentication;
        authentication.ngKSI.ksi = 1;
        authentication.abba = nas::IEAbba{OctetString::FromSpare(2)};
        authentication.authParamRAND = nas::IEAuthenticationParameterRand{rand.copy()};
        authentication.authParamAUTN = nas::IEAuthenticationParameterAutn{std::move(autn)};
        n2.downlink(encodeNas(authentication));
        auto response = expectNas<nas::AuthenticationResponse>(n2.uplink());
        const std::string snn = "5G:mnc070.mcc999.3gppnetwork.org";
        auto res = keys::CalculateResStar(OctetString::Concat(milenage.ck, milenage.ik), snn, rand, milenage.res);
        require(response->authenticationResponseParameter && response->authenticationResponseParameter->rawData == res,
                "5G-AKA RES* did not match the fixed synthetic subscription");

        nr::ue::UeConfig config{};
        config.supi = Supi::Parse(supi);
        securityContext.keys.abba = OctetString::FromSpare(2);
        securityContext.keys.kAusf = keys::CalculateKAusfFor5gAka(milenage.ck, milenage.ik, snn, sqnMasked);
        securityContext.integrity = nia2;
        securityContext.ciphering = nea2;
        keys::DeriveKeysSeafAmf(config, plmn, securityContext);
        keys::DeriveNasKeys(securityContext);
        nas::SecurityModeCommand command;
        command.ngKsi.ksi = 1;
        command.selectedNasSecurityAlgorithms.integrity = nia2;
        command.selectedNasSecurityAlgorithms.ciphering = nea2;
        command.replayedUeSecurityCapabilities = *registration->ueSecurityCapability;
        n2.downlink(protectedDownlink(command, true));
        const auto smcCount = ulCount;
        protectedUplink<nas::SecurityModeComplete>(true);
        std::cout << "NR-NAS-AUTHENTICATION-SECURITY 5G-AKA NEA2 NIA2" << std::endl;

        // Independent serialization of Annex A.9 at the core side, using the COUNT just verified against NAS.
        OctetString s = OctetString::FromHex("6e000000000004010001");
        s.data()[4] = smcCount;
        auto gnbKey = crypto::HmacSha256(securityContext.keys.kAmf, s);
        if (scenario == "wrong-key")
            gnbKey.data()[0] ^= 0x01;
        if ((scenario == "success" || scenario == "full"))
        {
            // The fixture subprocess runs in the harness's private directory with synthetic keys only.
            std::ofstream reference("as-reference.key", std::ios::binary);
            reference.write(reinterpret_cast<const char *>(gnbKey.data()), gnbKey.length());
            require(reference.good(), "unable to save synthetic AS oracle key");
        }
        nas::RegistrationAccept accept;
        accept.registrationResult.registrationResult = nas::E5gsRegistrationResult::THREEGPP_ACCESS;
        accept.mobileIdentity.emplace();
        accept.mobileIdentity->type = nas::EIdentityType::GUTI;
        accept.mobileIdentity->gutiOrTmsi = GutiMobileIdentity{plmn, 1, 1, 1, octet4{0x11223344}};
        accept.allowedNSSAI.emplace();
        accept.allowedNSSAI->sNssais.emplace_back(1, std::nullopt, std::nullopt, std::nullopt);
        auto registrationAccept = protectedDownlink(accept);
        n2.initialContext(gnbKey, scenario.empty() ? OctetString{} : registrationAccept.copy(), scenario);
        if (scenario == "protected-mac")
        {
            require(!n2.waitForUplink(500), "modified protected Registration Accept caused unexpected N2 delivery");
            std::cout << "NR-PROTECTED-REGISTRATION-REJECTED" << std::endl;
            n2.releaseContext();
            return false;
        }
        if (!scenario.empty() && scenario != "success" && scenario != "full")
            return false;
        std::cout << "NR-INITIAL-CONTEXT-CONFIRMED UL-NAS-SMC-COUNT=" << static_cast<int>(smcCount) << std::endl;
        if (scenario.empty())
            n2.downlink(registrationAccept);
        protectedUplink<nas::RegistrationComplete>();
        std::cout << "NR-PRODUCTION-REGISTRATION" << std::endl;
        return true;
    }

    int receiveEstablishment(int psi, const char *dnn, int ipType = 1)
    {
        auto transport = protectedUplink<nas::UlNasTransport>();
        auto request = expectNas<nas::PduSessionEstablishmentRequest>(transport->payloadContainer.data);
        require(transport->payloadContainerType.payloadContainerType == nas::EPayloadContainerType::N1_SM_INFORMATION &&
                    transport->pduSessionId && transport->pduSessionId->value == psi && request->pduSessionId == psi &&
                    transport->dnn && transport->dnn->apn == nas::IEDnn{std::string(dnn)}.apn &&
                    transport->sNssai && transport->sNssai->sst == 1 &&
                    request->pduSessionType && static_cast<int>(request->pduSessionType->pduSessionType) == ipType,
                "PDU session request PSI, profile, DNN or slice mismatch");
        return request->pti;
    }

    uint32_t establish(int psi, int pti, const char *dnn, const OctetString &address, bool full,
                       const std::string &scenario = {}, int ipType = 1)
    {
        nas::PduSessionEstablishmentAccept accept;
        accept.pduSessionId = psi;
        accept.pti = pti;
        const auto type = static_cast<nas::EPduSessionType>(ipType);
        accept.selectedPduSessionType.pduSessionType = type;
        accept.selectedSscMode.sscMode = nas::ESscMode::SSC_MODE_1;
        accept.pduAddress = nas::IEPduAddress{type, address.copy()};
        auto rules = OctetString::FromHex(full ? "0100063130010120" : "0100033020");
        const int qfi = sessionQfi(psi, full);
        rules.appendOctet(scenario == "drb-nas-qfi" ? qfi + 1 : qfi);
        accept.authorizedQoSRules = nas::IEQoSRules{std::move(rules)};
        accept.sessionAmbr = nas::IESessionAmbr{nas::EUnitForSessionAmbr::MULT_4Kbps, octet2{1},
                                                nas::EUnitForSessionAmbr::MULT_1Kbps, octet2{1}};
        accept.sNssai.emplace(1, std::nullopt, std::nullopt, std::nullopt);
        accept.dnn.emplace(std::string(dnn));
        auto teid = n2.sessionSetup(psi, wrapSm(accept), !scenario.empty(), full, true,
                                    scenario == "drb-release-config", ipType);
        if (!scenario.empty())
            return 0;
        std::cout << "NR-PDU-SESSION psi=" << psi << " dnn=" << dnn << " sst=1 ul-teid=" << ulTeid(psi)
                  << " dl-teid=" << teid << " qfi=" << qfi << " ue-ambr-bps-ul-dl=4096/960"
                  << " session-ambr-bps-ul-dl=1024/4096" << std::endl;
        return teid;
    }

    void release(int psi, bool full)
    {
        nas::PduSessionReleaseCommand command;
        command.pduSessionId = psi;
        command.pti = 0;
        command.smCause.value = nas::ESmCause::REGULAR_DEACTIVATION;
        auto protectedCommand = wrapSm(command);
        if (full)
            n2.sendSessionRelease(psi, protectedCommand);
        else
        {
            n2.sendSessionRelease(psi);
            n2.receiveSessionRelease(psi);
            n2.downlink(protectedCommand);
        }
        auto transport = protectedUplink<nas::UlNasTransport>();
        auto response = expectNas<nas::PduSessionReleaseComplete>(transport->payloadContainer.data);
        require(transport->payloadContainerType.payloadContainerType == nas::EPayloadContainerType::N1_SM_INFORMATION &&
                    response->pduSessionId == psi, "NAS release response PSI mismatch");
        if (full)
            n2.receiveSessionRelease(psi);
        std::cout << "NR-SESSION-RELEASE psi=" << psi << std::endl;
    }
};

void waitForFixtureEvent(const char *name)
{
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (!std::filesystem::exists(name))
    {
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::runtime_error(std::string("missing DRB fixture event: ") + name);
        std::this_thread::sleep_for(5ms);
    }
}

} // namespace nr_fixture

int main(int argc, char **argv)
{
    using namespace nr_fixture;
    try
    {
        if (argc == 3 && std::strcmp(argv[1], "--change-rrc-configuration") == 0)
        {
            std::string hex;
            require(static_cast<bool>(std::cin >> hex) && hex.size() <= 4096, "missing RRC fixture");
            std::cout << changeDataConfig(OctetString::FromHex(hex), argv[2]).toHexString() << std::endl;
            return 0;
        }
        require(argc == 1, "unknown fixture arguments");
        Socket listener{socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_SCTP)};
        sctp_event_subscribe events{};
        events.sctp_data_io_event = 1;
        require(setsockopt(listener, IPPROTO_SCTP, SCTP_EVENTS, &events, sizeof(events)) == 0,
                "SCTP data events unavailable");
        bindSocket(listener, endpoint("127.0.0.3", 38412));
        require(listen(listener, 1) == 0, "SCTP listen failed");
        Socket upf{socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
        if (!ipFixture())
            bindSocket(upf, endpoint("127.0.0.3", 2152));
        std::cout << "NR-CORE-PEER-READY" << std::endl;

        require(readable(listener, 10000), "no gNB SCTP association");
        Socket association{accept(listener, nullptr, nullptr)};
        N2 n2(association);
        const char *profile = std::getenv("UNIRANSIM_NR_FIXTURE_PROFILE");
        if (profile && std::strcmp(profile, "barred") == 0)
        {
            n2.setup(true);
            return 0;
        }
        n2.setup();
        if (!ipFixture())
        {
            const auto echo = OctetString::FromHex("320100040000000012340000");
            sendDatagram(upf, endpoint("127.0.0.2", 2152), echo.data(), echo.length());
            require(readable(upf, 3000), "N3 Echo Response deadline");
            uint8_t reply[32];
            sockaddr_in from{};
            socklen_t fromSize = sizeof(from);
            const auto echoed = recvfrom(upf, reply, sizeof(reply), 0, reinterpret_cast<sockaddr *>(&from), &fromSize);
            const auto expected = OctetString::FromHex("3202000600000000123400000e00");
            require(echoed == expected.length() && std::memcmp(reply, expected.data(), expected.length()) == 0 &&
                        from.sin_addr.s_addr == endpoint("127.0.0.2", 2152).sin_addr.s_addr && ntohs(from.sin_port) == 2152,
                    "N3 Echo Response bytes or origin differ");
            std::cout << "NR-N3-ECHO" << std::endl;
        }

        NasPeer nas(n2);
        if (!nas.registerUe(profile ? profile : ""))
        {
            require(std::cin.get() == 'q', "negative security fixture did not receive cleanup acknowledgement");
            return 0;
        }

        const bool full = profile && std::strcmp(profile, "full") == 0;
        const char *dataScenario = std::getenv("UNIRANSIM_NR_FIXTURE_DATA_SCENARIO");
        if (ipFixture())
        {
            require(full, "IPv6 fixture requires profile 2");
            const int type = std::strcmp(dataScenario, "ipv6") == 0 ? 2 : 3;
            const auto address = OctetString::FromHex(type == 2 ? "0000000000001234" : "00000000000012340a460102");
            const auto alpha = [&] {
                return nas.establish(1, nas.receiveEstablishment(1, "alpha", type), "alpha", address, true, {}, type);
            };
            const auto first = alpha();
            nas.establish(2, nas.receiveEstablishment(2, "beta"), "beta", OctetString::FromHex("0a460202"), true);
            require(readable(STDIN_FILENO, 15000) && std::cin.get() == 'r', "initial IP test did not request release");
            nas.release(1, true);
            std::cout << "NR-IP-ALPHA-RELEASED" << std::endl;
            require(alpha() != first, "recreated IPv6 session reused a DL TEID");
            require(readable(STDIN_FILENO, 15000) && std::cin.get() == 'r', "recreated IP test did not request release");
            nas.release(1, true);
            std::cout << "NR-IP-ALPHA-RECREATED-RELEASED" << std::endl;
            require(alpha() != first, "pending IPv6 session reused a DL TEID");
            require(readable(STDIN_FILENO, 15000) && std::cin.get() == 'r', "pending IP test did not request release");
            nas.release(1, true);
            nas.release(2, true);
            n2.releaseContext();
            std::cout << "NR-UE-CONTEXT-RELEASE" << std::endl;
            require(readable(STDIN_FILENO, 12000) && std::cin.get() == 'q', "IP fixture cleanup acknowledgement missing");
            return 0;
        }
        const bool tamper = dataScenario && std::strcmp(dataScenario, "drb-tamper") == 0;
        const bool loss = dataScenario && std::strcmp(dataScenario, "drb-loss") == 0;
        const bool pressure = dataScenario && std::strcmp(dataScenario, "drb-pressure") == 0;
        const std::string scenario = dataScenario ? dataScenario : "";
        const bool controlFault = scenario == "drb-timeout" || scenario == "drb-transaction" ||
                                  scenario == "drb-release-config" || scenario == "drb-nas-qfi" ||
                                  scenario == "drb-invalid-lcid" || scenario == "drb-unsupported-pdcp" ||
                                  scenario == "drb-unsupported-rlc";
        int aPti = nas.receiveEstablishment(1, "alpha");
        int bPti = nas.receiveEstablishment(2, "beta");
        if (full)
        {
            n2.sessionSetup(1, OctetString::FromHex("7e02"), true, true, false);
            require(tunFor(endpoint("10.70.1.2", 0)).empty(), "unsupported security created a TUN");
            std::cout << "NR-DRB-SECURITY-POLICY-REFUSED" << std::endl;
        }
        auto aTeid = nas.establish(1, aPti, "alpha", OctetString::FromHex("0a460102"), full, controlFault ? scenario : "");
        if (controlFault)
        {
            n2.waitForContextReleaseRequest();
            n2.releaseContext();
            waitForTun(endpoint("10.70.1.2", 0), false);
            require(tunFor(endpoint("10.70.2.2", 0)).empty(), "unconfigured sibling received a TUN");
            std::cout << "NR-DRB-FAILED-SETUP-CLEANED" << std::endl;
            require(std::cin.get() == 'q', "control-fault cleanup acknowledgement missing");
            return 0;
        }
        auto bTeid = nas.establish(2, bPti, "beta", OctetString::FromHex("0a460202"), full);
        require(aTeid != bTeid, "two live sessions received the same DL TEID");
        n2.sessionSetup(1, OctetString::Empty(), true, full);
        Traffic a(upf, aTeid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9", sessionQfi(1, full));
        Traffic b(upf, bTeid, ulTeid(2), 2, "10.70.2.2", "10.70.2.9", sessionQfi(2, full));
        a.uplink("alpha-from-ue");
        a.downlink("alpha-from-upf");
        if (tamper)
        {
            a.uplink("alpha-tamper-payload", false);
            a.uplink("alpha-tamper-mac", false);
            std::cout << "NR-DRB-TAMPER-NO-N3-DELIVERY" << std::endl;
        }
        b.expectQuiet();
        if (full)
            a.downlink("wrong-alpha-qfi", false, 0, sessionQfi(2, full));
        if (pressure)
        {
            a.admissionBurst();
            waitForFixtureEvent("drb-admission-blocked");
        }
        b.uplink("beta-from-ue");
        if (pressure)
        {
            std::ofstream delivered("drb-sibling-delivered");
            require(delivered.good(), "unable to signal verified Beta delivery");
        }
        b.downlink("beta-from-upf");
        if (pressure)
        {
            waitForFixtureEvent("drb-admission-drained");
            a.uplink("alpha-after-pressure");
            std::cout << "NR-DRB-ADMISSION-RECOVERED" << std::endl;
        }
        a.expectQuiet();
        n2.paging();

        // 160 bytes exceeds session UL (128 B), and 152 exceeds UE DL (120 B)
        // but is within the session DL bucket (512 B). No refill can admit either.
        a.uplink(std::string(132, 'u'), false);
        a.downlink(std::string(124, 'd'), false);

        if (loss)
            a.downlink("alpha-pending-am-release");
        nas.release(1, full);
        a.released();
        b.downlink("retired-alpha-teid", false, aTeid);
        b.downlink(std::string(124, 'd'), false);
        b.uplink("beta-after-alpha-release");
        b.downlink("beta-after-alpha-release");
        std::cout << "NR-MULTI-SESSION-ISOLATION" << std::endl;

        // A released configured session is requested again by the UE. Keep
        // these verified, protected requests pending to observe cleanup with
        // no new NGAP resource or TUN allocated.
        const int retryPti = nas.receiveEstablishment(1, "alpha");
        std::unique_ptr<Traffic> recreated;
        if (full)
        {
            const auto recreatedTeid = nas.establish(1, retryPti, "alpha", OctetString::FromHex("0a460102"), full);
            require(recreatedTeid != aTeid && recreatedTeid != bTeid, "recreated session reused a downlink TEID");
            recreated = std::make_unique<Traffic>(upf, recreatedTeid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9",
                                                  sessionQfi(1, full));
            recreated->uplink("alpha-recreated");
            recreated->downlink("alpha-recreated");
            // Leave Alpha active to exercise whole-context cleanup of an established DRB.
            std::cout << "NR-DRB-SESSION-RECREATED" << std::endl;
        }
        nas.release(2, full);
        b.released();
        b.downlink("retired-beta-teid", false);
        nas.receiveEstablishment(2, "beta");
        n2.releaseContext();
        if (recreated)
        {
            recreated->released();
            recreated->downlink("retired-context-teid", false);
        }
        std::cout << "NR-UE-CONTEXT-RELEASE" << std::endl;
        // The runner stops the production gNB/UE before closing N2.
        require(readable(STDIN_FILENO, 20000) && std::cin.get() == 'q', "runner cleanup acknowledgement missing");
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << "NR integration peer: " << error.what() << std::endl;
        return 1;
    }
}
