#include "entity.hpp"

#include <stdexcept>

namespace nr::sdap
{
namespace
{

bool ValidDirection(Direction direction)
{
    return direction == Direction::Uplink || direction == Direction::Downlink;
}

bool ValidHeader(Header header)
{
    return header == Header::Absent || header == Header::Present;
}

} // namespace

bool ValidQfi(unsigned qfi)
{
    return qfi > 0 && qfi < 64;
}

std::optional<int> DefaultQfi(const OctetString &rules)
{
    // TS 24.501 9.11.4.13, bounded to a single create-default rule.
    // A single bidirectional match-all filter is the supported explicit filter.
    if (rules.length() < 6)
        return std::nullopt;
    const auto *bytes = rules.data();
    const unsigned count = bytes[3] & 0xf;
    if (!bytes[0] || (bytes[3] & 0xf0) != 0x30 ||
        ((static_cast<unsigned>(bytes[1]) << 8) | bytes[2]) != static_cast<unsigned>(rules.length() - 3))
        return std::nullopt;
    if (count == 1)
    {
        if (rules.length() != 9 || (bytes[4] & 0xf0) != 0x30 || bytes[5] != 1 || bytes[6] != 1)
            return std::nullopt;
    }
    else if (count != 0 || rules.length() != 6)
        return std::nullopt;
    const auto flow = bytes[rules.length() - 1];
    return ValidQfi(flow) ? std::optional<int>{flow} : std::nullopt;
}

bool Mapping::valid() const
{
    return session >= 1 && session <= 15 && ValidQfi(flow) &&
           bearer >= 1 && bearer <= 32 && channel >= 4 && channel <= 32;
}

Entity::Entity(Mapping mapping, Header ul, Header dl) : m_mapping(mapping), m_uplink(ul), m_downlink(dl)
{
    if (!mapping.valid() || !ValidHeader(ul) || !ValidHeader(dl))
        throw std::invalid_argument("invalid NR SDAP session mapping");
}

std::optional<OctetString> Entity::encode(Direction direction, int session, int flow, const OctetString &payload) const
{
    if (!ValidDirection(direction) || session != m_mapping.session || flow != m_mapping.flow || !payload.length())
        return std::nullopt;

    const bool uplink = direction == Direction::Uplink;
    OctetString pdu;
    if ((uplink ? m_uplink : m_downlink) == Header::Present)
        pdu.appendOctet(m_mapping.flow | (uplink ? 0x80 : 0));
    pdu.append(payload);
    return pdu;
}

std::optional<OctetString> Entity::decode(Direction direction, int bearer, const OctetString &pdu) const
{
    if (!ValidDirection(direction) || bearer != m_mapping.bearer || !pdu.length())
        return std::nullopt;
    const bool uplink = direction == Direction::Uplink;
    if ((uplink ? m_uplink : m_downlink) == Header::Absent)
        return pdu.copy();
    if (pdu.length() < 2)
        return std::nullopt;
    const uint8_t flagsAndFlow = pdu.data()[0];
    if ((flagsAndFlow & 0x3f) != m_mapping.flow ||
        (uplink ? !(flagsAndFlow & 0x80) : (flagsAndFlow & 0xc0) != 0))
        return std::nullopt;
    return pdu.subCopy(1);
}

} // namespace nr::sdap
