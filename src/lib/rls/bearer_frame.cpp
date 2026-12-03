#include "bearer_frame.hpp"

#include <utils/octet_view.hpp>

namespace rls
{
namespace
{

bool ValidDirection(BearerDirection direction)
{
    return direction == BearerDirection::Uplink || direction == BearerDirection::Downlink;
}

bool ValidBearer(SignallingBearer bearer)
{
    return bearer == SignallingBearer::Srb0 || bearer == SignallingBearer::Srb1;
}

} // namespace

OctetString EncodeBearerFrame(const BearerFrame &frame)
{
    if (!ValidDirection(frame.direction) || !ValidBearer(frame.bearer) ||
        !frame.epoch || frame.pdu.length() < 1 || frame.pdu.length() > BearerGrantLimit)
        return {};

    const auto bearer = static_cast<uint8_t>(frame.bearer);
    OctetString wire;
    wire.appendOctet(BearerProfileVersion);
    wire.appendOctet(static_cast<uint8_t>(frame.direction));
    wire.appendOctet(bearer);
    wire.appendOctet(bearer);
    wire.appendOctet8(frame.epoch);
    wire.appendOctet2(frame.pdu.length());
    wire.append(frame.pdu);
    return wire;
}

std::optional<BearerFrame> DecodeBearerFrame(const OctetString &wire)
{
    if (wire.length() <= BearerHeaderSize || wire.length() > BearerHeaderSize + BearerGrantLimit)
        return std::nullopt;
    OctetView input(wire);
    if (input.read() != BearerProfileVersion)
        return std::nullopt;
    const auto direction = static_cast<BearerDirection>(input.readI());
    const auto bearer = static_cast<SignallingBearer>(input.readI());
    const auto channel = input.readI();
    const auto epoch = input.read8UL();
    const auto length = input.read2I();
    if (!ValidDirection(direction) || !ValidBearer(bearer) || channel != static_cast<uint8_t>(bearer) ||
        !epoch || static_cast<size_t>(length) != input.remainingSize())
        return std::nullopt;
    return BearerFrame{direction, bearer, epoch, input.readOctetString(length)};
}

} // namespace rls
