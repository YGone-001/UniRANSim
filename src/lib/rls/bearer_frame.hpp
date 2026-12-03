#pragma once

#include <optional>
#include <utils/octet_string.hpp>

namespace rls
{

constexpr uint8_t BearerProfileVersion = 1;
constexpr int BearerGrantLimit = 1024;
constexpr int BearerHeaderSize = 14;

enum class BearerDirection : uint8_t { Uplink, Downlink };
enum class SignallingBearer : uint8_t { Srb0, Srb1 };

struct BearerFrame
{
    BearerDirection direction;
    SignallingBearer bearer;
    uint64_t epoch;
    OctetString pdu;
};

// SBI v1 fixes simulated logical channels 0 (CCCH) and 1 (DCCH).
OctetString EncodeBearerFrame(const BearerFrame &frame);
std::optional<BearerFrame> DecodeBearerFrame(const OctetString &wire);

} // namespace rls
