#pragma once

#include "srb.hpp"
#include <cstddef>
#include <nr/common/sdap/entity.hpp>

namespace nr::bearer
{

class UpKeys
{
  public:
    UpKeys() = default;
    UpKeys(const UpKeys &) = delete;
    UpKeys &operator=(const UpKeys &) = delete;
    UpKeys(UpKeys &&other) noexcept;
    UpKeys &operator=(UpKeys &&other) noexcept;
    ~UpKeys() { clear(); }
    bool establish(const security::RootKey &root, uint64_t epoch);
    void clear() noexcept;
    std::optional<security::Context> context(uint8_t drb, security::Direction direction, uint64_t epoch) const;

  private:
    std::optional<security::AlgorithmKey> m_enc, m_int;
    uint64_t m_epoch{};
};

// One space per initial AS context. A successful reservation spends all IDs in
// the batch, even if later radio configuration fails.
class DrbIdentitySpace
{
  public:
    std::optional<uint8_t> reserve(std::size_t count)
    {
        if (!count || count > Limit - m_spent)
            return std::nullopt;
        const auto first = static_cast<uint8_t>(m_spent + 1);
        m_spent = static_cast<uint8_t>(m_spent + count);
        return first;
    }

  private:
    static constexpr std::size_t Limit = 29;
    uint8_t m_spent{};
};

struct Binding
{
    sdap::Mapping map{};
    uint64_t epoch{};
    uint32_t generation{};
};

// Private to the RRC task. A DRB ID is usable at most once in this AS context.
class Drb
{
  public:
    Drb(Binding binding, rls::BearerDirection tx, const UpKeys &keys);
    const Binding &binding() const { return m_binding; }
    bool submit(int psi, int qfi, uint32_t generation, const OctetString &data);
    pdcp::RxResult receive(rls::BearerFrame &&frame, pdcp::Tick now);
    void drive(pdcp::Tick now, const RadioBearer::Emit &emit) { m_radio.drive(now, emit); }
    std::optional<pdcp::Tick> deadline() const { return m_radio.deadline(); }
    std::optional<OctetString> takeIp();
    bool failed() const { return m_radio.failed(); }

  private:
    Binding m_binding;
    sdap::Entity m_sdap;
    sdap::Direction m_tx;
    RadioBearer m_radio;
};

} // namespace nr::bearer
