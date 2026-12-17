// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <ocp/ocp_recovery.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace ocp::recovery
{

/* I3C framing over the I3C TCP socket of the Caliptra MCU emulator and FPGA:
 *   write: [command, length (2 bytes), payload ..., PEC]
 *   read : [command, PEC] write, then a private read of
 *          [length (2 bytes), payload ..., PEC]
 * The socket does not report whether the target accepted a write. */
class EmulatorTransport final : public Transport
{
  public:
    /* The recovery target of the emulator. */
    static constexpr uint8_t emulatorAddress = 0x09;

    /* Connects to a port on this host. address is the 7-bit address of the
     * recovery target. */
    [[nodiscard]] static std::expected<std::unique_ptr<EmulatorTransport>,
                                       std::error_code>
        open(uint16_t port, uint8_t address)
    {
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
        {
            return std::unexpected(lastError());
        }
        std::unique_ptr<EmulatorTransport> transport(
            new EmulatorTransport(fd, address));

        const int on = 1;
        const timeval timeout{.tv_sec = 20, .tv_usec = 0};
        sockaddr_in peer{};
        peer.sin_family = AF_INET;
        peer.sin_port = htons(port);
        peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) < 0 ||
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout)) < 0 ||
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            ::connect(fd, reinterpret_cast<const sockaddr*>(&peer),
                      sizeof(peer)) < 0)
        {
            return std::unexpected(lastError());
        }
        return transport;
    }

    ~EmulatorTransport() override
    {
        ::close(fd);
    }

    [[nodiscard]] std::error_code write(
        Cmd cmd, std::span<const uint8_t> payload) override
    {
        std::vector<uint8_t> frame{std::to_underlying(cmd),
                                   static_cast<uint8_t>(payload.size() & 0xFF),
                                   static_cast<uint8_t>(payload.size() >> 8)};
        frame.insert(frame.end(), payload.begin(), payload.end());
        return privateWrite(std::move(frame));
    }

    [[nodiscard]] std::expected<size_t, std::error_code> read(
        Cmd cmd, std::span<uint8_t> resp) override
    {
        if (auto err = privateWrite({std::to_underlying(cmd)}))
        {
            return std::unexpected(err);
        }
        const auto data = privateRead();
        if (!data)
        {
            return std::unexpected(data.error());
        }

        if (data->size() < 3)
        {
            return std::unexpected(
                std::make_error_code(std::errc::protocol_error));
        }
        const auto message = std::span(*data).first(data->size() - 1);
        if (pec((address << 1) | 1, message) != data->back())
        {
            return std::unexpected(
                std::make_error_code(std::errc::bad_message));
        }
        const auto payload = message.subspan(2);
        const size_t length = message[0] | (message[1] << 8);
        if (length != payload.size() || length > resp.size())
        {
            return std::unexpected(
                std::make_error_code(std::errc::protocol_error));
        }
        std::ranges::copy(payload, resp.begin());
        return length;
    }

  private:
    EmulatorTransport(int fd, uint8_t address) : fd(fd), address(address) {}

    [[nodiscard]] static std::error_code lastError()
    {
        return {errno, std::generic_category()};
    }

    /* CRC-8/SMBUS over the address byte and the message. */
    [[nodiscard]] static uint8_t pec(uint8_t addressByte,
                                     std::span<const uint8_t> message)
    {
        uint8_t crc = 0;
        const auto update = [&crc](uint8_t byte) {
            crc ^= byte;
            for (int bit = 0; bit < 8; bit++)
            {
                crc = static_cast<uint8_t>(
                    (crc << 1) ^ ((crc & 0x80) != 0 ? 0x07 : 0));
            }
        };
        update(addressByte);
        std::ranges::for_each(message, update);
        return crc;
    }

    [[nodiscard]] std::error_code privateWrite(std::vector<uint8_t> frame)
    {
        frame.push_back(pec(address << 1, frame));
        return sendCommand(false, frame);
    }

    [[nodiscard]] std::expected<std::vector<uint8_t>, std::error_code>
        privateRead()
    {
        if (auto err = sendCommand(true, {}))
        {
            return std::unexpected(err);
        }

        /* [IBI, address, response descriptor (4 bytes)]: the data length is
         * in the low half of the descriptor and the error in its top 4 bits.
         */
        std::array<uint8_t, 6> header{};
        std::vector<uint8_t> data;
        do
        {
            if (auto err = receive(header))
            {
                return std::unexpected(err);
            }
            data.resize(header[2] | (header[3] << 8));
            if (auto err = receive(data))
            {
                return std::unexpected(err);
            }
            /* Skip IBIs and answers from the other target. */
        } while (header[0] != 0 || header[1] != address);

        if ((header[5] >> 4) != 0)
        {
            return std::unexpected(
                std::make_error_code(std::errc::no_such_device_or_address));
        }
        return data;
    }

    /* Regular transfer descriptor: direction in bit 29, terminate-on-
     * completion in bit 31, length in bits 63:48. */
    [[nodiscard]] std::error_code sendCommand(bool isRead,
                                              std::span<const uint8_t> data)
    {
        const uint64_t descriptor =
            (uint64_t{isRead} << 29) | (uint64_t{1} << 31) |
            (uint64_t{data.size()} << 48);
        std::vector<uint8_t> packet{address};
        for (int shift = 0; shift < 64; shift += 8)
        {
            packet.push_back(static_cast<uint8_t>(descriptor >> shift));
        }
        packet.insert(packet.end(), data.begin(), data.end());

        for (std::span<const uint8_t> rest = packet; !rest.empty();)
        {
            const ssize_t sent =
                ::send(fd, rest.data(), rest.size(), MSG_NOSIGNAL);
            if (sent < 0)
            {
                return lastError();
            }
            rest = rest.subspan(static_cast<size_t>(sent));
        }
        return {};
    }

    [[nodiscard]] std::error_code receive(std::span<uint8_t> buffer)
    {
        while (!buffer.empty())
        {
            const ssize_t got = ::recv(fd, buffer.data(), buffer.size(), 0);
            if (got < 0)
            {
                const auto err = lastError();
                /* A late answer would pass for the answer to the next
                 * command. */
                ::shutdown(fd, SHUT_RDWR);
                return err;
            }
            if (got == 0)
            {
                return std::make_error_code(std::errc::connection_reset);
            }
            buffer = buffer.subspan(static_cast<size_t>(got));
        }
        return {};
    }

    int fd;
    uint8_t address;
};

} // namespace ocp::recovery
