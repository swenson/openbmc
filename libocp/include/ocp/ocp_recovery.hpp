// SPDX-License-Identifier: Apache-2.0

/*
 * ocp_fw_recovery - OCP Security WG "Secure Firmware Recovery" protocol
 * (v1.0), indirect (CMS memory window) image push over a pluggable
 * Transport, and the v1.1 FIFO image push.
 *
 * Spec:
 * https://www.opencompute.org/documents/ocp-recovery-document-1p0-final-1-pdf
 * https://www.opencompute.org/documents/ocp-recovery-document-1p1-final-pdf
 *
 * The protocol layer (Target) only ever deals in command codes and
 * payloads; the interface-specific framing (length field, PEC) belongs
 * to the Transport, because it differs per physical interface: SMBus
 * carries a 1-byte block byte count, I3C a 2-byte length plus PEC. The
 * built-in I2CTransport implements the SMBus framing:
 *   write: [command, byte count, payload ...]      (single i2c_msg)
 *   read : [command] write + I2C_M_RD read message (one I2C_RDWR ioctl);
 *          the response starts with the SMBus block byte count.
 *
 * Every fallible operation returns std::expected<..., std::error_code>.
 * Transport failures carry the underlying errno; malformed device
 * responses map to std::errc::protocol_error; a device advertising
 * neither indirect mechanism maps to std::errc::not_supported;
 * exhausted polling (blocking layer only) maps to std::errc::timed_out.
 * Results are returned by value only on success, so no output is ever
 * partially written.
 *
 * The single-transaction primitives never sleep; callers own all polling
 * delays. The blocking convenience layer (Target::writeImage/
 * pushImageFifo/recover) sleeps internally and must not be used inside an
 * event loop.
 */

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace ocp::recovery
{

/* Recovery command codes (OCP Secure Firmware Recovery 1.0, table 8) */
enum class Cmd : uint8_t
{
    protCap = 0x22,
    deviceId = 0x23,
    deviceStatus = 0x24,
    deviceReset = 0x25,
    recoveryCtrl = 0x26,
    recoveryStatus = 0x27,
    hwStatus = 0x28,
    indirectCtrl = 0x29,
    indirectStatus = 0x2A,
    indirectData = 0x2B,
    vendor = 0x2C,
    indirectFifoCtrl = 0x2D,
    indirectFifoStatus = 0x2E,
    indirectFifoData = 0x2F,
};

/*
 * Protocol code sets. Each set is a distinct scoped enum so the
 * overlapping numeric spaces cannot be mixed up (e.g. 0x03 is "recovery
 * mode" as a device status but "success" as a recovery status).
 * Reserved or vendor-defined wire values outside the enumerations are
 * passed through unchanged.
 */

/* DEVICE_STATUS status codes */
enum class DeviceStatus : uint8_t
{
    pending = 0x00,
    healthy = 0x01,
    deviceError = 0x02,
    recoveryMode = 0x03,
    recoveryPending = 0x04,
    runningRecovery = 0x05,
    bootFailure = 0x0E,
    fatalError = 0x0F,
};

/* DEVICE_STATUS protocol error codes */
enum class ProtocolError : uint8_t
{
    none = 0x00,
    unsupportedCommand = 0x01,
    unsupportedParameter = 0x02,
    lengthWriteError = 0x03,
    crcError = 0x04,
    notResponding = 0x05,
    general = 0xFF,
};

/* DEVICE_STATUS recovery reason codes (0x80+ are vendor unique) */
enum class ReasonCode : uint16_t
{
    noFailure = 0x00,
    hwError = 0x01,
    hwSoftError = 0x02,
    selfTestFailure = 0x03,
    criticalDataCorrupt = 0x04,
    keyManifestCorrupt = 0x05,
    keyManifestAuthFailure = 0x06,
    keyManifestAntiRollback = 0x07,
    bootLoaderCorrupt = 0x08,
    bootLoaderAuthFailure = 0x09,
    bootLoaderAntiRollback = 0x0A,
    mainImageCorrupt = 0x0B,
    mainImageAuthFailure = 0x0C,
    mainImageAntiRollback = 0x0D,
    recoveryImageCorrupt = 0x0E,
    recoveryImageAuthFailure = 0x0F,
    recoveryImageAntiRollback = 0x10,
    forcedRecovery = 0x11,
};

/* RECOVERY_STATUS status codes (low nibble) */
enum class RecoveryStatus : uint8_t
{
    notInRecovery = 0x00,
    awaitingImage = 0x01,
    bootingImage = 0x02,
    success = 0x03,
    failed = 0x0C,
    authError = 0x0D,
    enteredRecovery = 0x0E,
    invalidCms = 0x0F,
};

/* RECOVERY_CTRL recovery image selection */
enum class ImageSelection : uint8_t
{
    none = 0x00,
    fromCms = 0x01,
    stored = 0x02,
};

/* RECOVERY_CTRL activation */
enum class Activation : uint8_t
{
    none = 0x00,
    activate = 0x0F,
};

/* Largest INDIRECT_DATA payload per write transaction (sized for one
 * SMBus block write) */
inline constexpr size_t chunkSizeMax = 252;

/* Largest INDIRECT_FIFO_DATA payload per write transaction */
inline constexpr size_t fifoChunkSizeMax = 128;

/* Largest response payload per read transaction (one SMBus block) */
inline constexpr size_t responseSizeMax = 255;

inline constexpr uint8_t cmsDefault = 0;

/* Poll budgets used by the blocking layer; exported so event-loop callers
 * can implement the same policy with their own sleep primitive. Devices
 * stall write acknowledgement while consuming a just-activated image;
 * successful writes acknowledge on the first poll, so a long interval
 * only costs time when the device is actually busy. */
inline constexpr unsigned int ackPollRetries = 15;
inline constexpr std::chrono::milliseconds ackPollInterval{1000};
/* Largest FIFO that pushImageFifo() accepts */
inline constexpr size_t fifoSizeMax = 64 * 1024;
inline constexpr std::chrono::seconds fifoSpaceTimeout{15};
inline constexpr std::chrono::milliseconds fifoPollInterval{1};
inline constexpr unsigned int statusPollRetries = 30;
inline constexpr std::chrono::milliseconds statusPollInterval{1000};

struct ProtCap
{
    static constexpr uint16_t capIndirectCtrl = 1U << 5;
    static constexpr uint16_t capIndirectFifo = 1U << 12;

    std::string magic; /* "OCP RECV" */
    uint8_t major;
    uint8_t minor;
    uint16_t caps;
    uint8_t numCms;
    uint8_t maxRespTime;     /* 2^n us */
    uint8_t heartbeatPeriod; /* 2^n us */

    /* The INDIRECT_* registers may only be accessed when this is set
     * (v1.1 section 8.2.5). */
    [[nodiscard]] bool indirectCtrl() const
    {
        return (caps & capIndirectCtrl) != 0;
    }

    /* The device takes images through the INDIRECT_FIFO_* registers.
     * Prefer them over INDIRECT_* when both are advertised: v1.1 requires
     * the indirectCtrl() bit of every device that accepts pushed images,
     * including those that implement only the FIFO. */
    [[nodiscard]] bool indirectFifo() const
    {
        return (caps & capIndirectFifo) != 0;
    }
};

struct DeviceStatusInfo
{
    DeviceStatus status;
    ProtocolError protocolError;
    ReasonCode reason;
};

struct RecoveryStatusInfo
{
    RecoveryStatus status; /* low nibble */
    uint8_t imageIndex;    /* high nibble */
    uint8_t vendorStatus;
};

struct IndirectStatusInfo
{
    uint8_t status;     /* raw status byte (bit 2 = write acknowledge) */
    bool ack;           /* write-acknowledge bit, decoded */
    uint32_t sizeUnits; /* CMS size in 4-byte units; 0 when the device
                           returned a short response without the size
                           field (some implementations answer ack polls
                           with a status-only payload) */

    [[nodiscard]] uint64_t sizeBytes() const
    {
        return uint64_t{sizeUnits} * 4;
    }
};

struct FifoStatusInfo
{
    bool empty;
    bool full;
    uint32_t writeIndex; /* indices and size in 4-byte units */
    uint32_t readIndex;
    uint32_t sizeUnits;

    [[nodiscard]] uint64_t sizeBytes() const
    {
        return uint64_t{sizeUnits} * 4;
    }

    /* Bytes that can be written without overflowing the FIFO. */
    [[nodiscard]] uint64_t freeBytes() const;
};

/* One physical interface to a recovery-capable device. The protocol
 * layer hands over a command code and its payload; the transport owns
 * the interface-specific framing (length field, PEC), so SMBus (1-byte
 * byte count), I3C (2-byte length plus PEC) and others differ only here.
 * Implementations must accept payloads up to chunkSizeMax bytes and
 * response windows up to responseSizeMax bytes. */
class Transport
{
  public:
    Transport() = default;
    virtual ~Transport() = default;
    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;
    Transport(Transport&&) = delete;
    Transport& operator=(Transport&&) = delete;

    /* Write cmd with payload. Returns a default-constructed (falsy)
     * error_code on success. */
    [[nodiscard]] virtual std::error_code write(
        Cmd cmd, std::span<const uint8_t> payload) = 0;

    /* Write cmd, then read its response payload into resp with the
     * framing stripped. Returns the payload length the device reported;
     * a reported length larger than resp.size() is a protocol_error.
     * Zero is a valid length - the protocol layer decides whether it is
     * acceptable for the command. */
    [[nodiscard]] virtual std::expected<size_t, std::error_code> read(
        Cmd cmd, std::span<uint8_t> resp) = 0;
};

/* SMBus block write/read framing over ioctl(I2C_RDWR) on /dev/i2c-<bus>;
 * owns the fd. */
class I2CTransport final : public Transport
{
  public:
    [[nodiscard]] static std::expected<I2CTransport, std::error_code> open(
        uint16_t bus, uint16_t addr);

    ~I2CTransport() override;
    I2CTransport(I2CTransport&& other) noexcept;
    I2CTransport& operator=(I2CTransport&& other) noexcept;
    I2CTransport(const I2CTransport&) = delete;
    I2CTransport& operator=(const I2CTransport&) = delete;

    std::error_code write(Cmd cmd, std::span<const uint8_t> payload) override;

    std::expected<size_t, std::error_code> read(
        Cmd cmd, std::span<uint8_t> resp) override;

  private:
    I2CTransport(int fd, uint16_t addr) : fd(fd), addr(addr) {}

    int fd = -1;
    uint16_t addr = 0;
};

/* A recovery-capable device behind a Transport. */
class Target
{
  public:
    explicit Target(Transport& transport, size_t chunkSize = chunkSizeMax,
                    uint8_t cms = cmsDefault) :
        transport(transport), chunkSize(chunkSize), cms(cms)
    {}

    /* Single-transaction primitives (no sleeping) */

    [[nodiscard]] std::expected<ProtCap, std::error_code> getProtCap();

    /* Returns the device descriptor exactly as reported, truncated to
     * maxLen. The default matches the fixed 24-byte PCI/UUID descriptor
     * forms; devices with longer vendor-defined descriptors can be read
     * with maxLen up to responseSizeMax. maxLen also sizes the bus read
     * transaction, and some I2C adapters reject reads longer than their
     * quirk limit - keep the default unless the device is known to
     * report more. */
    [[nodiscard]] std::expected<std::vector<uint8_t>, std::error_code>
        getDeviceId(size_t maxLen = 24);

    [[nodiscard]] std::expected<DeviceStatusInfo, std::error_code>
        getDeviceStatus();

    [[nodiscard]] std::expected<RecoveryStatusInfo, std::error_code>
        getRecoveryStatus();

    /* DEVICE_RESET: reset the device into recovery mode with interface
     * mastering enabled ([0x01, 0x0F, 0x01]). */
    [[nodiscard]] std::expected<void, std::error_code> forceRecovery();

    [[nodiscard]] std::expected<void, std::error_code> recoveryCtrl(
        uint8_t window, ImageSelection imageSel, Activation activation);

    [[nodiscard]] std::expected<void, std::error_code> indirectCtrl(
        uint8_t window, uint32_t offset);

    [[nodiscard]] std::expected<IndirectStatusInfo, std::error_code>
        indirectStatus();

    [[nodiscard]] std::expected<void, std::error_code> writeIndirectData(
        std::span<const uint8_t> data);

    /* Block-read from the current indirect window (set with indirectCtrl),
     * e.g. to retrieve CMS log regions. Returns the number of bytes the
     * device produced (0 when drained). */
    [[nodiscard]] std::expected<size_t, std::error_code> readIndirectData(
        std::span<uint8_t> buf);

    /* Select a FIFO CMS, reset its indices and announce the size of the
     * image in bytes, which the device receives rounded up to 4. */
    [[nodiscard]] std::expected<void, std::error_code> indirectFifoCtrl(
        uint8_t window, uint64_t imageSize);

    [[nodiscard]] std::expected<FifoStatusInfo, std::error_code>
        indirectFifoStatus();

    /* Append up to fifoChunkSizeMax bytes to the selected FIFO. Every write
     * of an image but the last must be a power of two long. When the FIFO is
     * full, some devices NACK the write without storing it, and others accept
     * it and drop the data: check indirectFifoStatus() first. */
    [[nodiscard]] std::expected<void, std::error_code> writeIndirectFifoData(
        std::span<const uint8_t> data);

    /* Blocking convenience layer (sleeps with std::this_thread; for tests
     * and standalone tooling, NOT for use inside an event loop) */

    using ProgressFn = std::function<void(size_t written, size_t total)>;

    /* Stream image into the currently configured CMS window via chunked
     * INDIRECT_DATA writes with per-chunk acknowledge polling. */
    [[nodiscard]] std::expected<void, std::error_code> writeImage(
        std::span<const uint8_t> image, const ProgressFn& progress = {});

    /* Push one image of a recovery through the FIFO and activate it: wait
     * until the device asks for image imageIndex (0-15), write the image,
     * padded with zeros to a multiple of the FIFO size, wait until the device
     * has all of it, activate. The device may still be processing the image
     * on return. After an error the FIFO may hold part
     * of the image; start over with image 0 after a device reset. */
    [[nodiscard]] std::expected<void, std::error_code> pushImageFifo(
        uint8_t imageIndex, std::span<const uint8_t> image,
        const ProgressFn& progress = {});

    /* Full recovery sequence: PROT_CAP check -> force recovery mode
     * if needed -> stage image -> activate -> poll for success. For devices
     * that need a single image. */
    [[nodiscard]] std::expected<void, std::error_code> recover(
        std::span<const uint8_t> image, const ProgressFn& progress = {});

  private:
    [[nodiscard]] std::expected<void, std::error_code> command(
        Cmd cmd, std::span<const uint8_t> payload);

    /* Reads the response payload for cmd into resp and returns its
     * length; lengths below minLen are protocol errors. */
    [[nodiscard]] std::expected<size_t, std::error_code> commandRead(
        Cmd cmd, std::span<uint8_t> resp, size_t minLen = 1);

    [[nodiscard]] std::expected<void, std::error_code> waitWriteAck();

    /* Retries failed status reads. At the deadline, returns the error of the
     * last read, or timed_out if the FIFO is still too full. */
    [[nodiscard]] std::expected<FifoStatusInfo, std::error_code> waitFifoSpace(
        uint64_t bytes, std::chrono::steady_clock::time_point deadline);

    /* Waits until the FIFO has space for the chunk. Resends it only after a
     * NACK. */
    [[nodiscard]] std::expected<void, std::error_code> writeFifoChunk(
        std::span<const uint8_t> chunk);

    [[nodiscard]] std::expected<void, std::error_code> waitDeviceStatus(
        DeviceStatus want);

    /* Any image index will do unless one is given. Fails early when the
     * device reports a recovery failure. */
    [[nodiscard]] std::expected<void, std::error_code> waitRecoveryStatus(
        RecoveryStatus want, std::optional<uint8_t> imageIndex = {});

    Transport& transport;
    size_t chunkSize;
    uint8_t cms;
};

} // namespace ocp::recovery
