#include "mock_transport.hpp"

#include <ocp/ocp_recovery.hpp>

#include <cstdint>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

namespace
{

using namespace ocp::recovery;

constexpr uint8_t cmd(Cmd c)
{
    return std::to_underlying(c);
}

std::vector<uint8_t> validProtCap(uint16_t caps)
{
    return {15,
            'O',
            'C',
            'P',
            ' ',
            'R',
            'E',
            'C',
            'V',
            1,
            0,
            static_cast<uint8_t>(caps & 0xFF),
            static_cast<uint8_t>(caps >> 8),
            2, /* num_cms */
            10 /* max_resp_time */,
            0 /* heartbeat */};
}

std::vector<uint8_t> deviceStatusResponse(DeviceStatus status)
{
    return {4, std::to_underlying(status), 0x00, 0x00, 0x00};
}

std::vector<uint8_t> recoveryStatusResponse(RecoveryStatus status)
{
    return {2, std::to_underlying(status), 0x00};
}

std::vector<uint8_t> indirectStatusResponse(uint8_t statusByte)
{
    return {6, statusByte, 0x00, 0x40, 0x00, 0x00, 0x00};
}

const std::error_code ioError = std::make_error_code(std::errc::io_error);

class OCPRecoveryTest : public ::testing::Test
{
  protected:
    MockTransport mock;
    Target target{mock};
};

TEST_F(OCPRecoveryTest, ForceRecoveryEncoding)
{
    ASSERT_TRUE(target.forceRecovery().has_value());

    const std::vector<uint8_t> expected{0x25, 0x03, 0x01, 0x0F, 0x01};
    ASSERT_EQ(mock.writes.size(), 1U);
    EXPECT_EQ(mock.writes[0], expected);
}

TEST_F(OCPRecoveryTest, RecoveryCtrlEncoding)
{
    ASSERT_TRUE(
        target.recoveryCtrl(1, ImageSelection::fromCms, Activation::activate)
            .has_value());

    const std::vector<uint8_t> expected{0x26, 0x03, 0x01, 0x01, 0x0F};
    ASSERT_EQ(mock.writes.size(), 1U);
    EXPECT_EQ(mock.writes[0], expected);
}

TEST_F(OCPRecoveryTest, IndirectCtrlEncoding)
{
    ASSERT_TRUE(target.indirectCtrl(0, 0).has_value());
    ASSERT_TRUE(target.indirectCtrl(2, 0x12345678).has_value());

    const std::vector<uint8_t> zeroOffset{0x29, 0x06, 0x00, 0x00,
                                          0x00, 0x00, 0x00, 0x00};
    const std::vector<uint8_t> leOffset{0x29, 0x06, 0x02, 0x00,
                                        0x78, 0x56, 0x34, 0x12};
    ASSERT_EQ(mock.writes.size(), 2U);
    EXPECT_EQ(mock.writes[0], zeroOffset);
    EXPECT_EQ(mock.writes[1], leOffset);
}

TEST_F(OCPRecoveryTest, IndirectDataFraming)
{
    const std::vector<uint8_t> data{0xDE, 0xAD, 0xBE, 0xEF};
    ASSERT_TRUE(target.writeIndirectData(data).has_value());

    const std::vector<uint8_t> expected{0x2B, 0x04, 0xDE, 0xAD, 0xBE, 0xEF};
    ASSERT_EQ(mock.writes.size(), 1U);
    EXPECT_EQ(mock.writes[0], expected);
}

TEST_F(OCPRecoveryTest, IndirectDataRejectsOversizedChunk)
{
    const std::vector<uint8_t> data(chunkSizeMax + 1, 0xAA);
    auto result = target.writeIndirectData(data);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), std::errc::invalid_argument);

    Target narrow(mock, 32);
    const std::vector<uint8_t> chunk(33, 0xBB);
    result = narrow.writeIndirectData(chunk);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), std::errc::invalid_argument);
}

TEST_F(OCPRecoveryTest, ProtCapDecode)
{
    mock.staticResponses[cmd(Cmd::protCap)] =
        validProtCap(ProtCap::capIndirectCtrl);

    const auto cap = target.getProtCap();
    ASSERT_TRUE(cap.has_value());

    EXPECT_EQ(cap->magic, "OCP RECV");
    EXPECT_EQ(cap->major, 1);
    EXPECT_EQ(cap->minor, 0);
    EXPECT_EQ(cap->caps, ProtCap::capIndirectCtrl);
    EXPECT_EQ(cap->numCms, 2);
    EXPECT_EQ(cap->maxRespTime, 10);
    EXPECT_TRUE(cap->indirectCtrl());
}

TEST_F(OCPRecoveryTest, ProtCapBadMagic)
{
    auto resp = validProtCap(0);
    resp[1] = 'X';
    mock.staticResponses[cmd(Cmd::protCap)] = resp;

    const auto cap = target.getProtCap();
    ASSERT_FALSE(cap.has_value());
    EXPECT_EQ(cap.error(), std::errc::protocol_error);
}

TEST_F(OCPRecoveryTest, DeviceStatusDecode)
{
    mock.staticResponses[cmd(Cmd::deviceStatus)] = {
        4, std::to_underlying(DeviceStatus::recoveryMode), 0x02, 0x34, 0x12};

    const auto info = target.getDeviceStatus();
    ASSERT_TRUE(info.has_value());

    EXPECT_EQ(info->status, DeviceStatus::recoveryMode);
    EXPECT_EQ(info->protocolError, ProtocolError::unsupportedParameter);
    EXPECT_EQ(info->reason, ReasonCode{0x1234});
}

TEST_F(OCPRecoveryTest, RecoveryStatusDecode)
{
    mock.staticResponses[cmd(Cmd::recoveryStatus)] = {2, 0x13, 0xAB};

    const auto info = target.getRecoveryStatus();
    ASSERT_TRUE(info.has_value());

    EXPECT_EQ(info->status, RecoveryStatus::success);
    EXPECT_EQ(info->imageIndex, 0x01);
    EXPECT_EQ(info->vendorStatus, 0xAB);
}

TEST_F(OCPRecoveryTest, DeviceIdDefaultReadLength)
{
    /* The default read clocks exactly 25 bytes on the wire (count +
     * 24-byte descriptor), matching the fixed PCI/UUID forms. */
    std::vector<uint8_t> resp{24};
    for (uint8_t i = 0; i < 24; i++)
    {
        resp.push_back(i);
    }
    mock.staticResponses[cmd(Cmd::deviceId)] = resp;

    const auto id = target.getDeviceId();
    ASSERT_TRUE(id.has_value());
    ASSERT_EQ(id->size(), 24U);
    EXPECT_EQ(mock.reads.back(), 25U);
}

TEST_F(OCPRecoveryTest, DeviceIdPassesThroughVendorLength)
{
    /* A 40-byte vendor-defined descriptor: longer than the fixed-size
     * PCI/UUID forms, passed through unmodified when the caller asks
     * for a longer read. */
    std::vector<uint8_t> resp{40};
    for (uint8_t i = 0; i < 40; i++)
    {
        resp.push_back(i);
    }
    mock.staticResponses[cmd(Cmd::deviceId)] = resp;

    const auto id = target.getDeviceId(255);
    ASSERT_TRUE(id.has_value());
    ASSERT_EQ(id->size(), 40U);
    EXPECT_EQ((*id)[0], 0);
    EXPECT_EQ((*id)[39], 39);
}

TEST_F(OCPRecoveryTest, OversizedBlockCountRejected)
{
    /* A count larger than the clocked read is a protocol error. */
    mock.staticResponses[cmd(Cmd::deviceStatus)] = {200, 0x01, 0x00, 0x00,
                                                    0x00};

    const auto info = target.getDeviceStatus();
    ASSERT_FALSE(info.has_value());
    EXPECT_EQ(info.error(), std::errc::protocol_error);
}

TEST_F(OCPRecoveryTest, IndirectStatusAckBit)
{
    mock.staticResponses[cmd(Cmd::indirectStatus)] =
        indirectStatusResponse(0x04);

    auto info = target.indirectStatus();
    ASSERT_TRUE(info.has_value());
    EXPECT_TRUE(info->ack);
    EXPECT_EQ(info->sizeUnits, 0x40U);
    EXPECT_EQ(info->sizeBytes(), 0x100U);

    mock.staticResponses[cmd(Cmd::indirectStatus)] =
        indirectStatusResponse(0x01);
    info = target.indirectStatus();
    ASSERT_TRUE(info.has_value());
    EXPECT_FALSE(info->ack);
}

TEST_F(OCPRecoveryTest, IndirectDataRead)
{
    mock.staticResponses[cmd(Cmd::indirectData)] = {4, 'L', 'O', 'G', 'S'};

    std::vector<uint8_t> buf(16);
    const auto len = target.readIndirectData(buf);
    ASSERT_TRUE(len.has_value());
    EXPECT_EQ(*len, 4U);
    EXPECT_EQ(std::string(buf.begin(), buf.begin() + 4), "LOGS");
}

TEST_F(OCPRecoveryTest, RecoverHappyPathSequenceAndChunking)
{
    mock.staticResponses[cmd(Cmd::protCap)] =
        validProtCap(ProtCap::capIndirectCtrl);
    mock.staticResponses[cmd(Cmd::deviceStatus)] =
        deviceStatusResponse(DeviceStatus::recoveryMode);
    mock.staticResponses[cmd(Cmd::indirectStatus)] =
        indirectStatusResponse(0x04);
    mock.staticResponses[cmd(Cmd::recoveryStatus)] =
        recoveryStatusResponse(RecoveryStatus::success);

    const std::vector<uint8_t> image(1000, 0x5A);

    size_t lastWritten = 0;
    ASSERT_TRUE(
        target
            .recover(image, [&lastWritten](size_t written,
                                           size_t) { lastWritten = written; })
            .has_value());
    EXPECT_EQ(lastWritten, image.size());

    const std::vector<uint8_t> expectedSequence{
        cmd(Cmd::protCap),      cmd(Cmd::deviceStatus),
        cmd(Cmd::recoveryCtrl), cmd(Cmd::indirectCtrl),
        cmd(Cmd::indirectData), cmd(Cmd::indirectStatus),
        cmd(Cmd::indirectData), cmd(Cmd::indirectStatus),
        cmd(Cmd::indirectData), cmd(Cmd::indirectStatus),
        cmd(Cmd::indirectData), cmd(Cmd::indirectStatus),
        cmd(Cmd::recoveryCtrl), cmd(Cmd::recoveryStatus),
    };
    EXPECT_EQ(mock.commandSequence(), expectedSequence);

    /* 1000 bytes -> 252 + 252 + 252 + 244 */
    std::vector<size_t> chunkSizes;
    for (const auto& w : mock.writes)
    {
        if (w[0] == cmd(Cmd::indirectData))
        {
            chunkSizes.push_back(w[1]);
        }
    }
    const std::vector<size_t> expectedChunks{252, 252, 252, 244};
    EXPECT_EQ(chunkSizes, expectedChunks);

    /* activation is the last RECOVERY_CTRL write */
    const std::vector<uint8_t> activate{
        0x26, 0x03, cmsDefault, std::to_underlying(ImageSelection::fromCms),
        std::to_underlying(Activation::activate)};
    EXPECT_EQ(mock.writes[mock.writes.size() - 2], activate);
}

TEST_F(OCPRecoveryTest, RecoverFailsWithoutProtCap)
{
    mock.commandErrors[cmd(Cmd::protCap)] = ioError;

    const std::vector<uint8_t> image(16, 0xA5);
    const auto result = target.recover(image);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ioError);
    EXPECT_TRUE(mock.writes.empty());
}

TEST_F(OCPRecoveryTest, RecoverRejectsDeviceWithoutIndirectCtrl)
{
    mock.staticResponses[cmd(Cmd::protCap)] = validProtCap(0);

    const std::vector<uint8_t> image(16, 0xA5);
    const auto result = target.recover(image);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), std::errc::not_supported);
    /* only the PROT_CAP read reached the device */
    EXPECT_EQ(mock.writes.size(), 1U);
}

TEST_F(OCPRecoveryTest, TransportErrorPropagates)
{
    mock.transferError = ioError;

    const auto forced = target.forceRecovery();
    ASSERT_FALSE(forced.has_value());
    EXPECT_EQ(forced.error(), ioError);

    const auto status = target.getDeviceStatus();
    ASSERT_FALSE(status.has_value());
    EXPECT_EQ(status.error(), ioError);

    const std::vector<uint8_t> image(16, 0xA5);
    const auto written = target.writeImage(image);
    ASSERT_FALSE(written.has_value());
    EXPECT_EQ(written.error(), ioError);
}

TEST_F(OCPRecoveryTest, CustomChunkSizeHonored)
{
    Target narrow(mock, 32);
    mock.staticResponses[cmd(Cmd::indirectStatus)] =
        indirectStatusResponse(0x04);

    const std::vector<uint8_t> image(70, 0x11);
    ASSERT_TRUE(narrow.writeImage(image).has_value());

    std::vector<size_t> chunkSizes;
    for (const auto& w : mock.writes)
    {
        if (w[0] == cmd(Cmd::indirectData))
        {
            chunkSizes.push_back(w[1]);
        }
    }
    const std::vector<size_t> expectedChunks{32, 32, 6};
    EXPECT_EQ(chunkSizes, expectedChunks);
}

TEST_F(OCPRecoveryTest, ShortIndirectStatusStillAcks)
{
    /* Status-only acknowledge response (count = 1, no size field):
     * tolerated, size reported as 0. */
    mock.staticResponses[cmd(Cmd::indirectStatus)] = {1, 0x04};

    const auto info = target.indirectStatus();
    ASSERT_TRUE(info.has_value());
    EXPECT_TRUE(info->ack);
    EXPECT_EQ(info->sizeUnits, 0U);
}

TEST_F(OCPRecoveryTest, RecoverForcesRecoveryMode)
{
    /* Device starts in a fatal state; recover() must issue DEVICE_RESET
     * and poll until the device reports recovery mode. */
    mock.queuedResponses[cmd(Cmd::deviceStatus)].push_back(
        deviceStatusResponse(DeviceStatus::fatalError));
    mock.staticResponses[cmd(Cmd::deviceStatus)] =
        deviceStatusResponse(DeviceStatus::recoveryMode);
    mock.staticResponses[cmd(Cmd::protCap)] =
        validProtCap(ProtCap::capIndirectCtrl);
    mock.staticResponses[cmd(Cmd::indirectStatus)] =
        indirectStatusResponse(0x04);
    mock.staticResponses[cmd(Cmd::recoveryStatus)] =
        recoveryStatusResponse(RecoveryStatus::success);

    const std::vector<uint8_t> image(16, 0xA5);
    ASSERT_TRUE(target.recover(image).has_value());

    const std::vector<uint8_t> forceReset{0x25, 0x03, 0x01, 0x0F, 0x01};
    bool sawReset = false;
    for (const auto& w : mock.writes)
    {
        if (w == forceReset)
        {
            sawReset = true;
        }
    }
    EXPECT_TRUE(sawReset);
}

TEST_F(OCPRecoveryTest, RecoverFailsOnRecoveryError)
{
    mock.staticResponses[cmd(Cmd::protCap)] =
        validProtCap(ProtCap::capIndirectCtrl);
    mock.staticResponses[cmd(Cmd::deviceStatus)] =
        deviceStatusResponse(DeviceStatus::recoveryMode);
    mock.staticResponses[cmd(Cmd::indirectStatus)] =
        indirectStatusResponse(0x04);
    mock.staticResponses[cmd(Cmd::recoveryStatus)] =
        recoveryStatusResponse(RecoveryStatus::authError);

    const std::vector<uint8_t> image(16, 0xA5);
    const auto result = target.recover(image);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), std::errc::io_error);
}

TEST_F(OCPRecoveryTest, DrainedIndirectReadReturnsZero)
{
    /* A zero block count on INDIRECT_DATA reads means the window is
     * drained, not a protocol error. */
    mock.staticResponses[cmd(Cmd::indirectData)] = {0};

    std::vector<uint8_t> buf(16);
    const auto len = target.readIndirectData(buf);
    ASSERT_TRUE(len.has_value());
    EXPECT_EQ(*len, 0U);
}

std::vector<uint8_t> awaitingImageResponse(uint8_t index)
{
    return {2, static_cast<uint8_t>((index << 4) | 0x01), 0x00};
}

/* INDIRECT_FIFO_STATUS of a 64-dword FIFO */
std::vector<uint8_t> fifoStatusResponse(uint8_t flags, uint8_t writeIndex,
                                        uint8_t readIndex)
{
    return {20, flags, 0,  0, 0, writeIndex, 0,  0, 0, readIndex, 0,
            0,  0,     64, 0, 0, 0,          64, 0, 0, 0};
}

const std::vector<uint8_t> emptyFifo = fifoStatusResponse(0x01, 0, 0);

std::vector<size_t> fifoChunkSizes(const MockTransport& mock)
{
    std::vector<size_t> sizes;
    for (const auto& w : mock.writes)
    {
        if (w[0] == cmd(Cmd::indirectFifoData))
        {
            sizes.push_back(w[1]);
        }
    }
    return sizes;
}

TEST_F(OCPRecoveryTest, IndirectFifoCtrlEncoding)
{
    ASSERT_TRUE(target.indirectFifoCtrl(1, 0x1234).has_value());
    ASSERT_TRUE(target.indirectFifoCtrl(0, 5).has_value());

    /* the size is in 4-byte units, rounded up */
    const std::vector<uint8_t> exact{0x2D, 0x06, 0x01, 0x01,
                                     0x8D, 0x04, 0x00, 0x00};
    const std::vector<uint8_t> rounded{0x2D, 0x06, 0x00, 0x01,
                                       0x02, 0x00, 0x00, 0x00};
    ASSERT_EQ(mock.writes.size(), 2U);
    EXPECT_EQ(mock.writes[0], exact);
    EXPECT_EQ(mock.writes[1], rounded);

    const auto result = target.indirectFifoCtrl(0, uint64_t{1} << 34);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), std::errc::invalid_argument);
}

TEST_F(OCPRecoveryTest, RecoverPrefersFifo)
{
    /* Caliptra sets both bits but implements only the FIFO. */
    mock.staticResponses[cmd(Cmd::protCap)] =
        validProtCap(ProtCap::capIndirectCtrl | ProtCap::capIndirectFifo);
    mock.queuedResponses[cmd(Cmd::deviceStatus)].push_back(
        deviceStatusResponse(DeviceStatus::recoveryMode));
    mock.staticResponses[cmd(Cmd::deviceStatus)] =
        deviceStatusResponse(DeviceStatus::recoveryPending);
    mock.queuedResponses[cmd(Cmd::recoveryStatus)].push_back(
        awaitingImageResponse(0));
    mock.staticResponses[cmd(Cmd::recoveryStatus)] =
        recoveryStatusResponse(RecoveryStatus::success);
    mock.staticResponses[cmd(Cmd::indirectFifoStatus)] = emptyFifo;

    const std::vector<uint8_t> image(200, 0x5A);
    ASSERT_TRUE(target.recover(image).has_value());

    const std::vector<uint8_t> expectedSequence{
        cmd(Cmd::protCap),
        cmd(Cmd::deviceStatus),
        cmd(Cmd::recoveryStatus),
        cmd(Cmd::recoveryCtrl),
        cmd(Cmd::indirectFifoStatus),
        cmd(Cmd::indirectFifoCtrl),
        cmd(Cmd::indirectFifoStatus),
        cmd(Cmd::indirectFifoData),
        cmd(Cmd::indirectFifoStatus),
        cmd(Cmd::indirectFifoData),
        cmd(Cmd::deviceStatus),
        cmd(Cmd::recoveryCtrl),
        cmd(Cmd::recoveryStatus),
    };
    ASSERT_EQ(mock.commandSequence(), expectedSequence);

    /* The image is padded to the 256 bytes of the FIFO. */
    const std::vector<uint8_t> expectedCtrl{0x2D, 0x06, 0x00, 0x01,
                                            64,   0x00, 0x00, 0x00};
    EXPECT_EQ(mock.writes[5], expectedCtrl);
    const std::vector<size_t> expectedChunks{128, 128};
    EXPECT_EQ(fifoChunkSizes(mock), expectedChunks);
    EXPECT_EQ(mock.writes[9].back(), 0x00);
}

TEST_F(OCPRecoveryTest, FifoFreeBytes)
{
    const auto freeBytes = [this](uint8_t flags, uint8_t write, uint8_t read) {
        mock.staticResponses[cmd(Cmd::indirectFifoStatus)] =
            fifoStatusResponse(flags, write, read);
        return target.indirectFifoStatus()->freeBytes();
    };
    EXPECT_EQ(freeBytes(0x01, 7, 7), 256U);
    EXPECT_EQ(freeBytes(0x02, 7, 7), 0U);
    EXPECT_EQ(freeBytes(0x00, 32, 0), 128U);
    EXPECT_EQ(freeBytes(0x00, 4, 60), 224U);
    EXPECT_EQ(freeBytes(0x00, 200, 0), 0U);
}

TEST_F(OCPRecoveryTest, PushImageFifoWaitsForSpace)
{
    mock.staticResponses[cmd(Cmd::recoveryStatus)] = awaitingImageResponse(0);
    mock.staticResponses[cmd(Cmd::deviceStatus)] =
        deviceStatusResponse(DeviceStatus::recoveryPending);
    /* size, first chunk, full twice, one dword too little, second chunk */
    mock.queuedResponses[cmd(Cmd::indirectFifoStatus)] = {
        emptyFifo,
        emptyFifo,
        fifoStatusResponse(0x02, 32, 32),
        fifoStatusResponse(0x02, 32, 32),
        fifoStatusResponse(0x00, 33, 0),
        fifoStatusResponse(0x00, 32, 0),
    };

    const std::vector<uint8_t> image(256, 0x77);
    ASSERT_TRUE(target.pushImageFifo(0, image).has_value());
    EXPECT_EQ(fifoChunkSizes(mock), (std::vector<size_t>{128, 128}));
    EXPECT_TRUE(mock.queuedResponses[cmd(Cmd::indirectFifoStatus)].empty());
}

TEST_F(OCPRecoveryTest, PushImageFifoRetriesFailedStatusReads)
{
    mock.staticResponses[cmd(Cmd::recoveryStatus)] = awaitingImageResponse(0);
    mock.staticResponses[cmd(Cmd::deviceStatus)] =
        deviceStatusResponse(DeviceStatus::recoveryPending);
    /* An empty response is an error. */
    const std::vector<uint8_t> badRead{0};
    mock.queuedResponses[cmd(Cmd::indirectFifoStatus)] = {
        badRead, emptyFifo, badRead, badRead, emptyFifo, badRead, emptyFifo,
    };

    const std::vector<uint8_t> image(256, 0x3C);
    ASSERT_TRUE(target.pushImageFifo(0, image).has_value());
    EXPECT_EQ(fifoChunkSizes(mock), (std::vector<size_t>{128, 128}));
    EXPECT_TRUE(mock.queuedResponses[cmd(Cmd::indirectFifoStatus)].empty());
}

TEST_F(OCPRecoveryTest, PushImageFifoWaitsForItsImageIndex)
{
    /* The device still awaits image 0 until it notices its activation. */
    mock.queuedResponses[cmd(Cmd::recoveryStatus)].push_back(
        awaitingImageResponse(0));
    mock.staticResponses[cmd(Cmd::recoveryStatus)] = awaitingImageResponse(1);
    mock.staticResponses[cmd(Cmd::deviceStatus)] =
        deviceStatusResponse(DeviceStatus::recoveryPending);

    mock.staticResponses[cmd(Cmd::indirectFifoStatus)] = emptyFifo;

    /* chunks are rounded down to a power of two */
    Target narrow(mock, 100);
    const std::vector<uint8_t> image(256, 0x11);
    ASSERT_TRUE(narrow.pushImageFifo(1, image).has_value());

    const std::vector<uint8_t> expectedStart{
        cmd(Cmd::recoveryStatus), cmd(Cmd::recoveryStatus),
        cmd(Cmd::recoveryCtrl)};
    auto sequence = mock.commandSequence();
    sequence.resize(expectedStart.size());
    EXPECT_EQ(sequence, expectedStart);

    const std::vector<size_t> expectedChunks{64, 64, 64, 64};
    EXPECT_EQ(fifoChunkSizes(mock), expectedChunks);
}

/* Fails the first INDIRECT_FIFO_DATA write. */
struct FailOnceTransport : MockTransport
{
    explicit FailOnceTransport(std::errc code) :
        error(std::make_error_code(code))
    {
        staticResponses[cmd(Cmd::recoveryStatus)] = awaitingImageResponse(0);
        staticResponses[cmd(Cmd::deviceStatus)] =
            deviceStatusResponse(DeviceStatus::recoveryPending);
        staticResponses[cmd(Cmd::indirectFifoStatus)] = emptyFifo;
    }

    std::error_code write(Cmd command,
                          std::span<const uint8_t> payload) override
    {
        if (command == Cmd::indirectFifoData && error)
        {
            return std::exchange(error, {});
        }
        return MockTransport::write(command, payload);
    }

    std::error_code error;
};

TEST(OCPRecoveryFifoTest, ResendsOnlyNackedChunks)
{
    const std::vector<uint8_t> image(256, 0xA5);

    FailOnceTransport nack{std::errc::no_such_device_or_address};
    ASSERT_TRUE(Target{nack}.pushImageFifo(0, image).has_value());
    EXPECT_EQ(fifoChunkSizes(nack), (std::vector<size_t>{128, 128}));

    /* The device may have stored the chunk. */
    FailOnceTransport timeout{std::errc::timed_out};
    const auto result = Target{timeout}.pushImageFifo(0, image);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), std::errc::timed_out);
    EXPECT_TRUE(fifoChunkSizes(timeout).empty());
}

} // namespace
