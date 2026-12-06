#ifndef KAIROS_HOST_DRBG_H
#define KAIROS_HOST_DRBG_H

#include <cstdint>
#include <cstddef>
#include <mutex>
#include <vector>

/**
 * @brief Single standard V1 Host DRBG (SHA-256 conditioned) with OpenSSL RAND integration.
 *
 * Provides:
 * - Health testing (repetition count check) on incoming entropy
 * - SHA-256 conditioning
 * - Reseed counter & automatic reseed policy
 * - Controlled DTRE early-reseed request mechanism
 * - Strict failure handling (throws on inadequate entropy)
 */
class HostDRBG {
public:
    static HostDRBG& instance();

    /**
     * @brief Seed or reseed the DRBG and OpenSSL RAND_seed() with conditioned entropy.
     * @throws std::runtime_error if entropy is empty or fails health testing.
     */
    void reseed(const std::vector<uint8_t>& rawEntropy);

    /**
     * @brief Request an early reseed (e.g., triggered by DTRE on ORANGE/RED threat).
     */
    void requestEarlyReseed();

    /**
     * @brief Check whether a reseed is required (threshold reached or DTRE requested).
     */
    bool needsReseed() const;

    /**
     * @brief Generate cryptographically conditioned random bytes.
     * @throws std::runtime_error if not seeded or OpenSSL RAND_bytes fails.
     */
    std::vector<uint8_t> generateBytes(size_t numBytes);

    uint64_t getReseedCount() const;
    uint64_t getBytesSinceReseed() const;

private:
    HostDRBG() = default;
    static std::vector<uint8_t> sha256(const std::vector<uint8_t>& data);
    static bool healthCheck(const std::vector<uint8_t>& rawEntropy);

    mutable std::mutex mutex_;
    bool seeded_ = false;
    bool earlyReseedRequested_ = false;
    uint64_t reseedCount_ = 0;
    uint64_t bytesSinceReseed_ = 0;
    std::vector<uint8_t> state_;
    static constexpr uint64_t RESEED_INTERVAL_BYTES = 1024ULL * 1024ULL; // 1 MiB
};

#endif // KAIROS_HOST_DRBG_H
