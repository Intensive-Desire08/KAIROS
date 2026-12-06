#include "HostDRBG.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <stdexcept>
#include <algorithm>

HostDRBG& HostDRBG::instance() {
    static HostDRBG inst;
    return inst;
}

std::vector<uint8_t> HostDRBG::sha256(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> digest(32);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("HostDRBG: EVP_MD_CTX_new failed");
    unsigned int len = 0;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, data.data(), data.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, digest.data(), &len) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("HostDRBG: SHA-256 conditioning failed");
    }
    EVP_MD_CTX_free(ctx);
    return digest;
}

bool HostDRBG::healthCheck(const std::vector<uint8_t>& rawEntropy) {
    if (rawEntropy.size() < 16) {
        return false; // Inadequate entropy length
    }
    // NIST SP 800-90B style Repetition Count Test (rejects stuck-at-constant sources)
    bool allSame = std::all_of(rawEntropy.begin() + 1, rawEntropy.end(),
                               [&](uint8_t b) { return b == rawEntropy[0]; });
    return !allSame;
}

void HostDRBG::reseed(const std::vector<uint8_t>& rawEntropy) {
    if (!healthCheck(rawEntropy)) {
        throw std::runtime_error("HostDRBG: entropy failed health check or inadequate length");
    }
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<uint8_t> material = state_;
    material.insert(material.end(), rawEntropy.begin(), rawEntropy.end());
    state_ = sha256(material);

    // Feed conditioned entropy into OpenSSL's RAND pool so RAND_bytes() uses it
    RAND_seed(state_.data(), static_cast<int>(state_.size()));

    seeded_ = true;
    earlyReseedRequested_ = false;
    bytesSinceReseed_ = 0;
    ++reseedCount_;
}

void HostDRBG::requestEarlyReseed() {
    std::lock_guard<std::mutex> lock(mutex_);
    earlyReseedRequested_ = true;
}

bool HostDRBG::needsReseed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return !seeded_ || earlyReseedRequested_ || (bytesSinceReseed_ >= RESEED_INTERVAL_BYTES);
}

std::vector<uint8_t> HostDRBG::generateBytes(size_t numBytes) {
    if (numBytes == 0) return {};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!seeded_) {
        throw std::runtime_error("HostDRBG: cannot generate bytes before seeding");
    }
    std::vector<uint8_t> out(numBytes);
    if (RAND_bytes(out.data(), static_cast<int>(numBytes)) != 1) {
        throw std::runtime_error("HostDRBG: OpenSSL RAND_bytes failed");
    }
    bytesSinceReseed_ += numBytes;
    return out;
}

uint64_t HostDRBG::getReseedCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return reseedCount_;
}

uint64_t HostDRBG::getBytesSinceReseed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return bytesSinceReseed_;
}
