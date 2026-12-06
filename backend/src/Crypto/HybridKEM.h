#ifndef KAIROS_HYBRID_KEM_H
#define KAIROS_HYBRID_KEM_H

#include <cstdint>
#include <string>
#include <vector>

/**
 * @brief V1 Fixed-Suite Hybrid Key Establishment (KAIROS-HYBRID-01).
 *
 * Combines ephemeral X25519 ECDH (via OpenSSL EVP_PKEY_X25519) with
 * ML-KEM-768 (NIST FIPS 203) and a SHA-256 hybrid KDF combiner.
 */
class HybridKEM {
public:
    static constexpr const char* SUITE_ID = "KAIROS-HYBRID-01";
    static constexpr size_t X25519_KEY_SIZE = 32;
    static constexpr size_t SHARED_KEY_SIZE = 32;

    struct X25519Keypair {
        std::vector<uint8_t> publicKey;
        std::vector<uint8_t> privateKey;
    };

    /**
     * @brief Generate an ephemeral X25519 keypair using OpenSSL EVP.
     */
    static X25519Keypair generateX25519Keypair();

    /**
     * @brief Derive X25519 shared secret from local private key and peer public key.
     */
    static std::vector<uint8_t> deriveX25519SharedSecret(
        const std::vector<uint8_t>& localPrivKey,
        const std::vector<uint8_t>& peerPubKey);

    /**
     * @brief Standard V1 Hybrid KDF combiner:
     *        SHA-256("KAIROS-HYBRID-01" || ss_x25519 || ss_mlkem || ct_mlkem || pk_x25519)
     */
    static std::vector<uint8_t> combineSecrets(
        const std::vector<uint8_t>& ssX25519,
        const std::vector<uint8_t>& ssMlKem,
        const std::vector<uint8_t>& ctMlKem,
        const std::vector<uint8_t>& pkX25519);

    /**
     * @brief Check if the linked OpenSSL provider supports ML-KEM-768 natively.
     */
    static bool isMlKem768Supported();
};

#endif // KAIROS_HYBRID_KEM_H
