#include "HybridKEM.h"
#include <openssl/evp.h>
#include <stdexcept>

HybridKEM::X25519Keypair HybridKEM::generateX25519Keypair() {
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!pctx) throw std::runtime_error("HybridKEM: EVP_PKEY_CTX_new_id(X25519) failed");

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(pctx) != 1 || EVP_PKEY_keygen(pctx, &pkey) != 1) {
        EVP_PKEY_CTX_free(pctx);
        throw std::runtime_error("HybridKEM: X25519 keygen failed");
    }
    EVP_PKEY_CTX_free(pctx);

    X25519Keypair kp;
    size_t pubLen = X25519_KEY_SIZE;
    size_t privLen = X25519_KEY_SIZE;
    kp.publicKey.resize(pubLen);
    kp.privateKey.resize(privLen);

    if (EVP_PKEY_get_raw_public_key(pkey, kp.publicKey.data(), &pubLen) != 1 ||
        EVP_PKEY_get_raw_private_key(pkey, kp.privateKey.data(), &privLen) != 1) {
        EVP_PKEY_free(pkey);
        throw std::runtime_error("HybridKEM: failed to extract raw X25519 keys");
    }
    EVP_PKEY_free(pkey);
    return kp;
}

std::vector<uint8_t> HybridKEM::deriveX25519SharedSecret(
    const std::vector<uint8_t>& localPrivKey,
    const std::vector<uint8_t>& peerPubKey) {
    EVP_PKEY* priv = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, nullptr, localPrivKey.data(), localPrivKey.size());
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, nullptr, peerPubKey.data(), peerPubKey.size());

    if (!priv || !peer) {
        if (priv) EVP_PKEY_free(priv);
        if (peer) EVP_PKEY_free(peer);
        throw std::runtime_error("HybridKEM: invalid X25519 key material");
    }

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, nullptr);
    if (!ctx || EVP_PKEY_derive_init(ctx) != 1 || EVP_PKEY_derive_set_peer(ctx, peer) != 1) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(priv);
        EVP_PKEY_free(peer);
        throw std::runtime_error("HybridKEM: X25519 derive init failed");
    }

    size_t secretLen = 0;
    if (EVP_PKEY_derive(ctx, nullptr, &secretLen) != 1) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(priv);
        EVP_PKEY_free(peer);
        throw std::runtime_error("HybridKEM: X25519 derive size failed");
    }

    std::vector<uint8_t> secret(secretLen);
    if (EVP_PKEY_derive(ctx, secret.data(), &secretLen) != 1) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(priv);
        EVP_PKEY_free(peer);
        throw std::runtime_error("HybridKEM: X25519 derive failed");
    }
    secret.resize(secretLen);

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(peer);
    return secret;
}

std::vector<uint8_t> HybridKEM::combineSecrets(
    const std::vector<uint8_t>& ssX25519,
    const std::vector<uint8_t>& ssMlKem,
    const std::vector<uint8_t>& ctMlKem,
    const std::vector<uint8_t>& pkX25519) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("HybridKEM: EVP_MD_CTX_new failed");

    const std::string suite(SUITE_ID);
    std::vector<uint8_t> out(SHARED_KEY_SIZE);
    unsigned int outLen = 0;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, suite.data(), suite.size()) != 1 ||
        EVP_DigestUpdate(ctx, ssX25519.data(), ssX25519.size()) != 1 ||
        EVP_DigestUpdate(ctx, ssMlKem.data(), ssMlKem.size()) != 1 ||
        EVP_DigestUpdate(ctx, ctMlKem.data(), ctMlKem.size()) != 1 ||
        EVP_DigestUpdate(ctx, pkX25519.data(), pkX25519.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, out.data(), &outLen) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("HybridKEM: SHA-256 combiner failed");
    }
    EVP_MD_CTX_free(ctx);
    return out;
}

bool HybridKEM::isMlKem768Supported() {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
    if (!ctx) return false;
    EVP_PKEY_CTX_free(ctx);
    return true;
}
