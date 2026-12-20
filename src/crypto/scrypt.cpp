// Copyright (c) 2026 The Americana developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Straightforward scrypt (RFC 7914) specialised to N=1024, r=1, p=1, dkLen=32.

#include <crypto/scrypt.h>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>

#include <array>
#include <cstring>
#include <vector>

namespace {

constexpr unsigned int SCRYPT_N = 1024;
constexpr size_t BLOCK_WORDS = 32; // 128 * r bytes / 4, with r = 1

/** PBKDF2-HMAC-SHA256 with one iteration (all scrypt needs). */
void PBKDF2_SHA256_1(const unsigned char* pass, size_t pass_len,
                     const unsigned char* salt, size_t salt_len,
                     unsigned char* out, size_t out_len)
{
    unsigned char ivec[4];
    unsigned char digest[CHMAC_SHA256::OUTPUT_SIZE];
    for (uint32_t i = 1; out_len > 0; ++i) {
        WriteBE32(ivec, i);
        CHMAC_SHA256(pass, pass_len).Write(salt, salt_len).Write(ivec, 4).Finalize(digest);
        const size_t n = out_len < sizeof(digest) ? out_len : sizeof(digest);
        std::memcpy(out, digest, n);
        out += n;
        out_len -= n;
    }
}

inline uint32_t Rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

/** Salsa20/8 core: B = B + Salsa20/8(B), on 16 little-endian words. */
void Salsa20_8(uint32_t B[16])
{
    uint32_t x[16];
    std::memcpy(x, B, sizeof(x));
    for (int i = 0; i < 8; i += 2) {
        // columns
        x[4] ^= Rotl(x[0] + x[12], 7);   x[8] ^= Rotl(x[4] + x[0], 9);
        x[12] ^= Rotl(x[8] + x[4], 13);  x[0] ^= Rotl(x[12] + x[8], 18);
        x[9] ^= Rotl(x[5] + x[1], 7);    x[13] ^= Rotl(x[9] + x[5], 9);
        x[1] ^= Rotl(x[13] + x[9], 13);  x[5] ^= Rotl(x[1] + x[13], 18);
        x[14] ^= Rotl(x[10] + x[6], 7);  x[2] ^= Rotl(x[14] + x[10], 9);
        x[6] ^= Rotl(x[2] + x[14], 13);  x[10] ^= Rotl(x[6] + x[2], 18);
        x[3] ^= Rotl(x[15] + x[11], 7);  x[7] ^= Rotl(x[3] + x[15], 9);
        x[11] ^= Rotl(x[7] + x[3], 13);  x[15] ^= Rotl(x[11] + x[7], 18);
        // rows
        x[1] ^= Rotl(x[0] + x[3], 7);    x[2] ^= Rotl(x[1] + x[0], 9);
        x[3] ^= Rotl(x[2] + x[1], 13);   x[0] ^= Rotl(x[3] + x[2], 18);
        x[6] ^= Rotl(x[5] + x[4], 7);    x[7] ^= Rotl(x[6] + x[5], 9);
        x[4] ^= Rotl(x[7] + x[6], 13);   x[5] ^= Rotl(x[4] + x[7], 18);
        x[11] ^= Rotl(x[10] + x[9], 7);  x[8] ^= Rotl(x[11] + x[10], 9);
        x[9] ^= Rotl(x[8] + x[11], 13);  x[10] ^= Rotl(x[9] + x[8], 18);
        x[12] ^= Rotl(x[15] + x[14], 7); x[13] ^= Rotl(x[12] + x[15], 9);
        x[14] ^= Rotl(x[13] + x[12], 13); x[15] ^= Rotl(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; ++i) B[i] += x[i];
}

/** scryptBlockMix with r = 1: X = (B0, B1) -> (Y0, Y1). */
void BlockMix(uint32_t X[BLOCK_WORDS])
{
    uint32_t* B0 = X;
    uint32_t* B1 = X + 16;
    for (int i = 0; i < 16; ++i) B0[i] ^= B1[i];
    Salsa20_8(B0);
    for (int i = 0; i < 16; ++i) B1[i] ^= B0[i];
    Salsa20_8(B1);
}

} // namespace

void scrypt_1024_1_1_256(const unsigned char* input, size_t input_len, unsigned char output[32])
{
    unsigned char B[BLOCK_WORDS * 4];
    PBKDF2_SHA256_1(input, input_len, input, input_len, B, sizeof(B));

    uint32_t X[BLOCK_WORDS];
    for (size_t k = 0; k < BLOCK_WORDS; ++k) X[k] = ReadLE32(B + 4 * k);

    std::vector<std::array<uint32_t, BLOCK_WORDS>> V(SCRYPT_N);
    for (unsigned int i = 0; i < SCRYPT_N; ++i) {
        std::memcpy(V[i].data(), X, sizeof(X));
        BlockMix(X);
    }
    for (unsigned int i = 0; i < SCRYPT_N; ++i) {
        const uint32_t j = X[16] & (SCRYPT_N - 1); // Integerify
        for (size_t k = 0; k < BLOCK_WORDS; ++k) X[k] ^= V[j][k];
        BlockMix(X);
    }

    for (size_t k = 0; k < BLOCK_WORDS; ++k) WriteLE32(B + 4 * k, X[k]);
    PBKDF2_SHA256_1(input, input_len, B, sizeof(B), output, 32);
}
