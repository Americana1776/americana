// Copyright (c) 2026 The Americana developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SCRYPT_H
#define BITCOIN_CRYPTO_SCRYPT_H

#include <cstddef>
#include <cstdint>

/**
 * scrypt with Litecoin's proof-of-work parameters: N=1024, r=1, p=1, 32-byte output.
 * The input is used as both password and salt (as in Litecoin's
 * scrypt_1024_1_1_256), so for block headers pass the 80 serialized header bytes.
 */
void scrypt_1024_1_1_256(const unsigned char* input, size_t input_len, unsigned char output[32]);

#endif // BITCOIN_CRYPTO_SCRYPT_H
