// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <algorithm>
#include <cstdlib>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/check.h>

arith_uint256 CalculateASERT(const arith_uint256& refTarget, int64_t nPowTargetSpacing, int64_t nTimeDiff,
                            int64_t nHeightDiff, const arith_uint256& powLimit, int64_t nHalfLife)
{
    // Americana: ASERT ("aserti3-2d", as used by Bitcoin Cash since November 2020).
    //   next_target = ref_target * 2^((time_diff - spacing * height_diff) / half_life)
    // computed with integer fixed-point maths only, so every node gets the same result.
    assert(refTarget > 0 && refTarget <= powLimit);
    // refTarget * factor (< 2^17) must fit in 256 bits: Americana's powLimit is about 2^236.
    assert((powLimit >> 239) == 0);
    assert(nHeightDiff >= 0);
    static_assert(int64_t(-1) >> 1 == int64_t(-1), "ASERT needs arithmetic right shift");

    // Block timestamps are 32-bit, so this always holds; it keeps exponent * 65536 in range.
    assert(std::llabs(nTimeDiff - nPowTargetSpacing * nHeightDiff) < (int64_t{1} << (63 - 16)));
    const int64_t exponent = ((nTimeDiff - nPowTargetSpacing * nHeightDiff) * 65536) / nHalfLife;

    // Split into integer shifts and a 16-bit fraction (floor division via arithmetic shift).
    int64_t shifts = exponent >> 16;
    const auto frac = uint16_t(exponent);
    assert(exponent == (shifts * 65536) + frac);

    // 65536 * 2^(frac/65536) ~= 65536 * (1 + 0.695502049x + 0.2262698x^2 + 0.0782318x^3), error < 0.013%
    const uint32_t factor = 65536 + ((
        + 195766423245049ull * frac
        + 971821376ull * frac * frac
        + 5127ull * frac * frac * frac
        + (1ull << 47)
        ) >> 48);
    arith_uint256 nextTarget = refTarget * factor;

    shifts -= 16; // undo the 65536 scaling of factor
    if (shifts <= 0) {
        nextTarget >>= -shifts;
    } else {
        const arith_uint256 shifted = nextTarget << shifts;
        nextTarget = ((shifted >> shifts) != nextTarget) ? powLimit : shifted; // overflow means "easier than powLimit"
    }

    if (nextTarget == 0) {
        nextTarget = arith_uint256(1);
    } else if (nextTarget > powLimit) {
        nextTarget = powLimit;
    }
    return nextTarget;
}

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    if (params.fPowNoRetargeting) // regtest keeps a fixed difficulty
        return pindexLast->nBits;

    // Americana: difficulty adjusts every block with ASERT, anchored at block 1 (the first mined block).
    // Block 1 and block 2 use the minimum difficulty; after that each block's target follows how far
    // the chain is ahead of or behind a 10-minute schedule counted from block 1's timestamp.
    // (Anchoring at the genesis block would not work: its timestamp is weeks before launch, so the
    // chain would start far "behind schedule" and stay at minimum difficulty for thousands of blocks.)
    if (pindexLast->nHeight < 1)
        return nProofOfWorkLimit;
    // Stall rescue: if a large miner leaves a small network, the next block at the old difficulty could
    // take months, because ASERT only lowers difficulty once a block arrives. A block timestamped more
    // than 24 hours after its parent may therefore use the minimum difficulty. Timestamps can be at most
    // 2 hours in the future, so this only triggers when the chain has really been stuck for ~22+ hours,
    // and such a block adds almost no chain work. ASERT then continues from block 1's schedule as usual.
    if (pblock && pblock->GetBlockTime() > pindexLast->GetBlockTime() + ASERT_STALL_RESCUE_SECONDS)
        return nProofOfWorkLimit;
    const CBlockIndex* anchor = pindexLast->GetAncestor(1);
    assert(anchor);
    const arith_uint256 pow_limit = UintToArith256(params.powLimit);
    arith_uint256 ref_target;
    ref_target.SetCompact(anchor->nBits);
    const int64_t time_diff = pindexLast->GetBlockTime() - anchor->GetBlockTime();
    const int64_t height_diff = pindexLast->nHeight - anchor->nHeight;
    return CalculateASERT(ref_target, params.nPowTargetSpacing, time_diff, height_diff, pow_limit,
                          ASERT_HALF_LIFE).GetCompact();
}

// Bitcoin's original every-2016-blocks retarget, kept for reference and Bitcoin Core's own tests.
unsigned int GetNextWorkRequiredLegacy(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then it MUST be a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

/**
 * Americana: target * timespan can exceed 256 bits because the Scrypt powLimit
 * (~2^236) is much easier than Bitcoin's, and up to 4 * two weeks (< 2^23 s) is
 * multiplied in. Shift the target down first and back up afterwards (as Litecoin does).
 */
static arith_uint256 ScaleTarget(arith_uint256 target, int64_t numerator, int64_t denominator)
{
    const int shift = std::max(0, int(target.bits()) + 23 - 255);
    target >>= shift;
    target *= numerator;
    target /= denominator;
    target <<= shift;
    return target;
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;

    // Special difficulty rule for Testnet4
    if (params.enforce_BIP94) {
        // Here we use the first block of the difficulty period. This way
        // the real difficulty is always preserved in the first block as
        // it is not allowed to use the min-difficulty exception.
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        bnNew.SetCompact(pindexFirst->nBits);
    } else {
        bnNew.SetCompact(pindexLast->nBits);
    }

    bnNew = ScaleTarget(bnNew, nActualTimespan, params.nPowTargetTimespan);

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (params.fPowAllowMinDifficultyBlocks) return true;
    // Americana: with per-block ASERT any block may change difficulty, so this header pre-sync shortcut
    // cannot bound it; full validation still recomputes every block's nBits exactly.
    if (!params.fPowNoRetargeting) return true;

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target = ScaleTarget(largest_difficulty_target, largest_timespan, params.nPowTargetTimespan);

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target = ScaleTarget(smallest_difficulty_target, smallest_timespan, params.nPowTargetTimespan);

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}
