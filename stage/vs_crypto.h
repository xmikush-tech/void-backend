// ============================================================================
//  vs_crypto.h — VoidEFI vcrypt payload format (must match payload_crypt.h)
//  24-byte header { u32 magic; u32 original_size; u64 seed; u32 checksum; u32 reserved }
//  followed by XOR-stream ciphertext. Decryption is in-place.
// ============================================================================
#pragma once
#include "vs_common.h"

#pragma pack(push, 1)
struct VcryptHeader {
    uint32_t magic;
    uint32_t original_size;
    uint64_t seed;
    uint32_t checksum;
    uint32_t reserved;
};
#pragma pack(pop)

static const uint64_t VCRYPT_KEY_0 = 0xA7F3D29E5B1C4082ULL;
static const uint64_t VCRYPT_KEY_1 = 0x3E8D6A1F7C0B5924ULL;
static const uint64_t VCRYPT_KEY_2 = 0xC4E72F8A1D6B3950ULL;
static const uint64_t VCRYPT_KEY_3 = 0x9B0E5D3C2A174F68ULL;
static const uint64_t VCRYPT_SALT  = 0x56304964456649ULL; // "VoidEFI"

static uint32_t vcrypt_checksum(const uint8_t* data, size_t size) {
    uint32_t sum = 0;
    for (size_t i = 0; i < size; i++) sum = sum * 31u + data[i];
    return sum;
}

static void vcrypt_xor(uint8_t* data, uint64_t size, uint64_t seed) {
    uint64_t state[4] = {
        VCRYPT_KEY_0 ^ seed,
        VCRYPT_KEY_1 ^ VCRYPT_SALT,
        VCRYPT_KEY_2 ^ (seed >> 32),
        VCRYPT_KEY_3 ^ size
    };
    for (uint64_t i = 0; i < size; i++) {
        uint64_t s1 = state[1] * 5;
        uint64_t result = ((s1 << 7) | (s1 >> 57)) * 9;
        data[i] ^= (uint8_t)(result >> (i & 56));
        uint64_t t = state[1] << 17;
        state[2] ^= state[0];
        state[3] ^= state[1];
        state[1] ^= state[2];
        state[0] ^= state[3];
        state[2] ^= t;
        state[3] = (state[3] << 45) | (state[3] >> 19);
    }
}

static bool looks_like_x64_pe(const uint8_t* d, size_t n) {
    if (n < 0x100 || d[0] != 'M' || d[1] != 'Z') return false;
    uint32_t pe = 0;
    memcpy(&pe, d + 0x3C, 4);
    if (pe > n || n - pe < 64) return false;
    if (memcmp(d + pe, "PE\0\0", 4) != 0) return false;
    uint16_t machine = 0, opt_magic = 0;
    memcpy(&machine, d + pe + 4, 2);
    memcpy(&opt_magic, d + pe + 24, 2);
    return machine == 0x8664 && opt_magic == 0x20B;
}

// Cheap check used before caching/decrypting: header magic + exact size.
static bool vcrypt_header_sane(const uint8_t* data, size_t size) {
    if (size < sizeof(VcryptHeader) + 16) return false;
    VcryptHeader hdr;
    memcpy(&hdr, data, sizeof(hdr));
    if (hdr.magic != 0x56584350UL) return false;
    if (hdr.original_size == 0 || hdr.original_size > kMaxPayloadBytes) return false;
    return (size_t)sizeof(VcryptHeader) + (size_t)hdr.original_size == size;
}

// In-place decrypt. On success out_plain points 24 bytes into blob and the
// vcrypt checksum + x64 PE header have been verified.
static bool vcrypt_decrypt_blob(std::vector<uint8_t>& blob, uint8_t*& out_plain, uint32_t& out_size, std::string& err) {
    out_plain = nullptr;
    out_size = 0;
    if (blob.size() < sizeof(VcryptHeader) + 16) { err = "blob too small"; return false; }
    VcryptHeader hdr;
    memcpy(&hdr, blob.data(), sizeof(hdr));
    if (hdr.magic != 0x56584350UL) { err = "magic mismatch"; return false; }
    if (hdr.original_size == 0 || hdr.original_size > kMaxPayloadBytes) { err = "invalid original_size"; return false; }
    if (blob.size() != (size_t)sizeof(VcryptHeader) + (size_t)hdr.original_size) { err = "size mismatch"; return false; }
    vcrypt_xor(blob.data() + sizeof(VcryptHeader), hdr.original_size, hdr.seed);
    uint32_t chk = vcrypt_checksum(blob.data() + sizeof(VcryptHeader), hdr.original_size);
    if (chk != hdr.checksum) { err = "checksum mismatch"; return false; }
    if (!looks_like_x64_pe(blob.data() + sizeof(VcryptHeader), hdr.original_size)) { err = "not a valid x64 PE"; return false; }
    out_plain = blob.data() + sizeof(VcryptHeader);
    out_size = hdr.original_size;
    return true;
}
