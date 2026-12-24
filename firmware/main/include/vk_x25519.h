#pragma once

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Generate an ephemeral X25519 keypair (RFC 7748 little-endian 32-byte keys).
 */
void vk_x25519_keypair(uint8_t out_pub[32], uint8_t out_priv[32]);

/**
 * @brief Compute X25519 shared secret and reject all-zero low-order outputs.
 *
 * @return true on valid non-zero shared secret, false if peer key produced zero output.
 */
bool vk_x25519_shared_secret(uint8_t out_shared[32],
                             const uint8_t local_priv[32],
                             const uint8_t peer_pub[32]);

#ifdef __cplusplus
}
#endif
