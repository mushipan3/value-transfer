/**
 * TEE Wallet – REE-side API
 * All functions below invoke ESP-TEE secure services.
 * The private key never leaves the TEE.
 */
#pragma once
#include "esp_err.h"
#include "vt_token.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialize the wallet.
 * Generates an ECDSA SECP256R1 keypair in TEE secure storage if one
 * does not already exist.  Safe to call multiple times.
 */
esp_err_t vt_wallet_init(void);

/**
 * Export the wallet's public key (65 bytes, uncompressed).
 */
esp_err_t vt_wallet_get_pubkey(uint8_t pubkey[VT_PUBKEY_LEN]);

/**
 * Generate an experimental token (for testing, no real issuer).
 * The issuer is this wallet; chain[0] is signed with our private key.
 */
esp_err_t vt_wallet_generate_token(uint32_t face_value,
                                   const char *unit,
                                   uint32_t max_hops,
                                   uint32_t expiry,
                                   vt_token_t *out_token);

/**
 * Prepare a token for transfer.
 * 1. Locks the token (sets status = LOCKED).
 * 2. Appends a new chain entry signed with our private key.
 * The token struct is updated in-place and can then be transmitted.
 */
esp_err_t vt_wallet_prepare_transfer(vt_token_t *token,
                                     const uint8_t receiver_pubkey[VT_PUBKEY_LEN]);

/**
 * Receive a token sent by another wallet.
 * 1. Verifies the full chain.
 * 2. Checks hop count and expiry.
 * 3. Stores the token in TEE with status = ACTIVE.
 * Returns ESP_ERR_INVALID_STATE if chain verification fails.
 */
esp_err_t vt_wallet_receive_token(const vt_token_t *token);

/**
 * Confirm successful receipt (called after receiving ACK from receiver).
 * Permanently deletes the token from TEE storage (burn).
 */
esp_err_t vt_wallet_burn_token(const uint8_t token_id[VT_TOKEN_ID_LEN]);

/**
 * Abort an in-progress transfer (timeout / comm failure).
 * Unlocks the token and resets status to ACTIVE.
 */
esp_err_t vt_wallet_abort_transfer(const uint8_t token_id[VT_TOKEN_ID_LEN]);

/**
 * List tokens stored in the wallet.
 * @param ids   Caller-allocated array of VT_TOKEN_ID_LEN-byte entries.
 * @param count In: capacity; Out: number of tokens returned.
 */
esp_err_t vt_wallet_list_tokens(uint8_t (*ids)[VT_TOKEN_ID_LEN], uint32_t *count);

/**
 * Get a stored token by ID.
 */
esp_err_t vt_wallet_get_token(const uint8_t token_id[VT_TOKEN_ID_LEN],
                               vt_token_t *out_token);

/**
 * Return the total face value of all ACTIVE tokens.
 */
esp_err_t vt_wallet_get_balance(uint32_t *out_balance);

#ifdef __cplusplus
}
#endif
