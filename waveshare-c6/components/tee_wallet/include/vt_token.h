/**
 * Value Transfer Token data structures
 * Shared between REE (main) and TEE (tee_wallet secure service)
 */
#pragma once
#include <stdint.h>

#define VT_TOKEN_ID_LEN   16    /* UUID as 16 raw bytes */
#define VT_UNIT_LEN       8     /* currency/unit string e.g. "JPY\0" */
#define VT_PUBKEY_LEN     65    /* uncompressed SECP256R1: 0x04 + X(32) + Y(32) */
#define VT_SIG_LEN        64    /* ECDSA raw r(32) + s(32) */
#define VT_HASH_LEN       32    /* SHA-256 */
#define VT_MAX_HOPS       10    /* maximum chain length (excluding issuance) */
#define VT_MAX_CHAIN      (VT_MAX_HOPS + 1)

/* One entry in the endorsement chain */
typedef struct {
    uint32_t sequence;                      /* 0 = issuance, 1.. = hops */
    uint8_t  holder_pubkey[VT_PUBKEY_LEN];  /* receiver's public key */
    uint8_t  prev_sig_hash[VT_HASH_LEN];    /* SHA256 of chain[n-1].signature; zero on issuance */
    uint32_t timestamp;                     /* Unix timestamp of transfer */
    uint8_t  signature[VT_SIG_LEN];         /* sender's ECDSA sig over (holder_pubkey|prev_sig_hash|timestamp) */
} vt_chain_entry_t;

/* Complete token (fixed-denomination, Phase 1) */
typedef struct {
    /* Fixed part – set at issuance */
    uint8_t  token_id[VT_TOKEN_ID_LEN];
    uint32_t face_value;
    char     unit[VT_UNIT_LEN];
    uint32_t max_hops;
    uint32_t expiry;            /* Unix timestamp; 0 = no expiry */

    /* Endorsement chain */
    uint32_t         chain_len;
    vt_chain_entry_t chain[VT_MAX_CHAIN];
} vt_token_t;

/* Token status stored inside TEE */
typedef enum {
    VT_STATUS_ACTIVE    = 0,
    VT_STATUS_LOCKED    = 1,    /* transfer in progress */
    VT_STATUS_EXPIRED   = 2,
    VT_STATUS_REFRESHED = 3,
} vt_token_status_t;
