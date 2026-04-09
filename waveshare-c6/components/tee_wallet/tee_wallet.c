/**
 * TEE Wallet – Secure service implementation (runs in TEE / M-mode)
 *
 * Phase 1 design:
 *   - Keypair: stored persistently via esp_tee_sec_storage
 *   - Token state (active/locked/burned): tracked in TEE-side RAM (volatile, cleared on reboot)
 *   - Token data: NOT stored in TEE; the REE holds the full vt_token_t and passes it
 *     into TEE calls.  The signature chain itself provides tamper-evidence.
 *
 * Phase 2 will persist token state across reboots using the TEE NVS partition.
 */
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>

#include "esp_err.h"
#include "esp_log.h"
#include "esp_random.h"

#include "psa/crypto.h"
#include "esp_tee_sec_storage.h"
#include "secure_service_num.h"

#include "vt_token.h"

#define TAG "tee_wallet"

/* Key identifier in TEE secure storage */
#define WALLET_KEY_ID  "vt_sign_key"

/* ── Phase-1 volatile state ──────────────────────────────────────────────── */

#define VT_ST_NONE   0
#define VT_ST_ACTIVE 1
#define VT_ST_LOCKED 2
#define VT_ST_BURNED 3

typedef struct {
    uint8_t  id[VT_TOKEN_ID_LEN];
    uint8_t  state;   /* VT_ST_* */
    bool     valid;
} slot_t;

static slot_t s_slots[16];

static slot_t *find_slot(const uint8_t id[VT_TOKEN_ID_LEN])
{
    for (int i = 0; i < 16; i++) {
        if (s_slots[i].valid && memcmp(s_slots[i].id, id, VT_TOKEN_ID_LEN) == 0) {
            return &s_slots[i];
        }
    }
    return NULL;
}

static slot_t *alloc_slot(const uint8_t id[VT_TOKEN_ID_LEN])
{
    for (int i = 0; i < 16; i++) {
        if (!s_slots[i].valid) {
            memcpy(s_slots[i].id, id, VT_TOKEN_ID_LEN);
            s_slots[i].state = VT_ST_ACTIVE;
            s_slots[i].valid = true;
            return &s_slots[i];
        }
    }
    return NULL;
}

/* ── helpers ─────────────────────────────────────────────────────────────── */

static const esp_tee_sec_storage_key_cfg_t WALLET_KEY_CFG = {
    .id   = WALLET_KEY_ID,
    .type = ESP_SEC_STG_KEY_ECDSA_SECP256R1,
    .flags = 0,
};

/* Sign a message (raw bytes) using the wallet's private key.
   Output: 64-byte raw ECDSA signature (r || s). */
static esp_err_t wallet_sign(const uint8_t *msg, size_t msg_len,
                              uint8_t sig[VT_SIG_LEN])
{
    /* Hash */
    uint8_t digest[VT_HASH_LEN];
    size_t  digest_len = 0;
    psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, msg, msg_len,
                                       digest, VT_HASH_LEN, &digest_len);
    if (st != PSA_SUCCESS) return ESP_FAIL;

    /* Sign via TEE secure storage (private key never leaves TEE) */
    esp_tee_sec_storage_ecdsa_sign_t sign_out = {0};
    esp_err_t err = esp_tee_sec_storage_ecdsa_sign(&WALLET_KEY_CFG,
                                                    digest, VT_HASH_LEN,
                                                    &sign_out);
    if (err != ESP_OK) return err;

    memcpy(sig, sign_out.signature, VT_SIG_LEN);
    return ESP_OK;
}

/* Build the message signed for a chain entry:
   msg = holder_pubkey (65) || prev_sig_hash (32) || timestamp (4 BE) */
static void build_chain_message(const vt_chain_entry_t *e,
                                 uint8_t out[VT_PUBKEY_LEN + VT_HASH_LEN + 4])
{
    memcpy(out, e->holder_pubkey, VT_PUBKEY_LEN);
    memcpy(out + VT_PUBKEY_LEN, e->prev_sig_hash, VT_HASH_LEN);
    uint32_t ts = e->timestamp;
    out[VT_PUBKEY_LEN + VT_HASH_LEN + 0] = (ts >> 24) & 0xFF;
    out[VT_PUBKEY_LEN + VT_HASH_LEN + 1] = (ts >> 16) & 0xFF;
    out[VT_PUBKEY_LEN + VT_HASH_LEN + 2] = (ts >>  8) & 0xFF;
    out[VT_PUBKEY_LEN + VT_HASH_LEN + 3] = (ts      ) & 0xFF;
}

/* Convert TEE pubkey (X || Y, 32+32) to uncompressed point (0x04 || X || Y, 65). */
static void pubkey_to_uncompressed(const esp_tee_sec_storage_ecdsa_pubkey_t *src,
                                    uint8_t out[VT_PUBKEY_LEN])
{
    out[0] = 0x04;
    memcpy(out + 1,               src->pub_x, 32);
    memcpy(out + 1 + 32,          src->pub_y, 32);
}

/* ── Secure service implementations ─────────────────────────────────────── */

/* SS 200: Initialize wallet – generate key if needed */
esp_err_t _ss_vt_sec_wallet_init(void)
{
    

    /* Check if key already exists */
    esp_tee_sec_storage_ecdsa_pubkey_t pubkey;
    esp_err_t err = esp_tee_sec_storage_ecdsa_get_pubkey(&WALLET_KEY_CFG, &pubkey);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "Wallet key already exists");
        return ESP_OK;
    }

    /* Generate fresh key */
    err = esp_tee_sec_storage_gen_key(&WALLET_KEY_CFG);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Key generation failed: %s", esp_err_to_name(err));
        return err;
    }
    memset(s_slots, 0, sizeof(s_slots));
    ESP_LOGI(TAG, "Wallet key generated");
    return ESP_OK;
}

/* SS 201: Export public key (65 bytes uncompressed) */
esp_err_t _ss_vt_sec_get_pubkey(uint8_t pubkey[VT_PUBKEY_LEN])
{
    if (pubkey == NULL) return ESP_ERR_INVALID_ARG;

    esp_tee_sec_storage_ecdsa_pubkey_t pk;
    esp_err_t err = esp_tee_sec_storage_ecdsa_get_pubkey(&WALLET_KEY_CFG, &pk);
    if (err != ESP_OK) return err;

    pubkey_to_uncompressed(&pk, pubkey);
    return ESP_OK;
}

/* SS 202: Generate experimental token */
esp_err_t _ss_vt_sec_generate_token(uint32_t face_value, const char *unit,
                                 uint32_t max_hops, uint32_t expiry,
                                 vt_token_t *out_token)
{
    if (out_token == NULL) return ESP_ERR_INVALID_ARG;

    memset(out_token, 0, sizeof(vt_token_t));
    esp_fill_random(out_token->token_id, VT_TOKEN_ID_LEN);
    out_token->face_value = face_value;
    out_token->max_hops   = (max_hops <= VT_MAX_HOPS) ? max_hops : VT_MAX_HOPS;
    out_token->expiry     = expiry;
    if (unit) strncpy(out_token->unit, unit, VT_UNIT_LEN - 1);

    /* chain[0]: issuance – holder = this wallet (issuer) */
    vt_chain_entry_t *e0 = &out_token->chain[0];
    e0->sequence  = 0;
    e0->timestamp = 0; /* TODO: real RTC time */
    memset(e0->prev_sig_hash, 0, VT_HASH_LEN);

    esp_err_t err = _ss_vt_sec_get_pubkey(e0->holder_pubkey);
    if (err != ESP_OK) return err;

    uint8_t msg[VT_PUBKEY_LEN + VT_HASH_LEN + 4];
    build_chain_message(e0, msg);
    err = wallet_sign(msg, sizeof(msg), e0->signature);
    if (err != ESP_OK) return err;

    out_token->chain_len = 1;

    /* Register slot */
    if (!find_slot(out_token->token_id)) {
        if (!alloc_slot(out_token->token_id)) {
            ESP_LOGE(TAG, "No free slots");
            return ESP_ERR_NO_MEM;
        }
    }
    ESP_LOGI(TAG, "Token generated, value=%" PRIu32 " %s", face_value, unit ? unit : "");
    return ESP_OK;
}

/* SS 203: Lock + append signed chain entry for transfer */
esp_err_t _ss_vt_sec_prepare_transfer(vt_token_t *token,
                                   const uint8_t receiver_pubkey[VT_PUBKEY_LEN])
{
    if (token == NULL || receiver_pubkey == NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    /* Find slot */
    slot_t *sl = find_slot(token->token_id);
    if (!sl) {
        ESP_LOGE(TAG, "Token not registered in TEE");
        return ESP_ERR_NOT_FOUND;
    }
    if (sl->state != VT_ST_ACTIVE) {
        ESP_LOGE(TAG, "Token not active (state=%d)", sl->state);
        return ESP_ERR_INVALID_STATE;
    }
    if (token->chain_len >= VT_MAX_CHAIN) {
        return ESP_ERR_INVALID_STATE;
    }

    /* Lock */
    sl->state = VT_ST_LOCKED;

    /* Build new chain entry */
    vt_chain_entry_t *prev = &token->chain[token->chain_len - 1];
    vt_chain_entry_t *cur  = &token->chain[token->chain_len];
    memset(cur, 0, sizeof(*cur));
    cur->sequence  = (uint32_t)token->chain_len;
    cur->timestamp = 0;
    memcpy(cur->holder_pubkey, receiver_pubkey, VT_PUBKEY_LEN);

    /* prev_sig_hash = SHA256(prev->signature) */
    size_t hash_len = 0;
    psa_status_t ps = psa_hash_compute(PSA_ALG_SHA_256,
                                        prev->signature, VT_SIG_LEN,
                                        cur->prev_sig_hash, VT_HASH_LEN, &hash_len);
    if (ps != PSA_SUCCESS) {
        sl->state = VT_ST_ACTIVE;
        return ESP_FAIL;
    }

    uint8_t msg[VT_PUBKEY_LEN + VT_HASH_LEN + 4];
    build_chain_message(cur, msg);
    esp_err_t err = wallet_sign(msg, sizeof(msg), cur->signature);
    if (err != ESP_OK) {
        sl->state = VT_ST_ACTIVE;
        return err;
    }

    token->chain_len++;
    ESP_LOGI(TAG, "Token locked and signed, chain_len=%" PRIu32, token->chain_len);
    return ESP_OK;
}

/* SS 204: Receive and verify a token */
esp_err_t _ss_vt_sec_receive_token(const vt_token_t *token)
{
    if (token == NULL) return ESP_ERR_INVALID_ARG;

    if (token->chain_len == 0 || token->chain_len > VT_MAX_CHAIN) {
        return ESP_ERR_INVALID_ARG;
    }
    if (token->chain_len - 1 > token->max_hops) {
        ESP_LOGE(TAG, "Hop limit exceeded");
        return ESP_ERR_INVALID_STATE;
    }

    /* Verify full chain */
    for (uint32_t i = 0; i < token->chain_len; i++) {
        const vt_chain_entry_t *e = &token->chain[i];

        /* Verify prev_sig_hash linkage */
        if (i > 0) {
            uint8_t expected[VT_HASH_LEN];
            size_t  exp_len = 0;
            psa_status_t ps = psa_hash_compute(PSA_ALG_SHA_256,
                                                token->chain[i-1].signature, VT_SIG_LEN,
                                                expected, VT_HASH_LEN, &exp_len);
            if (ps != PSA_SUCCESS || memcmp(expected, e->prev_sig_hash, VT_HASH_LEN) != 0) {
                ESP_LOGE(TAG, "Chain broken at %" PRIu32, i);
                return ESP_ERR_INVALID_CRC;
            }
        }

        /* Determine signer pubkey */
        const uint8_t *signer_pk = (i == 0) ? e->holder_pubkey
                                              : token->chain[i-1].holder_pubkey;

        /* Build message and compute digest */
        uint8_t msg[VT_PUBKEY_LEN + VT_HASH_LEN + 4];
        build_chain_message(e, msg);
        uint8_t digest[VT_HASH_LEN];
        size_t  dlen = 0;
        psa_status_t ps = psa_hash_compute(PSA_ALG_SHA_256,
                                            msg, sizeof(msg),
                                            digest, VT_HASH_LEN, &dlen);
        if (ps != PSA_SUCCESS) return ESP_FAIL;

        /* Import signer public key into PSA */
        psa_key_id_t pub_key_id = 0;
        psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
        psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH);
        psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
        ps = psa_import_key(&attr, signer_pk, VT_PUBKEY_LEN, &pub_key_id);
        if (ps != PSA_SUCCESS) {
            ESP_LOGE(TAG, "psa_import_key failed at %" PRIu32 ": %d", i, (int)ps);
            return ESP_FAIL;
        }

        ps = psa_verify_hash(pub_key_id, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                              digest, VT_HASH_LEN,
                              e->signature, VT_SIG_LEN);
        psa_destroy_key(pub_key_id);
        if (ps != PSA_SUCCESS) {
            ESP_LOGE(TAG, "Sig invalid at chain[%" PRIu32 "]: %d", i, (int)ps);
            return ESP_ERR_INVALID_CRC;
        }
    }

    /* Register slot */
    if (!find_slot(token->token_id)) {
        if (!alloc_slot(token->token_id)) return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "Token received OK, value=%" PRIu32, token->face_value);
    return ESP_OK;
}

/* SS 205: Burn token after confirmed transfer */
esp_err_t _ss_vt_sec_burn_token(const uint8_t token_id[VT_TOKEN_ID_LEN])
{
    if (token_id == NULL) return ESP_ERR_INVALID_ARG;

    slot_t *sl = find_slot(token_id);
    if (!sl) return ESP_ERR_NOT_FOUND;

    sl->state = VT_ST_BURNED;
    sl->valid = false;   /* free the slot; burned tokens cannot be reactivated */
    ESP_LOGI(TAG, "Token burned");
    return ESP_OK;
}

/* SS 206: Abort transfer – unlock token */
esp_err_t _ss_vt_sec_abort_transfer(const uint8_t token_id[VT_TOKEN_ID_LEN])
{
    if (token_id == NULL) return ESP_ERR_INVALID_ARG;

    slot_t *sl = find_slot(token_id);
    if (!sl) return ESP_ERR_NOT_FOUND;
    if (sl->state != VT_ST_LOCKED) return ESP_ERR_INVALID_STATE;

    sl->state = VT_ST_ACTIVE;
    ESP_LOGI(TAG, "Transfer aborted, token unlocked");
    return ESP_OK;
}

/* SS 207: List active token IDs */
esp_err_t _ss_vt_sec_list_tokens(uint8_t (*ids)[VT_TOKEN_ID_LEN], uint32_t *count)
{
    if (ids == NULL || count == NULL) return ESP_ERR_INVALID_ARG;

    uint32_t capacity = *count;
    *count = 0;
    for (int i = 0; i < 16 && *count < capacity; i++) {
        if (s_slots[i].valid && s_slots[i].state == VT_ST_ACTIVE) {
            memcpy(ids[*count], s_slots[i].id, VT_TOKEN_ID_LEN);
            (*count)++;
        }
    }
    return ESP_OK;
}

/* SS 208: (unused in Phase 1 – token data lives in REE) */
esp_err_t _ss_vt_sec_get_token(const uint8_t token_id[VT_TOKEN_ID_LEN], vt_token_t *out)
{
    (void)token_id; (void)out;
    return ESP_ERR_NOT_SUPPORTED;
}

/* SS 209: Active token count (REE knows values; TEE only knows IDs) */
esp_err_t _ss_vt_sec_get_balance(uint32_t *out_balance)
{
    if (out_balance == NULL) return ESP_ERR_INVALID_ARG;

    uint32_t cnt = 0;
    for (int i = 0; i < 16; i++) {
        if (s_slots[i].valid && s_slots[i].state == VT_ST_ACTIVE) cnt++;
    }
    /* Returns count, not sum (REE must sum face values from its own NVS) */
    *out_balance = cnt;
    return ESP_OK;
}
