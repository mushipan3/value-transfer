/**
 * TEE Wallet – REE-side proxy
 * Thin wrappers that invoke secure services via esp_tee_service_call().
 * Runs in REE (U-mode).  Private key never touches this code.
 */
#include "esp_err.h"
#include "esp_tee.h"
#include "secure_service_num.h"
#include "tee_wallet.h"

/* esp_tee_service_call(n_args_including_svc_id, SVC_ID, arg0, arg1, ...) */

esp_err_t vt_wallet_init(void)
{
    return (esp_err_t)esp_tee_service_call(1, SS_VT_SEC_WALLET_INIT);
}

esp_err_t vt_wallet_get_pubkey(uint8_t pubkey[VT_PUBKEY_LEN])
{
    return (esp_err_t)esp_tee_service_call(2, SS_VT_SEC_GET_PUBKEY, pubkey);
}

esp_err_t vt_wallet_generate_token(uint32_t face_value, const char *unit,
                                    uint32_t max_hops, uint32_t expiry,
                                    vt_token_t *out_token)
{
    return (esp_err_t)esp_tee_service_call(6, SS_VT_SEC_GENERATE_TOKEN,
                                            face_value, unit, max_hops, expiry, out_token);
}

esp_err_t vt_wallet_prepare_transfer(vt_token_t *token,
                                      const uint8_t receiver_pubkey[VT_PUBKEY_LEN])
{
    return (esp_err_t)esp_tee_service_call(3, SS_VT_SEC_PREPARE_TRANSFER,
                                            token, receiver_pubkey);
}

esp_err_t vt_wallet_receive_token(const vt_token_t *token)
{
    return (esp_err_t)esp_tee_service_call(2, SS_VT_SEC_RECEIVE_TOKEN, token);
}

esp_err_t vt_wallet_burn_token(const uint8_t token_id[VT_TOKEN_ID_LEN])
{
    return (esp_err_t)esp_tee_service_call(2, SS_VT_SEC_BURN_TOKEN, token_id);
}

esp_err_t vt_wallet_abort_transfer(const uint8_t token_id[VT_TOKEN_ID_LEN])
{
    return (esp_err_t)esp_tee_service_call(2, SS_VT_SEC_ABORT_TRANSFER, token_id);
}

esp_err_t vt_wallet_list_tokens(uint8_t (*ids)[VT_TOKEN_ID_LEN], uint32_t *count)
{
    return (esp_err_t)esp_tee_service_call(3, SS_VT_SEC_LIST_TOKENS, ids, count);
}

esp_err_t vt_wallet_get_token(const uint8_t token_id[VT_TOKEN_ID_LEN], vt_token_t *out)
{
    return (esp_err_t)esp_tee_service_call(3, SS_VT_SEC_GET_TOKEN, token_id, out);
}

esp_err_t vt_wallet_get_balance(uint32_t *out_balance)
{
    return (esp_err_t)esp_tee_service_call(2, SS_VT_SEC_GET_BALANCE, out_balance);
}
