// In-process BoringSSL TLS oracle for SPARKTLS differential fuzzing.
// Supports Mode 1 (server CH diff), Mode 2 (client SH/HRR/TLS1.2 diff),
// and Mode 4 (live bidirectional interop, resumption, KeyUpdate, mTLS, PQ, Exporter).

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/x509.h>
#include <openssl/nid.h>

namespace {

struct CachedServerCtx {
    uint16_t min_ver = 0;
    uint16_t max_ver = 0;
    char cert_path[256] = {0};
    char key_path[256] = {0};
    SSL_CTX* ctx = nullptr;
};

static CachedServerCtx g_srv_cache[8];

static int alpn_select_cb(SSL* /*ssl*/, const uint8_t** out, uint8_t* outlen,
                          const uint8_t* in, unsigned inlen, void* arg) {
    const uint8_t* srv_alpn = static_cast<const uint8_t*>(arg);
    if (!srv_alpn) return SSL_TLSEXT_ERR_NOACK;
    size_t srv_len = (static_cast<size_t>(srv_alpn[0]) << 8) | srv_alpn[1];
    const uint8_t* s = srv_alpn + 2;
    if (SSL_select_next_proto(const_cast<uint8_t**>(out), outlen,
                              s, static_cast<unsigned>(srv_len),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static void configure_groups(SSL_CTX* ctx, int enable_pq) {
    if (enable_pq) {
        static const uint16_t kGroupsPQ[] = {
            SSL_GROUP_X25519_MLKEM768,
            SSL_GROUP_X25519,
            SSL_GROUP_SECP256R1,
            SSL_GROUP_SECP384R1,
        };
        SSL_CTX_set1_group_ids(ctx, kGroupsPQ, sizeof(kGroupsPQ) / sizeof(kGroupsPQ[0]));
    } else {
        static const uint16_t kGroupsClassical[] = {
            SSL_GROUP_X25519,
            SSL_GROUP_SECP256R1,
            SSL_GROUP_SECP384R1,
        };
        SSL_CTX_set1_group_ids(ctx, kGroupsClassical,
                               sizeof(kGroupsClassical) / sizeof(kGroupsClassical[0]));
    }
}

static void configure_ciphers(SSL_CTX* ctx) {
    // Match SPARKTLS's AEAD-only TLS 1.2 cipher suite set.
    SSL_CTX_set_strict_cipher_list(
        ctx,
        "ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-CHACHA20-POLY1305");
}

struct BsslPeerImpl {
    SSL_CTX* ctx = nullptr;
    int owns_ctx = 1;
    SSL* ssl = nullptr;
    BIO* rbio = nullptr;
    BIO* wbio = nullptr;
    SSL_SESSION* saved_session = nullptr;
    uint8_t* alpn_buf = nullptr;
    int last_sent_alert = -1;
    int is_server = 0;
};

static int new_session_cb(SSL* ssl, SSL_SESSION* session) {
    auto* p = static_cast<BsslPeerImpl*>(SSL_get_app_data(ssl));
    if (p) {
        if (p->saved_session) {
            SSL_SESSION_free(p->saved_session);
        }
        p->saved_session = session; // takes ownership by returning 1
        return 1;
    }
    return 0;
}

static void info_cb(const SSL* ssl, int type, int val) {
    if (type & SSL_CB_WRITE_ALERT) {
        auto* p = static_cast<BsslPeerImpl*>(SSL_get_app_data(ssl));
        if (p) {
            p->last_sent_alert = val & 0xFF;
        }
    }
}

static SSL_CTX* get_cached_server_ctx(uint16_t min_ver, uint16_t max_ver,
                                      const char* cert_path, const char* key_path,
                                      int enable_pq) {
    for (auto& c : g_srv_cache) {
        if (c.ctx && c.min_ver == min_ver && c.max_ver == max_ver &&
            strcmp(c.cert_path, cert_path) == 0 && strcmp(c.key_path, key_path) == 0) {
            return c.ctx;
        }
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, min_ver);
    SSL_CTX_set_max_proto_version(ctx, max_ver);
    configure_groups(ctx, enable_pq);
    configure_ciphers(ctx);
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ctx);
        return nullptr;
    }
    for (auto& c : g_srv_cache) {
        if (!c.ctx) {
            c.min_ver = min_ver;
            c.max_ver = max_ver;
            strncpy(c.cert_path, cert_path, sizeof(c.cert_path) - 1);
            strncpy(c.key_path, key_path, sizeof(c.key_path) - 1);
            c.ctx = ctx;
            break;
        }
    }
    return ctx;
}

} // namespace

extern "C" {

void* bssl_peer_new(
    int is_server,
    uint16_t min_ver, uint16_t max_ver,
    const char* cert_path, const char* key_path,
    const char* ca_path,
    int req_client_cert,
    int enable_pq,
    const char* sni,
    const uint8_t* alpn, size_t alpn_len,
    int use_ticket_cache) {
    auto* p = new BsslPeerImpl();
    p->is_server = is_server;
    p->ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    if (!p->ctx) {
        delete p;
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(p->ctx, min_ver);
    SSL_CTX_set_max_proto_version(p->ctx, max_ver);
    configure_groups(p->ctx, enable_pq);
    configure_ciphers(p->ctx);

    if (cert_path && cert_path[0] && key_path && key_path[0]) {
        if (SSL_CTX_use_certificate_chain_file(p->ctx, cert_path) != 1 ||
            SSL_CTX_use_PrivateKey_file(p->ctx, key_path, SSL_FILETYPE_PEM) != 1) {
            SSL_CTX_free(p->ctx);
            delete p;
            return nullptr;
        }
    }

    if (ca_path && ca_path[0]) {
        if (SSL_CTX_load_verify_locations(p->ctx, ca_path, nullptr) != 1) {
            SSL_CTX_free(p->ctx);
            delete p;
            return nullptr;
        }
        int mode = SSL_VERIFY_PEER;
        if (is_server && req_client_cert) {
            mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        }
        SSL_CTX_set_verify(p->ctx, mode, nullptr);
    } else if (is_server && req_client_cert) {
        SSL_CTX_set_verify(p->ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                           [](int, X509_STORE_CTX*) -> int { return 1; });
    } else {
        SSL_CTX_set_verify(p->ctx, SSL_VERIFY_NONE, nullptr);
    }

    if (alpn && alpn_len > 0 && alpn_len <= 1024) {
        if (is_server) {
            p->alpn_buf = static_cast<uint8_t*>(malloc(alpn_len + 2));
            p->alpn_buf[0] = static_cast<uint8_t>((alpn_len >> 8) & 0xFF);
            p->alpn_buf[1] = static_cast<uint8_t>(alpn_len & 0xFF);
            memcpy(p->alpn_buf + 2, alpn, alpn_len);
            SSL_CTX_set_alpn_select_cb(p->ctx, alpn_select_cb, p->alpn_buf);
        } else {
            SSL_CTX_set_alpn_protos(p->ctx, alpn, static_cast<unsigned>(alpn_len));
        }
    }

    if (use_ticket_cache && !is_server) {
        SSL_CTX_set_session_cache_mode(p->ctx, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_sess_set_new_cb(p->ctx, new_session_cb);
    }

    SSL_CTX_set_info_callback(p->ctx, info_cb);

    p->ssl = SSL_new(p->ctx);
    if (!p->ssl) {
        SSL_CTX_free(p->ctx);
        free(p->alpn_buf);
        delete p;
        return nullptr;
    }
    SSL_set_app_data(p->ssl, p);
    if (!is_server && sni && sni[0]) {
        SSL_set_tlsext_host_name(p->ssl, sni);
    }
    p->rbio = BIO_new(BIO_s_mem());
    p->wbio = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(p->rbio, -1);
    BIO_set_mem_eof_return(p->wbio, -1);
    SSL_set_bio(p->ssl, p->rbio, p->wbio);
    if (is_server) {
        SSL_set_accept_state(p->ssl);
    } else {
        SSL_set_connect_state(p->ssl);
    }
    return p;
}

void* bssl_peer_new_resuming(void* prev_client_v, const char* sni) {
    auto* prev = static_cast<BsslPeerImpl*>(prev_client_v);
    if (!prev || !prev->ctx || !prev->saved_session) return nullptr;
    auto* p = new BsslPeerImpl();
    p->is_server = 0;
    p->ctx = prev->ctx;
    p->owns_ctx = 0; // borrows prev->ctx
    p->ssl = SSL_new(p->ctx);
    if (!p->ssl) {
        delete p;
        return nullptr;
    }
    SSL_set_app_data(p->ssl, p);
    if (sni && sni[0]) {
        SSL_set_tlsext_host_name(p->ssl, sni);
    }
    SSL_set_session(p->ssl, prev->saved_session);
    p->rbio = BIO_new(BIO_s_mem());
    p->wbio = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(p->rbio, -1);
    BIO_set_mem_eof_return(p->wbio, -1);
    SSL_set_bio(p->ssl, p->rbio, p->wbio);
    SSL_set_connect_state(p->ssl);
    return p;
}

void* bssl_server_new_same_ctx(void* prev_server_v) {
    auto* prev = static_cast<BsslPeerImpl*>(prev_server_v);
    if (!prev || !prev->ctx) return nullptr;
    auto* p = new BsslPeerImpl();
    p->is_server = 1;
    p->ctx = prev->ctx;
    p->owns_ctx = 0;
    p->ssl = SSL_new(p->ctx);
    if (!p->ssl) {
        delete p;
        return nullptr;
    }
    SSL_set_app_data(p->ssl, p);
    p->rbio = BIO_new(BIO_s_mem());
    p->wbio = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(p->rbio, -1);
    BIO_set_mem_eof_return(p->wbio, -1);
    SSL_set_bio(p->ssl, p->rbio, p->wbio);
    SSL_set_accept_state(p->ssl);
    return p;
}

void bssl_peer_free(void* pv) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p) return;
    if (p->saved_session) SSL_SESSION_free(p->saved_session);
    if (p->ssl) SSL_free(p->ssl); // also frees rbio & wbio
    if (p->owns_ctx && p->ctx) SSL_CTX_free(p->ctx);
    free(p->alpn_buf);
    delete p;
}

int bssl_peer_feed(void* pv, const uint8_t* data, size_t len) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->rbio) return -1;
    if (len == 0) return 0;
    return BIO_write(p->rbio, data, static_cast<int>(len));
}

size_t bssl_peer_drain(void* pv, uint8_t* out, size_t max_len) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->wbio || max_len == 0) return 0;
    int pending = static_cast<int>(BIO_ctrl_pending(p->wbio));
    if (pending <= 0) return 0;
    int to_read = pending < static_cast<int>(max_len) ? pending : static_cast<int>(max_len);
    int n = BIO_read(p->wbio, out, to_read);
    return n > 0 ? static_cast<size_t>(n) : 0;
}

int bssl_peer_step_handshake(void* pv, uint32_t* out_err, int* out_alert) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (out_err) *out_err = 0;
    if (out_alert) *out_alert = -1;
    if (!p || !p->ssl) return -1;
    ERR_clear_error();
    int rc = SSL_do_handshake(p->ssl);
    if (rc == 1) return 1;
    int err = SSL_get_error(p->ssl, rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        return 0;
    }
    if (out_err) *out_err = ERR_get_error();
    if (out_alert) *out_alert = p->last_sent_alert;
    return -1;
}

int bssl_peer_write(void* pv, const uint8_t* data, size_t len) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->ssl) return -1;
    return SSL_write(p->ssl, data, static_cast<int>(len));
}

int bssl_peer_read(void* pv, uint8_t* out, size_t max_len) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->ssl) return -2;
    ERR_clear_error();
    int rc = SSL_read(p->ssl, out, static_cast<int>(max_len));
    if (rc > 0) return rc;
    int err = SSL_get_error(p->ssl, rc);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return -1;
    return -2;
}

int bssl_peer_key_update(void* pv, int request_peer_update) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->ssl) return 0;
    return SSL_key_update(p->ssl,
                          request_peer_update ? SSL_KEY_UPDATE_REQUESTED
                                              : SSL_KEY_UPDATE_NOT_REQUESTED);
}

int bssl_peer_shutdown(void* pv) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->ssl) return -1;
    return SSL_shutdown(p->ssl);
}

uint16_t bssl_peer_version(void* pv) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    return (p && p->ssl) ? SSL_version(p->ssl) : 0;
}

uint16_t bssl_peer_cipher(void* pv) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->ssl) return 0;
    const SSL_CIPHER* c = SSL_get_current_cipher(p->ssl);
    return c ? SSL_CIPHER_get_protocol_id(c) : 0;
}

uint16_t bssl_peer_group(void* pv) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    return (p && p->ssl) ? SSL_get_group_id(p->ssl) : 0;
}

int bssl_peer_session_reused(void* pv) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    return (p && p->ssl) ? (SSL_session_reused(p->ssl) ? 1 : 0) : 0;
}

int bssl_peer_has_saved_session(void* pv) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    return (p && p->saved_session != nullptr) ? 1 : 0;
}

int bssl_peer_has_cipher(void* pv) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->ssl) return 0;
    return (SSL_get_current_cipher(p->ssl) != nullptr ||
            SSL_get_pending_cipher(p->ssl) != nullptr) ? 1 : 0;
}

void bssl_err_string(uint32_t err, char* buf, size_t len) {
    if (!buf || len == 0) return;
    if (err == 0) {
        buf[0] = '\0';
        return;
    }
    ERR_error_string_n(err, buf, len);
}

int bssl_peer_export_keying_material(
    void* pv,
    const char* label, size_t label_len,
    const uint8_t* context, size_t context_len, int use_context,
    uint8_t* out, size_t out_len) {
    auto* p = static_cast<BsslPeerImpl*>(pv);
    if (!p || !p->ssl) return 0;
    return SSL_export_keying_material(
        p->ssl, out, out_len, label, label_len, context, context_len, use_context);
}

// Fast cached single-shot server ClientHello oracle for Mode 1.
// Returns: 1 = accepted (emitted SH or HRR), 0 = rejected, 2 = need more input.
int bssl_eval_server_ch(
    uint16_t min_ver, uint16_t max_ver,
    const char* cert_path, const char* key_path,
    int enable_pq,
    const uint8_t* data, size_t len,
    int* out_alert, uint16_t* out_ver, int* out_is_hrr) {
    if (out_alert) *out_alert = -1;
    if (out_ver) *out_ver = 0;
    if (out_is_hrr) *out_is_hrr = 0;

    SSL_CTX* ctx = get_cached_server_ctx(min_ver, max_ver, cert_path, key_path, enable_pq);
    if (!ctx) return 0;

    BsslPeerImpl tmp;
    tmp.ctx = ctx;
    tmp.owns_ctx = 0;
    tmp.is_server = 1;
    SSL_CTX_set_info_callback(ctx, info_cb);

    SSL* ssl = SSL_new(ctx);
    if (!ssl) return 0;
    SSL_set_app_data(ssl, &tmp);

    BIO* rbio = BIO_new(BIO_s_mem());
    BIO* wbio = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(rbio, -1);
    BIO_set_mem_eof_return(wbio, -1);
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);

    if (len > 0) {
        BIO_write(rbio, data, static_cast<int>(len));
    }

    ERR_clear_error();
    int rc = SSL_do_handshake(ssl);
    int status = 0;
    uint8_t wbuf[256];
    int pending = static_cast<int>(BIO_ctrl_pending(wbio));

    if (rc == 1) {
        status = 1;
    } else {
        int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            if (pending >= 6) {
                int n = BIO_read(wbio, wbuf, pending < 256 ? pending : 256);
                if (n >= 6 && wbuf[0] == 0x16 && wbuf[5] == 0x02) {
                    status = 1; // ServerHello or HRR emitted!
                    if (out_ver) *out_ver = SSL_version(ssl);
                    // Detect RFC 8446 HRR magic random (CF 21 AD 74 E5 9A 61 11 ...)
                    static const uint8_t kHRR[8] = {
                        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11
                    };
                    if (n >= 19 && memcmp(wbuf + 11, kHRR, 8) == 0) {
                        if (out_is_hrr) *out_is_hrr = 1;
                    }
                } else if (n >= 7 && wbuf[0] == 0x15) {
                    status = 0; // Alert record emitted
                    if (out_alert) *out_alert = wbuf[6];
                } else {
                    status = 2;
                }
            } else {
                status = 2; // Need more input
            }
        } else {
            status = 0; // Fatal rejection
            if (out_alert) {
                *out_alert = tmp.last_sent_alert;
                if (*out_alert < 0 && pending >= 7) {
                    int n = BIO_read(wbio, wbuf, 7);
                    if (n >= 7 && wbuf[0] == 0x15) *out_alert = wbuf[6];
                }
            }
        }
    }

    SSL_free(ssl);
    return status;
}

} // extern "C"
