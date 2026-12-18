/*
 * Tongsuo (BabaSSL) counterpart of scripts/bench_gmssl_all.c: same operations,
 * same iteration counts, so the two `*_ns=` lines can be compared directly
 * with the `gm-zig` numbers in docs/performance.md.
 *
 * Build (paths are the ones of a local build of Tongsuo, e.g.
 * https://github.com/Tongsuo-Project/Tongsuo):
 *
 *   cc -O3 -I ~/work/Crypto/Tongsuo/include scripts/bench_tongsuo_all.c \
 *     -L ~/work/Crypto/Tongsuo -lcrypto -Wl,-rpath,$HOME/work/Crypto/Tongsuo \
 *     -o /tmp/bench_tongsuo_all
 *   /tmp/bench_tongsuo_all
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static uint64_t now_ns(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static uint8_t buf1m[1024 * 1024];
static uint8_t out1m[1024 * 1024];
volatile uint8_t sink;

static void bench_sm3(size_t len, int n, const char *name){
    uint8_t d[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    uint64_t t0 = now_ns();
    for (int i = 0; i < n; i++) {
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        EVP_DigestInit_ex(ctx, EVP_sm3(), NULL);
        EVP_DigestUpdate(ctx, buf1m, len);
        EVP_DigestFinal_ex(ctx, d, &dlen);
        EVP_MD_CTX_free(ctx);
        sink = d[0];
    }
    uint64_t t1 = now_ns();
    printf("%s_ns=%llu\n", name, (unsigned long long)((t1 - t0) / n));
}

static void bench_sm4_ecb(size_t len, int n, int dec, const char *name){
    uint8_t key[16] = {0}, iv[16] = {0};
    const EVP_CIPHER *cipher = EVP_sm4_ecb();
    uint64_t t0 = now_ns();
    for (int i = 0; i < n; i++) {
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int outl = 0, outl2 = 0;
        EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, dec ? 0 : 1);
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        EVP_CipherUpdate(ctx, out1m, &outl, buf1m, (int)len);
        EVP_CipherFinal_ex(ctx, out1m + outl, &outl2);
        EVP_CIPHER_CTX_free(ctx);
        sink = out1m[0];
    }
    uint64_t t1 = now_ns();
    printf("%s_ns=%llu\n", name, (unsigned long long)((t1 - t0) / n));
}

static void bench_sm4_gcm(size_t len, int n, const char *name){
    uint8_t key[16] = {0}, iv[12] = {0}, tag[16];
    const EVP_CIPHER *cipher = EVP_sm4_gcm();
    uint64_t t0 = now_ns();
    for (int i = 0; i < n; i++) {
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int outl = 0, outl2 = 0;
        EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv);
        EVP_EncryptUpdate(ctx, out1m, &outl, buf1m, (int)len);
        EVP_EncryptFinal_ex(ctx, out1m + outl, &outl2);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
        EVP_CIPHER_CTX_free(ctx);
        sink = out1m[0] ^ tag[0];
    }
    uint64_t t1 = now_ns();
    printf("%s_ns=%llu\n", name, (unsigned long long)((t1 - t0) / n));
}

/* SM2: keygen, sign, verify and encrypt through EVP_PKEY, 32-byte message. */
static void bench_sm2(void){
    const int n = 2000;
    uint8_t msg[32];
    for (int i = 0; i < 32; i++) msg[i] = (uint8_t)i;

    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_SM2, NULL);
    EVP_PKEY_keygen_init(kctx);
    uint64_t t0 = now_ns();
    for (int i = 0; i < n; i++) {
        if (EVP_PKEY_keygen(kctx, &pkey) <= 0) { printf("sm2: keygen failed\n"); return; }
        EVP_PKEY_free(pkey);
        pkey = NULL; /* keygen writes through the pointer, so clear it */
    }
    uint64_t t1 = now_ns();
    printf("sm2_keygen_ns=%llu\n", (unsigned long long)((t1 - t0) / n));
    EVP_PKEY_keygen(kctx, &pkey);
    EVP_PKEY_CTX_free(kctx);

    uint8_t sig[256];
    size_t siglen;
    t0 = now_ns();
    for (int i = 0; i < n; i++) {
        EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new(pkey, NULL);
        EVP_PKEY_sign_init(sctx);
        siglen = sizeof(sig);
        EVP_PKEY_sign(sctx, sig, &siglen, buf1m, sizeof(msg));
        EVP_PKEY_CTX_free(sctx);
        sink = sig[0];
    }
    t1 = now_ns();
    printf("sm2_sign_ns=%llu\n", (unsigned long long)((t1 - t0) / n));

    t0 = now_ns();
    for (int i = 0; i < n; i++) {
        EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new(pkey, NULL);
        EVP_PKEY_verify_init(vctx);
        sink = (uint8_t)EVP_PKEY_verify(vctx, sig, siglen, buf1m, sizeof(msg));
        EVP_PKEY_CTX_free(vctx);
    }
    t1 = now_ns();
    printf("sm2_verify_ns=%llu\n", (unsigned long long)((t1 - t0) / n));

    uint8_t ct[256];
    size_t ctlen;
    t0 = now_ns();
    for (int i = 0; i < n; i++) {
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new(pkey, NULL);
        EVP_PKEY_encrypt_init(ectx);
        ctlen = sizeof(ct);
        EVP_PKEY_encrypt(ectx, ct, &ctlen, buf1m, sizeof(msg));
        EVP_PKEY_CTX_free(ectx);
        sink = ct[0];
    }
    t1 = now_ns();
    printf("sm2_encrypt_32B_ns=%llu\n", (unsigned long long)((t1 - t0) / n));

    uint8_t pt[256];
    size_t ptlen;
    t0 = now_ns();
    for (int i = 0; i < n; i++) {
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(pkey, NULL);
        EVP_PKEY_decrypt_init(dctx);
        ptlen = sizeof(pt);
        EVP_PKEY_decrypt(dctx, pt, &ptlen, ct, ctlen);
        EVP_PKEY_CTX_free(dctx);
        sink = pt[0];
    }
    t1 = now_ns();
    printf("sm2_decrypt_32B_ns=%llu\n", (unsigned long long)((t1 - t0) / n));
    EVP_PKEY_free(pkey);
}

int main(void){
    for (size_t i = 0; i < sizeof(buf1m); i++) buf1m[i] = (uint8_t)i;
    printf("tongsuo=%s\n", OpenSSL_version(OPENSSL_VERSION));

    bench_sm3(64, 100000, "sm3_64B");
    bench_sm3(1024, 100000, "sm3_1K");
    bench_sm3(65536, 5000, "sm3_64K");
    bench_sm3(1024 * 1024, 300, "sm3_1M");
    bench_sm4_ecb(1024, 100000, 0, "sm4_ecb_e_1K");
    bench_sm4_ecb(65536, 5000, 0, "sm4_ecb_e_64K");
    bench_sm4_ecb(1024 * 1024, 300, 0, "sm4_ecb_e_1M");
    bench_sm4_gcm(1024, 100000, "sm4_gcm_1K");
    bench_sm4_gcm(65536, 5000, "sm4_gcm_64K");
    bench_sm2();
    return 0;
}
