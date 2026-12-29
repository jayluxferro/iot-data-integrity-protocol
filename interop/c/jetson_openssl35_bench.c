/*
 * Native OpenSSL 3.5+ EVP C microbenchmark for ARM Cortex-A57 (Jetson Nano B01).
 * Compiles statically against Alpine arm64 OpenSSL 3.5 libcrypto:
 *   gcc -O2 -march=armv8-a -static -o jetson-openssl35-bench jetson_openssl35_bench.c -lcrypto
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/opensslv.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static void print_stats(const char *label, uint64_t *ns, int n, int comma) {
    double sum = 0.0;
    for (int i = 0; i < n; i++) sum += (double)ns[i] / 1000.0;
    double mean = sum / (double)n;
    double var = 0.0;
    for (int i = 0; i < n; i++) {
        double d = (double)ns[i] / 1000.0 - mean;
        var += d * d;
    }
    double sd = (n > 1) ? sqrt(var / (double)(n - 1)) : 0.0;
    qsort(ns, (size_t)n, sizeof(uint64_t), cmp_u64);
    double p50 = (double)ns[n / 2] / 1000.0;
    double p95 = (double)ns[(int)((n - 1) * 0.95)] / 1000.0;
    printf("      \"%s\": {\"mean_us\": %.2f, \"stdev_us\": %.2f, \"p50_us\": %.2f, \"p95_us\": %.2f}%s\n",
           label, mean, sd, p50, p95, comma ? "," : "");
}

static void bench_alg(const char *name, const char *evp_name, int iters, int comma) {
    uint64_t *t_kg = (uint64_t *)calloc((size_t)iters, sizeof(uint64_t));
    uint64_t *t_sn = (uint64_t *)calloc((size_t)iters, sizeof(uint64_t));
    uint64_t *t_vf = (uint64_t *)calloc((size_t)iters, sizeof(uint64_t));

    EVP_PKEY *pkey = NULL;
    for (int i = 0; i < 10; i++) {
        EVP_PKEY *tmp = EVP_PKEY_Q_keygen(NULL, NULL, evp_name);
        EVP_PKEY_free(tmp);
    }
    for (int i = 0; i < iters; i++) {
        uint64_t t0 = now_ns();
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, evp_name);
        t_kg[i] = now_ns() - t0;
        if (i == iters - 1) {
            pkey = k;
        } else {
            EVP_PKEY_free(k);
        }
    }

    unsigned char msg[256];
    memset(msg, 0x42, sizeof(msg));
    unsigned char sig[8192];
    size_t siglen = sizeof(sig);

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    for (int i = 0; i < iters; i++) {
        msg[0] = (unsigned char)(i & 0xFF);
        msg[1] = (unsigned char)((i >> 8) & 0xFF);
        siglen = sizeof(sig);
        uint64_t t0 = now_ns();
        EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, pkey, NULL);
        EVP_DigestSign(mctx, sig, &siglen, msg, sizeof(msg));
        t_sn[i] = now_ns() - t0;
    }

    for (int i = 0; i < iters; i++) {
        uint64_t t0 = now_ns();
        EVP_DigestVerifyInit_ex(mctx, NULL, NULL, NULL, NULL, pkey, NULL);
        int ok = EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg));
        t_vf[i] = now_ns() - t0;
        if (ok != 1) {
            fprintf(stderr, "verify failed for %s\n", name);
            exit(1);
        }
    }

    printf("    {\n");
    printf("      \"algorithm\": \"%s\",\n", name);
    printf("      \"iterations\": %d,\n", iters);
    print_stats("keygen", t_kg, iters, 1);
    print_stats("sign", t_sn, iters, 1);
    print_stats("verify", t_vf, iters, 0);
    printf("    }%s\n", comma ? "," : "");

    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    free(t_kg);
    free(t_sn);
    free(t_vf);
}

int main(void) {
    const int iters = 200;
    printf("{\n");
    printf("  \"openssl_version\": \"%s\",\n", OpenSSL_version(OPENSSL_VERSION));
    printf("  \"primitives\": [\n");
    bench_alg("ed25519", "ED25519", iters, 1);
    bench_alg("ml-dsa-44", "ML-DSA-44", iters, 1);
    bench_alg("ml-dsa-65", "ML-DSA-65", iters, 1);
    bench_alg("ml-dsa-87", "ML-DSA-87", iters, 0);
    printf("  ]\n");
    printf("}\n");
    return 0;
}
