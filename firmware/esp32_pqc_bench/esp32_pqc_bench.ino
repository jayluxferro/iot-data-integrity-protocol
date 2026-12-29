#include "bench_types.h"
#include <Arduino.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_random.h"
#include "esp_chip_info.h"
#include "esp_heap_caps.h"
#include "sodium/crypto_hash_sha256.h"
#include "sodium/crypto_auth_hmacsha256.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

extern "C" {
#include "api.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"
}

// RFC 1071 16-bit Internet checksum (Levis v2 39-byte binary header)
static uint16_t rfc1071_checksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        sum += ((uint32_t)data[i] << 8) | data[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += ((uint32_t)data[i] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFF);
}

static size_t levis_fragment_payload(const uint8_t *payload, size_t payload_len, size_t mtu) {
    const size_t hdr_len = 39;
    const size_t max_chunk = mtu - hdr_len;
    size_t total_frags = (payload_len + max_chunk - 1) / max_chunk;
    if (total_frags == 0) total_frags = 1;
    uint8_t frame[1200];
    uint8_t name_hash[28];
    memset(name_hash, 0xA5, sizeof(name_hash));
    for (size_t idx = 0; idx < total_frags; idx++) {
        size_t off = idx * max_chunk;
        size_t clen = (off + max_chunk <= payload_len) ? max_chunk : (payload_len - off);
        memcpy(frame, name_hash, 28);
        frame[28] = 3; // Response
        frame[29] = (idx >> 24) & 0xFF; frame[30] = (idx >> 16) & 0xFF;
        frame[31] = (idx >> 8) & 0xFF;  frame[32] = idx & 0xFF;
        frame[33] = (total_frags >> 24) & 0xFF; frame[34] = (total_frags >> 16) & 0xFF;
        frame[35] = (total_frags >> 8) & 0xFF;  frame[36] = total_frags & 0xFF;
        frame[37] = 0; frame[38] = 0;
        memcpy(frame + hdr_len, payload + off, clen);
        uint16_t csum = rfc1071_checksum(frame, hdr_len + clen);
        frame[37] = (csum >> 8) & 0xFF;
        frame[38] = csum & 0xFF;
    }
    return total_frags;
}

static void print_hex(const uint8_t *buf, size_t len) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        Serial.write(hex[buf[i] >> 4]);
        Serial.write(hex[buf[i] & 0x0F]);
    }
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static Stats calc_stats(uint64_t *vals, int n) {
    double sum = 0.0;
    for (int i = 0; i < n; i++) sum += (double)vals[i];
    double mean = sum / (double)n;
    double var = 0.0;
    for (int i = 0; i < n; i++) {
        double d = (double)vals[i] - mean;
        var += d * d;
    }
    double sd = (n > 1) ? sqrt(var / (double)(n - 1)) : 0.0;
    qsort(vals, n, sizeof(uint64_t), cmp_u64);
    Stats st;
    st.mean_us = mean;
    st.stdev_us = sd;
    st.min_us = (double)vals[0];
    st.max_us = (double)vals[n - 1];
    st.p50_us = (double)vals[n / 2];
    int idx95 = (int)((n - 1) * 0.95);
    st.p95_us = (double)vals[idx95];
    return st;
}

static void print_stats_json(const char *name, const Stats &s, bool comma) {
    Serial.printf("  \"%s\": {\"mean_us\": %.2f, \"stdev_us\": %.2f, \"p50_us\": %.2f, \"p95_us\": %.2f, \"min_us\": %.2f, \"max_us\": %.2f}%s\n",
        name, s.mean_us, s.stdev_us, s.p50_us, s.p95_us, s.min_us, s.max_us, comma ? "," : "");
}

static uint8_t g_mldsa_pk[pqcrystals_dilithium2_PUBLICKEYBYTES];
static uint8_t g_mldsa_sk[pqcrystals_dilithium2_SECRETKEYBYTES];
static uint8_t g_mldsa_sig[pqcrystals_dilithium2_BYTES];
static size_t  g_mldsa_siglen = 0;
static const uint8_t g_test_msg[] = "{\"device_id\":\"lopy4-esp32-01\",\"key_id\":\"lopy4-mldsa44-v1\",\"payload\":{\"humidity_pct_centi\":6120,\"temperature_c_centi\":2345},\"prev_record_hash\":null,\"record_hash\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"signature_alg\":\"ml-dsa-44\",\"timestamp\":\"2026-12-29T14:00:00Z\"}";

static volatile int g_sub_done = 0;
static volatile size_t g_sub_stack_used = 0;
static volatile int g_sub_rc = -1;

static void task_measure_mldsa_keygen(void *arg) {
    const size_t total_bytes = 73728; // 72 KiB
    g_sub_rc = pqcrystals_dilithium2_ref_keypair(g_mldsa_pk, g_mldsa_sk);
    UBaseType_t rem = uxTaskGetStackHighWaterMark(NULL);
    g_sub_stack_used = (total_bytes - rem);
    g_sub_done = 1;
    vTaskDelete(NULL);
}

static void task_measure_mldsa_sign(void *arg) {
    const size_t total_bytes = 73728; // 72 KiB
    g_sub_rc = pqcrystals_dilithium2_ref_signature(g_mldsa_sig, &g_mldsa_siglen, g_test_msg, sizeof(g_test_msg) - 1, NULL, 0, g_mldsa_sk);
    UBaseType_t rem = uxTaskGetStackHighWaterMark(NULL);
    g_sub_stack_used = (total_bytes - rem);
    g_sub_done = 1;
    vTaskDelete(NULL);
}

static void task_measure_mldsa_verify(void *arg) {
    const size_t total_bytes = 73728; // 72 KiB
    g_sub_rc = pqcrystals_dilithium2_ref_verify(g_mldsa_sig, g_mldsa_siglen, g_test_msg, sizeof(g_test_msg) - 1, NULL, 0, g_mldsa_pk);
    UBaseType_t rem = uxTaskGetStackHighWaterMark(NULL);
    g_sub_stack_used = (total_bytes - rem);
    g_sub_done = 1;
    vTaskDelete(NULL);
}

static size_t g_stack_kg = 0, g_stack_sn = 0, g_stack_vf = 0;
static int g_interop_self_verify = -1;

static size_t run_stack_probe(TaskFunction_t fn, const char *label) {
    g_sub_done = 0;
    g_sub_stack_used = 0;
    g_sub_rc = -1;
    BaseType_t ok = xTaskCreatePinnedToCore(fn, "stack_probe", 73728, NULL, 2, NULL, 1);
    if (ok != pdPASS) {
        Serial.printf("ERR: stack_probe %s alloc failed, free_heap=%u max_blk=%u\n",
            label, (unsigned)esp_get_free_heap_size(), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
        Serial.flush();
        return 0;
    }
    while (!g_sub_done) vTaskDelay(1);
    vTaskDelay(2); // allow idle task to reclaim deleted TCB/stack
    return g_sub_stack_used;
}

static void bench_task(void *arg) {
    size_t heap_start = esp_get_free_heap_size();
    size_t stack_kg = g_stack_kg;
    size_t stack_sn = g_stack_sn;
    size_t stack_vf = g_stack_vf;
    int interop_self_verify = g_interop_self_verify;
    Serial.println("ESP32_STAGE: mldsa44_bench"); Serial.flush();

    // 2. ML-DSA-44 timing (20 keygen, 30 sign, 30 verify)
    const int N_KG = 20, N_SV = 30;
    uint64_t times[100];
    uint8_t pk[pqcrystals_dilithium2_PUBLICKEYBYTES];
    uint8_t sk[pqcrystals_dilithium2_SECRETKEYBYTES];
    uint8_t sig[pqcrystals_dilithium2_BYTES];
    size_t siglen = 0;

    for (int i = 0; i < N_KG; i++) {
        int64_t t0 = esp_timer_get_time();
        pqcrystals_dilithium2_ref_keypair(pk, sk);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_mldsa_kg = calc_stats(times, N_KG);

    uint8_t msg[320];
    memcpy(msg, g_test_msg, sizeof(g_test_msg) - 1);
    size_t msglen = sizeof(g_test_msg) - 1;
    for (int i = 0; i < N_SV; i++) {
        msg[msglen - 5] = '0' + (i % 10);
        int64_t t0 = esp_timer_get_time();
        pqcrystals_dilithium2_ref_signature(sig, &siglen, msg, msglen, NULL, 0, sk);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_mldsa_sign = calc_stats(times, N_SV);

    int mldsa_ok_cnt = 0;
    for (int i = 0; i < N_SV; i++) {
        int64_t t0 = esp_timer_get_time();
        int ok = pqcrystals_dilithium2_ref_verify(sig, siglen, msg, msglen, NULL, 0, pk);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
        if (ok == 0) mldsa_ok_cnt++;
    }
    Stats st_mldsa_verify = calc_stats(times, N_SV);

    // 3. Ed25519 (Monocypher RFC 8032) timing (30 iters)
    uint8_t ed_seed[32], ed_sk[64], ed_pk[32], ed_sig[64];
    for (int i = 0; i < N_SV; i++) {
        esp_fill_random(ed_seed, 32);
        int64_t t0 = esp_timer_get_time();
        crypto_ed25519_key_pair(ed_sk, ed_pk, ed_seed);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_ed_kg = calc_stats(times, N_SV);

    for (int i = 0; i < N_SV; i++) {
        int64_t t0 = esp_timer_get_time();
        crypto_ed25519_sign(ed_sig, ed_sk, msg, msglen);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_ed_sign = calc_stats(times, N_SV);

    int ed_ok_cnt = 0;
    for (int i = 0; i < N_SV; i++) {
        int64_t t0 = esp_timer_get_time();
        int ok = crypto_ed25519_check(ed_sig, ed_pk, msg, msglen);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
        if (ok == 0) ed_ok_cnt++;
    }
    Stats st_ed_verify = calc_stats(times, N_SV);

    // 4. Hardware-accelerated SHA-256 & HMAC-SHA256 (100 iters)
    uint8_t digest[32];
    const uint8_t hkey[32] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32};
    for (int i = 0; i < 100; i++) {
        int64_t t0 = esp_timer_get_time();
        crypto_hash_sha256(digest, msg, msglen);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_sha256 = calc_stats(times, 100);

    for (int i = 0; i < 100; i++) {
        int64_t t0 = esp_timer_get_time();
        crypto_auth_hmacsha256(digest, msg, msglen, hkey);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_hmac = calc_stats(times, 100);

    // 5. N=50 SHA-256 + ML-DSA-44 K-amortization on-device (K=1, K=10, K=50)
    auto bench_chain = [&](int K, int reps) -> Stats {
        uint64_t ct[10];
        uint8_t rec_buf[360];
        uint8_t hprev[32] = {0};
        for (int r = 0; r < reps; r++) {
            int64_t t0 = esp_timer_get_time();
            for (int idx = 0; idx < 50; idx++) {
                int len = snprintf((char *)rec_buf, sizeof(rec_buf),
                    "{\"device_id\":\"lopy4-01\",\"payload\":{\"t\":%d},\"prev\":\"%02x%02x%02x%02x\",\"ts\":%d}",
                    2300 + idx, hprev[0], hprev[1], hprev[2], hprev[3], 1766131200 + idx * 5);
                crypto_hash_sha256(hprev, rec_buf, (size_t)len);
                if (((idx + 1) % K == 0) || idx == 49) {
                    pqcrystals_dilithium2_ref_signature(sig, &siglen, rec_buf, (size_t)len, NULL, 0, sk);
                }
            }
            ct[r] = (uint64_t)(esp_timer_get_time() - t0);
        }
        return calc_stats(ct, reps);
    };
    Stats st_chain_k1  = bench_chain(1, 3);
    Stats st_chain_k10 = bench_chain(10, 5);
    Stats st_chain_k50 = bench_chain(50, 5);

    // 6. Native C Levis v2 39-byte header + RFC 1071 fragmentation (50 iters)
    Serial.println("ESP32_STAGE: levis_frag"); Serial.flush();
    uint8_t *frag_buf = (uint8_t *)malloc(36000);
    memset(frag_buf, 0x42, 36000);
    for (int i = 0; i < 50; i++) {
        int64_t t0 = esp_timer_get_time();
        levis_fragment_payload(frag_buf, 3541, 1200);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_frag_cp1200 = calc_stats(times, 50);

    for (int i = 0; i < 50; i++) {
        int64_t t0 = esp_timer_get_time();
        levis_fragment_payload(frag_buf, 3541, 128);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_frag_cp128 = calc_stats(times, 50);

    for (int i = 0; i < 50; i++) {
        int64_t t0 = esp_timer_get_time();
        levis_fragment_payload(frag_buf, 35621, 1200);
        times[i] = (uint64_t)(esp_timer_get_time() - t0);
    }
    Stats st_frag_k10 = calc_stats(times, 50);
    free(frag_buf);

    size_t heap_min = esp_get_minimum_free_heap_size();
    esp_chip_info_t ci;
    esp_chip_info(&ci);

    Serial.println("ESP32_PQC_JSON_START");
    Serial.println("{");
    Serial.printf("  \"cpu_mhz\": %u,\n", (unsigned)getCpuFrequencyMhz());
    Serial.printf("  \"cores\": %u,\n", (unsigned)ci.cores);
    Serial.printf("  \"chip_revision\": %u,\n", (unsigned)ci.revision);
    Serial.printf("  \"heap_start_bytes\": %u,\n", (unsigned)heap_start);
    Serial.printf("  \"heap_min_free_bytes\": %u,\n", (unsigned)heap_min);
    Serial.printf("  \"mldsa44_peak_stack_keygen_bytes\": %u,\n", (unsigned)stack_kg);
    Serial.printf("  \"mldsa44_peak_stack_sign_bytes\": %u,\n", (unsigned)stack_sn);
    Serial.printf("  \"mldsa44_peak_stack_verify_bytes\": %u,\n", (unsigned)stack_vf);
    Serial.printf("  \"mldsa44_verify_ok\": %d,\n", mldsa_ok_cnt);
    Serial.printf("  \"ed25519_verify_ok\": %d,\n", ed_ok_cnt);
    Serial.printf("  \"interop_self_verify_rc\": %d,\n", interop_self_verify);
    print_stats_json("mldsa44_keygen", st_mldsa_kg, true);
    print_stats_json("mldsa44_sign", st_mldsa_sign, true);
    print_stats_json("mldsa44_verify", st_mldsa_verify, true);
    print_stats_json("ed25519_keygen", st_ed_kg, true);
    print_stats_json("ed25519_sign", st_ed_sign, true);
    print_stats_json("ed25519_verify", st_ed_verify, true);
    print_stats_json("sha256_hw_record", st_sha256, true);
    print_stats_json("hmac_sha256_record", st_hmac, true);
    print_stats_json("chain_n50_mldsa44_k1", st_chain_k1, true);
    print_stats_json("chain_n50_mldsa44_k10", st_chain_k10, true);
    print_stats_json("chain_n50_mldsa44_k50", st_chain_k50, true);
    print_stats_json("levis_frag_cp_3541B_mtu1200", st_frag_cp1200, true);
    print_stats_json("levis_frag_cp_3541B_mtu128", st_frag_cp128, true);
    print_stats_json("levis_frag_k10_35621B_mtu1200", st_frag_k10, true);
    Serial.print("  \"interop_mldsa44_pk_hex\": \""); print_hex(g_mldsa_pk, sizeof(g_mldsa_pk)); Serial.println("\",");
    Serial.print("  \"interop_mldsa44_sig_hex\": \""); print_hex(g_mldsa_sig, g_mldsa_siglen); Serial.println("\",");
    Serial.print("  \"interop_msg_hex\": \""); print_hex(g_test_msg, sizeof(g_test_msg) - 1); Serial.println("\"");
    Serial.println("}");
    Serial.println("ESP32_PQC_JSON_END");
    vTaskDelete(NULL);
}

void setup() {
    Serial.begin(115200);
    delay(400);
    Serial.println("\nESP32_PQC_BOOT_OK");
    Serial.printf("ESP32_HEAP: free=%u max_blk=%u\n",
        (unsigned)esp_get_free_heap_size(), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
    Serial.flush();

    // Run isolated 72 KiB stack probes sequentially from setup() (8 KiB stack), freeing each before next.
    g_stack_kg = run_stack_probe(task_measure_mldsa_keygen, "keygen");
    g_stack_sn = run_stack_probe(task_measure_mldsa_sign, "sign");
    g_stack_vf = run_stack_probe(task_measure_mldsa_verify, "verify");
    g_interop_self_verify = g_sub_rc;
    Serial.printf("ESP32_STAGE: stacks kg=%u sn=%u vf=%u rc=%d\n",
        (unsigned)g_stack_kg, (unsigned)g_stack_sn, (unsigned)g_stack_vf, g_interop_self_verify);
    Serial.flush();

    BaseType_t ok = xTaskCreatePinnedToCore(bench_task, "pqc_bench", 73728, NULL, 1, NULL, 1);
    if (ok != pdPASS) {
        Serial.printf("ERR: xTaskCreate bench_task failed free_heap=%u max_blk=%u\n",
            (unsigned)esp_get_free_heap_size(), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
    }
}

void loop() {
    delay(1000);
}
