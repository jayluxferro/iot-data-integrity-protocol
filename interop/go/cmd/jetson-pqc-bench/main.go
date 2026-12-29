package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	levis "github.com/jayluxferro/levis/v2"
)

const (
	hybridDomainPrefix = "iot-integrity-hybrid-v2|ed25519+ml-dsa-44|"
	defaultMTU         = 1200
)

var (
	spkiPrefixEd25519 = mustHex("302a300506032b6570032100")
	spkiPrefixMLDSA44 = mustHex("30820532300b06096086480165030403110382052100")
	spkiPrefixMLDSA65 = mustHex("308207b2300b0609608648016503040312038207a100")
	spkiPrefixMLDSA87 = mustHex("30820a32300b060960864801650304031303820a2100")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func encodeSPKI(prefix, raw []byte) string {
	out := make([]byte, len(prefix)+len(raw))
	copy(out, prefix)
	copy(out[len(prefix):], raw)
	return base64.StdEncoding.EncodeToString(out)
}

func canonicalJSON(v any) []byte {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var buf bytes.Buffer
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			buf.Write(canonicalJSON(x[k]))
		}
		buf.WriteByte('}')
		return buf.Bytes()
	case []any:
		var buf bytes.Buffer
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.Write(canonicalJSON(elem))
		}
		buf.WriteByte(']')
		return buf.Bytes()
	default:
		if num, ok := x.(json.Number); ok {
			return []byte(num.String())
		}
		b, _ := json.Marshal(x)
		return b
	}
}

func decodeJSONPreserveNumbers(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func hybridSigningInput(canonicalPub string, msg []byte) []byte {
	pkH := sha256.Sum256([]byte(canonicalPub))
	mH := sha256.Sum256(msg)
	out := make([]byte, 0, len(hybridDomainPrefix)+64)
	out = append(out, []byte(hybridDomainPrefix)...)
	out = append(out, pkH[:]...)
	out = append(out, mH[:]...)
	return out
}

type keyBundle struct {
	alg          string
	hmacSecret   []byte
	edPub        ed25519.PublicKey
	edPriv       ed25519.PrivateKey
	ml44Pub      *mldsa44.PublicKey
	ml44Priv     *mldsa44.PrivateKey
	ml65Pub      *mldsa65.PublicKey
	ml65Priv     *mldsa65.PrivateKey
	ml87Pub      *mldsa87.PublicKey
	ml87Priv     *mldsa87.PrivateKey
	hybridPubStr string
}

func genKeyBundle(alg string) (*keyBundle, error) {
	kb := &keyBundle{alg: alg}
	switch alg {
	case "hmac-sha256":
		kb.hmacSecret = make([]byte, 32)
		_, err := rand.Read(kb.hmacSecret)
		return kb, err
	case "ed25519":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		kb.edPub, kb.edPriv = pub, priv
		return kb, err
	case "ml-dsa-44":
		pub, priv, err := mldsa44.GenerateKey(rand.Reader)
		kb.ml44Pub, kb.ml44Priv = pub, priv
		return kb, err
	case "ml-dsa-65":
		pub, priv, err := mldsa65.GenerateKey(rand.Reader)
		kb.ml65Pub, kb.ml65Priv = pub, priv
		return kb, err
	case "ml-dsa-87":
		pub, priv, err := mldsa87.GenerateKey(rand.Reader)
		kb.ml87Pub, kb.ml87Priv = pub, priv
		return kb, err
	case "ed25519+ml-dsa-44":
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		pqPub, pqPriv, err := mldsa44.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		pqRaw, _ := pqPub.MarshalBinary()
		kb.edPub, kb.edPriv = edPub, edPriv
		kb.ml44Pub, kb.ml44Priv = pqPub, pqPriv
		kb.hybridPubStr = string(canonicalJSON(map[string]any{
			"ed25519":   encodeSPKI(spkiPrefixEd25519, edPub),
			"ml-dsa-44": encodeSPKI(spkiPrefixMLDSA44, pqRaw),
		}))
		return kb, nil
	default:
		return nil, fmt.Errorf("unsupported alg: %s", alg)
	}
}

func (kb *keyBundle) sign(msg []byte) (string, error) {
	switch kb.alg {
	case "hmac-sha256":
		mac := hmac.New(sha256.New, kb.hmacSecret)
		mac.Write(msg)
		return hex.EncodeToString(mac.Sum(nil)), nil
	case "ed25519":
		sig := ed25519.Sign(kb.edPriv, msg)
		return base64.StdEncoding.EncodeToString(sig), nil
	case "ml-dsa-44":
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(kb.ml44Priv, msg, nil, true, sig); err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(sig), nil
	case "ml-dsa-65":
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(kb.ml65Priv, msg, nil, true, sig); err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(sig), nil
	case "ml-dsa-87":
		sig := make([]byte, mldsa87.SignatureSize)
		if err := mldsa87.SignTo(kb.ml87Priv, msg, nil, true, sig); err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(sig), nil
	case "ed25519+ml-dsa-44":
		comb := hybridSigningInput(kb.hybridPubStr, msg)
		edSig := ed25519.Sign(kb.edPriv, comb)
		pqSig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(kb.ml44Priv, comb, nil, true, pqSig); err != nil {
			return "", err
		}
		return string(canonicalJSON(map[string]any{
			"ed25519":   base64.StdEncoding.EncodeToString(edSig),
			"ml-dsa-44": base64.StdEncoding.EncodeToString(pqSig),
		})), nil
	default:
		return "", fmt.Errorf("unsupported alg: %s", kb.alg)
	}
}

func (kb *keyBundle) verify(msg []byte, sigStr string) bool {
	switch kb.alg {
	case "hmac-sha256":
		mac := hmac.New(sha256.New, kb.hmacSecret)
		mac.Write(msg)
		return hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(sigStr))
	case "ed25519":
		sig, err := base64.StdEncoding.DecodeString(sigStr)
		return err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(kb.edPub, msg, sig)
	case "ml-dsa-44":
		sig, err := base64.StdEncoding.DecodeString(sigStr)
		return err == nil && len(sig) == mldsa44.SignatureSize && mldsa44.Verify(kb.ml44Pub, msg, nil, sig)
	case "ml-dsa-65":
		sig, err := base64.StdEncoding.DecodeString(sigStr)
		return err == nil && len(sig) == mldsa65.SignatureSize && mldsa65.Verify(kb.ml65Pub, msg, nil, sig)
	case "ml-dsa-87":
		sig, err := base64.StdEncoding.DecodeString(sigStr)
		return err == nil && len(sig) == mldsa87.SignatureSize && mldsa87.Verify(kb.ml87Pub, msg, nil, sig)
	case "ed25519+ml-dsa-44":
		var obj map[string]string
		if err := json.Unmarshal([]byte(sigStr), &obj); err != nil {
			return false
		}
		comb := hybridSigningInput(kb.hybridPubStr, msg)
		edSig, e1 := base64.StdEncoding.DecodeString(obj["ed25519"])
		pqSig, e2 := base64.StdEncoding.DecodeString(obj["ml-dsa-44"])
		if e1 != nil || e2 != nil {
			return false
		}
		return ed25519.Verify(kb.edPub, comb, edSig) && mldsa44.Verify(kb.ml44Pub, comb, nil, pqSig)
	default:
		return false
	}
}

func (kb *keyBundle) publicKeyString() string {
	switch kb.alg {
	case "ed25519":
		return encodeSPKI(spkiPrefixEd25519, kb.edPub)
	case "ml-dsa-44":
		raw, _ := kb.ml44Pub.MarshalBinary()
		return encodeSPKI(spkiPrefixMLDSA44, raw)
	case "ml-dsa-65":
		raw, _ := kb.ml65Pub.MarshalBinary()
		return encodeSPKI(spkiPrefixMLDSA65, raw)
	case "ml-dsa-87":
		raw, _ := kb.ml87Pub.MarshalBinary()
		return encodeSPKI(spkiPrefixMLDSA87, raw)
	case "ed25519+ml-dsa-44":
		return kb.hybridPubStr
	default:
		return ""
	}
}

func verifyBySPKI(alg, pubStr string, msg []byte, sigStr string) bool {
	if alg == "ed25519+ml-dsa-44" {
		var pubObj, sigObj map[string]string
		if json.Unmarshal([]byte(pubStr), &pubObj) != nil || json.Unmarshal([]byte(sigStr), &sigObj) != nil {
			return false
		}
		comb := hybridSigningInput(pubStr, msg)
		return verifyBySPKI("ed25519", pubObj["ed25519"], comb, sigObj["ed25519"]) &&
			verifyBySPKI("ml-dsa-44", pubObj["ml-dsa-44"], comb, sigObj["ml-dsa-44"])
	}
	der, err := base64.StdEncoding.DecodeString(pubStr)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigStr)
	if err != nil {
		return false
	}
	switch alg {
	case "ed25519":
		if len(der) != len(spkiPrefixEd25519)+ed25519.PublicKeySize || !bytes.HasPrefix(der, spkiPrefixEd25519) {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(der[len(spkiPrefixEd25519):]), msg, sig)
	case "ml-dsa-44":
		if len(der) != len(spkiPrefixMLDSA44)+mldsa44.PublicKeySize || !bytes.HasPrefix(der, spkiPrefixMLDSA44) {
			return false
		}
		var pk mldsa44.PublicKey
		if pk.UnmarshalBinary(der[len(spkiPrefixMLDSA44):]) != nil {
			return false
		}
		return mldsa44.Verify(&pk, msg, nil, sig)
	default:
		return false
	}
}

func buildCheckpointedChain(deviceID, keyID string, n, k int, kb *keyBundle) []any {
	recs := make([]any, 0, n)
	var prevHash any = nil
	for i := 0; i < n; i++ {
		ts := fmt.Sprintf("2026-12-19T08:%02d:%02dZ", (i*5)/60, (i*5)%60)
		payload := map[string]any{
			"seq":           i + 1,
			"temperature_c": json.Number(fmt.Sprintf("%.2f", 22.5+float64(i%10)*0.15)),
			"humidity_pct":  48 + (i % 6),
			"battery_mv":    3720 - i,
		}
		core := map[string]any{
			"device_id":        deviceID,
			"payload":          payload,
			"prev_record_hash": prevHash,
			"timestamp":        ts,
		}
		recHash := sha256Hex(canonicalJSON(core))
		isCheckpoint := ((i + 1) % k == 0) || (i == n-1)
		var sig any = nil
		rec := map[string]any{
			"device_id":        deviceID,
			"key_id":           keyID,
			"payload":          payload,
			"prev_record_hash": prevHash,
			"record_hash":      recHash,
			"signature":        sig,
			"timestamp":        ts,
		}
		if isCheckpoint {
			rec["signature_alg"] = kb.alg
			sf := map[string]any{
				"device_id":        deviceID,
				"key_id":           keyID,
				"payload":          payload,
				"prev_record_hash": prevHash,
				"record_hash":      recHash,
				"signature_alg":    kb.alg,
				"timestamp":        ts,
			}
			s, err := kb.sign(canonicalJSON(sf))
			if err != nil {
				panic(err)
			}
			rec["signature"] = s
		}
		recs = append(recs, rec)
		prevHash = recHash
	}
	return recs
}

func verifyChainRecords(recs []any, alg, pubStr string, k int, kb *keyBundle) error {
	if len(recs) == 0 {
		return fmt.Errorf("empty chain")
	}
	var prevHash any = nil
	unsignedRun := 0
	for i, ra := range recs {
		r := ra.(map[string]any)
		core := map[string]any{
			"device_id":        r["device_id"],
			"payload":          r["payload"],
			"prev_record_hash": r["prev_record_hash"],
			"timestamp":        r["timestamp"],
		}
		if r["record_hash"].(string) != sha256Hex(canonicalJSON(core)) {
			return fmt.Errorf("hash mismatch at %d", i)
		}
		if r["prev_record_hash"] != prevHash {
			return fmt.Errorf("linkage mismatch at %d", i)
		}
		if r["signature"] != nil {
			unsignedRun = 0
			sf := map[string]any{
				"device_id":        r["device_id"],
				"key_id":           r["key_id"],
				"payload":          r["payload"],
				"prev_record_hash": r["prev_record_hash"],
				"record_hash":      r["record_hash"],
				"signature_alg":    r["signature_alg"],
				"timestamp":        r["timestamp"],
			}
			sfBytes := canonicalJSON(sf)
			sigStr := r["signature"].(string)
			ok := false
			if kb != nil {
				ok = kb.verify(sfBytes, sigStr)
			} else {
				ok = verifyBySPKI(alg, pubStr, sfBytes, sigStr)
			}
			if !ok {
				return fmt.Errorf("signature verify failed at %d", i)
			}
		} else {
			unsignedRun++
			if unsignedRun >= k || i == len(recs)-1 {
				return fmt.Errorf("checkpoint gap/tail violation at %d", i)
			}
		}
		prevHash = r["record_hash"]
	}
	return nil
}

func statsUS(vals []float64) map[string]float64 {
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	sum := 0.0
	for _, v := range cp {
		sum += v
	}
	mean := sum / float64(len(cp))
	varSq := 0.0
	for _, v := range cp {
		d := v - mean
		varSq += d * d
	}
	stdev := 0.0
	if len(cp) > 1 {
		stdev = math.Sqrt(varSq / float64(len(cp)-1))
	}
	p50 := cp[len(cp)/2]
	p95Idx := int(float64(len(cp)) * 0.95)
	if p95Idx >= len(cp) {
		p95Idx = len(cp) - 1
	}
	p95 := cp[p95Idx]
	ops := 0.0
	if mean > 0 {
		ops = 1_000_000.0 / mean
	}
	return map[string]float64{
		"mean_us":     math.Round(mean*100) / 100,
		"stdev_us":    math.Round(stdev*100) / 100,
		"p50_us":      math.Round(p50*100) / 100,
		"p95_us":      math.Round(p95*100) / 100,
		"ops_per_sec": math.Round(ops*10) / 10,
	}
}

func statsMS(vals []float64) map[string]float64 {
	if len(vals) == 0 {
		return map[string]float64{"mean_ms": 0, "stdev_ms": 0, "p50_ms": 0, "p95_ms": 0}
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	sum := 0.0
	for _, v := range cp {
		sum += v
	}
	mean := sum / float64(len(cp))
	varSq := 0.0
	for _, v := range cp {
		d := v - mean
		varSq += d * d
	}
	stdev := 0.0
	if len(cp) > 1 {
		stdev = math.Sqrt(varSq / float64(len(cp)-1))
	}
	p50 := cp[len(cp)/2]
	p95Idx := int(float64(len(cp)) * 0.95)
	if p95Idx >= len(cp) {
		p95Idx = len(cp) - 1
	}
	return map[string]float64{
		"mean_ms":  math.Round(mean*1000) / 1000,
		"stdev_ms": math.Round(stdev*1000) / 1000,
		"p50_ms":   math.Round(p50*1000) / 1000,
		"p95_ms":   math.Round(cp[p95Idx]*1000) / 1000,
	}
}

func readVmHWMKiB() int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

func runMicrobench(iters int, chainReps int) {
	algs := []string{"hmac-sha256", "ed25519", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "ed25519+ml-dsa-44"}
	primRows := make([]map[string]any, 0, len(algs))
	msgs := make([][]byte, iters)
	for i := 0; i < iters; i++ {
		msgs[i] = []byte(fmt.Sprintf(`{"device_id":"jetson-01","key_id":"k1","payload":{"seq":%d,"temperature_c":23.4},"prev_record_hash":null,"record_hash":"%s","signature_alg":"ml-dsa-44","timestamp":"2026-12-19T08:00:00Z"}`, i, strings.Repeat("a", 64)))
	}

	for _, alg := range algs {
		// Warmup keygen (eliminates one-time Go runtime / curve table initialization outlier)
		var kb *keyBundle
		for w := 0; w < 10; w++ {
			var err error
			kb, err = genKeyBundle(alg)
			if err != nil {
				panic(err)
			}
		}
		kgIters := 50
		kgVals := make([]float64, 0, kgIters)
		for i := 0; i < kgIters; i++ {
			t0 := time.Now()
			var err error
			kb, err = genKeyBundle(alg)
			if err != nil {
				panic(err)
			}
			kgVals = append(kgVals, float64(time.Since(t0).Nanoseconds())/1000.0)
		}
		// Warmup sign/verify
		sig0, _ := kb.sign(msgs[0])
		if !kb.verify(msgs[0], sig0) {
			panic("verify warmup failed: " + alg)
		}
		var mBefore, mAfter runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&mBefore)

		signVals := make([]float64, 0, iters)
		sigs := make([]string, iters)
		for i := 0; i < iters; i++ {
			t0 := time.Now()
			s, _ := kb.sign(msgs[i])
			signVals = append(signVals, float64(time.Since(t0).Nanoseconds())/1000.0)
			sigs[i] = s
		}
		runtime.ReadMemStats(&mAfter)
		signAllocBytesPerOp := int64(mAfter.TotalAlloc-mBefore.TotalAlloc) / int64(iters)

		verVals := make([]float64, 0, iters)
		for i := 0; i < iters; i++ {
			t0 := time.Now()
			ok := kb.verify(msgs[i], sigs[i])
			verVals = append(verVals, float64(time.Since(t0).Nanoseconds())/1000.0)
			if !ok {
				panic("verify failed")
			}
		}

		primRows = append(primRows, map[string]any{
			"algorithm":               alg,
			"iterations":              iters,
			"keygen_iterations":       kgIters,
			"keygen":                  statsUS(kgVals),
			"sign":                    statsUS(signVals),
			"verify":                  statsUS(verVals),
			"sign_alloc_bytes_per_op": signAllocBytesPerOp,
		})
	}

	// Amortized N=50 chain build & verify natively on Cortex-A57
	chainRows := make([]map[string]any, 0)
	for _, alg := range []string{"ed25519", "ml-dsa-44", "ed25519+ml-dsa-44"} {
		kb, _ := genKeyBundle(alg)
		for _, k := range []int{1, 5, 10, 25, 50} {
			buildMS := make([]float64, 0, chainReps)
			verMS := make([]float64, 0, chainReps)
			var recs []any
			for r := 0; r < chainReps; r++ {
				t0 := time.Now()
				recs = buildCheckpointedChain("jetson-01", "k1", 50, k, kb)
				buildMS = append(buildMS, float64(time.Since(t0).Nanoseconds())/1e6)

				t1 := time.Now()
				if err := verifyChainRecords(recs, alg, "", k, kb); err != nil {
					panic(err)
				}
				verMS = append(verMS, float64(time.Since(t1).Nanoseconds())/1e6)
			}
			chainRows = append(chainRows, map[string]any{
				"algorithm":             alg,
				"chain_length":          50,
				"checkpoint_interval_k": k,
				"repetitions":           chainReps,
				"build_ms":              statsMS(buildMS),
				"verify_ms":             statsMS(verMS),
			})
		}
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	out := map[string]any{
		"go_version":      runtime.Version(),
		"goarch":          runtime.GOARCH,
		"num_cpu":         runtime.NumCPU(),
		"vm_hwm_kib":      readVmHWMKiB(),
		"heap_alloc_kib":  ms.HeapAlloc / 1024,
		"primitives":      primRows,
		"chain_n50_sweep": chainRows,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

// --- TCP Framing ---
func writeBatch(w io.Writer, frames [][]byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frames)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	for _, f := range frames {
		binary.BigEndian.PutUint32(hdr[:], uint32(len(f)))
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := w.Write(f); err != nil {
			return err
		}
	}
	return nil
}

func readBatch(r io.Reader) ([][]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	cnt := binary.BigEndian.Uint32(hdr[:])
	if cnt > 512 {
		return nil, fmt.Errorf("too many frames: %d", cnt)
	}
	frames := make([][]byte, 0, cnt)
	for i := uint32(0); i < cnt; i++ {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		ln := binary.BigEndian.Uint32(hdr[:])
		if ln > 16384 {
			return nil, fmt.Errorf("frame too big: %d", ln)
		}
		buf := make([]byte, ln)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		frames = append(frames, buf)
	}
	return frames, nil
}

type tcpConfig struct {
	id   string
	alg  string
	k    int
	aead bool
}

var tcpConfigs = []tcpConfig{
	{"ed25519_k10_plain", "ed25519", 10, false},
	{"ed25519_k10_aead", "ed25519", 10, true},
	{"mldsa44_k1_plain", "ml-dsa-44", 1, false},
	{"mldsa44_k10_plain", "ml-dsa-44", 10, false},
	{"mldsa44_k10_aead", "ml-dsa-44", 10, true},
	{"hybrid_k10_plain", "ed25519+ml-dsa-44", 10, false},
	{"hybrid_k10_aead", "ed25519+ml-dsa-44", 10, true},
}

const tcpSecret = "jetson-vm-levis-aead-2026"
const tcpChannelID = "jetson-pqc-v2"

func runTCPServer(addr string) {
	type entry struct {
		cfg    tcpConfig
		pubStr string
		recs   []any
	}
	store := make(map[[28]byte]*entry)
	metaMap := make(map[string]string)

	for _, cfg := range tcpConfigs {
		kb, err := genKeyBundle(cfg.alg)
		if err != nil {
			panic(err)
		}
		recs := buildCheckpointedChain("jetson-01", "jetson-"+cfg.id, 20, cfg.k, kb)
		name := fmt.Sprintf("iot/integrity/jetson-01/chain/%s", cfg.id)
		h := levis.ContentHash(name)
		store[h] = &entry{cfg: cfg, pubStr: kb.publicKeyString(), recs: recs}
		metaMap[cfg.id] = kb.publicKeyString()
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(os.Stderr, "TCP_SERVER_READY %s\n", addr)

	metaHash := levis.ContentHash("iot/integrity/jetson-01/meta")

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		go func(c net.Conn) {
			defer c.Close()
			frames, err := readBatch(c)
			if err != nil || len(frames) == 0 {
				return
			}
			// Detect AEAD vs plain by 5-byte AEAD version + channel-hash prefix
			var reqPkt *levis.LevisPacket
			var aeadCh *levis.BinarySecureChannel
			chHashFull := levis.Blake2b224([]byte(tcpChannelID))
			if len(frames[0]) >= levis.AEADOverheadBytes+levis.FixedHeaderSize &&
				frames[0][0] == levis.AEADVersion &&
				bytes.Equal(frames[0][1:5], chHashFull[:4]) {
				aeadCh, err = levis.NewBinarySecureChannel([]byte(tcpSecret), tcpChannelID, nil)
				if err != nil {
					return
				}
				reqPkt, err = aeadCh.Decode(frames[0])
				if err != nil {
					return
				}
			} else {
				reqPkt, err = levis.ParsePacket(frames[0])
				if err != nil {
					return
				}
			}

			if reqPkt.NdnPayloadHash == metaHash {
				mb, _ := json.Marshal(metaMap)
				resp := levis.BuildResponse("iot/integrity/jetson-01/meta", reqPkt.SeqNum, string(mb), "meta")
				raw, _ := resp.MarshalBinary()
				_ = writeBatch(c, [][]byte{raw})
				return
			}

			ent, ok := store[reqPkt.NdnPayloadHash]
			if !ok {
				return
			}
			env := map[string]any{
				"kind":                "telemetry_chain",
				"device_id":           "jetson-01",
				"batch_id":            ent.cfg.id,
				"checkpoint_interval": ent.cfg.k,
				"signature_alg":       ent.cfg.alg,
				"records":             ent.recs,
			}
			name := fmt.Sprintf("iot/integrity/jetson-01/chain/%s", ent.cfg.id)
			respPkt := levis.BuildResponse(name, reqPkt.SeqNum, string(canonicalJSON(env)), "flow-"+ent.cfg.id)
			effMTU := defaultMTU
			if aeadCh != nil {
				effMTU = defaultMTU - levis.AEADOverheadBytes
			}
			frags, err := levis.FragmentPacket(respPkt, effMTU)
			if err != nil {
				return
			}
			outFrames := frags
			if aeadCh != nil {
				outFrames = make([][]byte, 0, len(frags))
				for _, f := range frags {
					fp, err := levis.ParsePacket(f)
					if err != nil {
						return
					}
					wf, err := aeadCh.Encode(fp)
					if err != nil {
						return
					}
					outFrames = append(outFrames, wf)
				}
			}
			if err := writeBatch(c, outFrames); err != nil {
				return
			}
			// Wait for ACK
			_, _ = readBatch(c)
		}(conn)
	}
}

func fetchTCPMeta(addr string) map[string]string {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		panic(err)
	}
	defer c.Close()
	req := levis.BuildRequest("iot/integrity/jetson-01/meta", 0, "iot/integrity/jetson-01/meta", "meta")
	raw, _ := req.MarshalBinary()
	if err := writeBatch(c, [][]byte{raw}); err != nil {
		panic(err)
	}
	frames, err := readBatch(c)
	if err != nil {
		panic(err)
	}
	pkt, err := levis.ParsePacket(frames[0])
	if err != nil {
		panic(err)
	}
	var outer map[string]string
	_ = json.Unmarshal(pkt.OptionalData, &outer)
	var meta map[string]string
	_ = json.Unmarshal([]byte(outer["data"]), &meta)
	return meta
}

func runTCPClient(addr string, iters int, warmup int) {
	meta := fetchTCPMeta(addr)
	rtts := make(map[string][]float64)
	vers := make(map[string][]float64)
	fragsMap := make(map[string]int)
	wireMap := make(map[string]int)
	maxFrameMap := make(map[string]int)

	execOne := func(cfg tcpConfig, seq uint32) (float64, float64, int, int, int) {
		name := fmt.Sprintf("iot/integrity/jetson-01/chain/%s", cfg.id)
		var aeadCh *levis.BinarySecureChannel
		if cfg.aead {
			aeadCh, _ = levis.NewBinarySecureChannel([]byte(tcpSecret), tcpChannelID, nil)
		}
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			panic(err)
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		req := levis.BuildRequest(name, seq, name, "flow-"+cfg.id)
		var reqWire []byte
		if aeadCh != nil {
			reqWire, err = aeadCh.Encode(req)
		} else {
			reqWire, err = req.MarshalBinary()
		}
		if err != nil {
			panic(err)
		}
		if err := writeBatch(c, [][]byte{reqWire}); err != nil {
			panic(err)
		}
		respFrames, err := readBatch(c)
		if err != nil {
			panic(err)
		}
		wireBytes := len(reqWire)
		maxFrame := len(reqWire)
		rawFrags := make([][]byte, 0, len(respFrames))
		for _, wf := range respFrames {
			wireBytes += len(wf)
			if len(wf) > maxFrame {
				maxFrame = len(wf)
			}
			if aeadCh != nil {
				fp, err := aeadCh.Decode(wf)
				if err != nil {
					panic(err)
				}
				fb, _ := fp.MarshalBinary()
				rawFrags = append(rawFrags, fb)
			} else {
				rawFrags = append(rawFrags, wf)
			}
		}
		pkt, err := levis.ReassembleFragments(rawFrags)
		if err != nil {
			panic(err)
		}
		outerAny, _ := decodeJSONPreserveNumbers(pkt.OptionalData)
		outer := outerAny.(map[string]any)
		envAny, _ := decodeJSONPreserveNumbers([]byte(outer["data"].(string)))
		env := envAny.(map[string]any)
		recs := env["records"].([]any)

		tv0 := time.Now()
		if err := verifyChainRecords(recs, cfg.alg, meta[cfg.id], cfg.k, nil); err != nil {
			panic(fmt.Sprintf("%s verify failed: %v", cfg.id, err))
		}
		verMS := float64(time.Since(tv0).Nanoseconds()) / 1e6

		ack := levis.BuildAck(name, seq, "flow-"+cfg.id)
		var ackWire []byte
		if aeadCh != nil {
			ackWire, _ = aeadCh.Encode(ack)
		} else {
			ackWire, _ = ack.MarshalBinary()
		}
		wireBytes += len(ackWire)
		if len(ackWire) > maxFrame {
			maxFrame = len(ackWire)
		}
		_ = writeBatch(c, [][]byte{ackWire})
		c.Close()
		rttMS := float64(time.Since(t0).Nanoseconds()) / 1e6
		return rttMS, verMS, len(respFrames), wireBytes, maxFrame
	}

	rng := mrand.New(mrand.NewPCG(2026, 1219))
	for w := 0; w < warmup; w++ {
		perm := rng.Perm(len(tcpConfigs))
		for _, idx := range perm {
			execOne(tcpConfigs[idx], uint32(w+1))
		}
	}
	for it := 0; it < iters; it++ {
		perm := rng.Perm(len(tcpConfigs))
		for _, idx := range perm {
			cfg := tcpConfigs[idx]
			rtt, ver, fc, wb, mf := execOne(cfg, uint32(warmup+it+1))
			rtts[cfg.id] = append(rtts[cfg.id], rtt)
			vers[cfg.id] = append(vers[cfg.id], ver)
			fragsMap[cfg.id] = fc
			wireMap[cfg.id] = wb
			maxFrameMap[cfg.id] = mf
		}
	}

	rows := make([]map[string]any, 0, len(tcpConfigs))
	for _, cfg := range tcpConfigs {
		hop := "none"
		if cfg.aead {
			hop = "aead"
		}
		rows = append(rows, map[string]any{
			"config_id":            cfg.id,
			"algorithm":            cfg.alg,
			"checkpoint_interval":  cfg.k,
			"hop_security":         hop,
			"iterations":           iters,
			"fragments":            fragsMap[cfg.id],
			"max_wire_frame_bytes": maxFrameMap[cfg.id],
			"wire_bytes":           wireMap[cfg.id],
			"rtt":                  statsMS(rtts[cfg.id]),
			"verify":               statsMS(vers[cfg.id]),
		})
	}
	b, _ := json.MarshalIndent(map[string]any{"tcp_cross_host": rows}, "", "  ")
	fmt.Println(string(b))
}

// --- Two-State Gilbert-Elliott & Two-Way Loss Channel ---
type lossChannel struct {
	model string // "none", "iid-2way", "ge-burst-2way"
	pLoss float64
	pG2B  float64
	pB2G  float64
	inBad bool
	rng   *mrand.Rand
}

func newLossChannel(model string, lossPct float64, meanBurst float64, seed uint64) *lossChannel {
	p := lossPct / 100.0
	if meanBurst < 1.0 {
		meanBurst = 1.0
	}
	lc := &lossChannel{
		model: model,
		pLoss: p,
		rng:   mrand.New(mrand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
	}
	if p > 0 && p < 1 {
		lc.pB2G = 1.0 / meanBurst
		// Steady-state P(Bad) = pG2B / (pG2B + pB2G) = p  =>  pG2B = p * pB2G / (1 - p)
		lc.pG2B = (p * lc.pB2G) / (1.0 - p)
	}
	return lc
}

func (lc *lossChannel) drop() bool {
	if lc == nil || lc.model == "none" || lc.pLoss <= 0 {
		return false
	}
	if lc.model == "iid-2way" {
		return lc.rng.Float64() < lc.pLoss
	}
	// Gilbert-Elliott two-state Markov chain (Good: 0% loss, Bad: 100% loss)
	if lc.inBad {
		if lc.rng.Float64() < lc.pB2G {
			lc.inBad = false
		}
	} else {
		if lc.rng.Float64() < lc.pG2B {
			lc.inBad = true
		}
	}
	return lc.inBad
}

// --- UDP Lossy-Link Protocol ---
// Packet layout (EVERY setup, data, poll, and status UDP datagram strictly <= 1,200 B):
// Type 0x01 (DATA):   [0x01][u32 trialID][u16 fragIdx][u16 totalFrags][levis fragment bytes <= 1191 B]
// Type 0x02 (POLL):   [0x02][u32 trialID][u16 totalFrags][u8 verifyFlag][u8 algCode][u8 kInt]
// Type 0x03 (STATUS): [0x03][u32 trialID][u8 verifiedOK][u16 missingCount][u16 missingIdx...]
// Type 0x04 (PUBKEY): [0x04][u8 algCode][u8 chunkIdx][u8 totalChunks][chunkBytes <= 1196 B]
// Type 0x05 (PUBACK): [0x05][u8 algCode][u8 chunkIdx]
func runUDPVerifier(addr string, lossModel string, lossPct float64, meanBurst float64) {
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		panic(err)
	}
	defer pc.Close()
	fmt.Fprintf(os.Stderr, "UDP_VERIFIER_READY %s\n", addr)

	revLoss := newLossChannel(lossModel, lossPct, meanBurst, 2026122902)
	pubChunks := make(map[byte]map[byte][]byte)
	pubTotals := make(map[byte]byte)
	pubKeys := make(map[byte]string)
	trials := make(map[uint32]map[uint16][]byte)
	completedTrials := make(map[uint32]bool)
	buf := make([]byte, 4096)

	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil || n < 2 {
			continue
		}
		pktType := buf[0]
		switch pktType {
		case 0x04:
			if n < 4 {
				continue
			}
			algCode := buf[1]
			cIdx := buf[2]
			cTot := buf[3]
			if pubChunks[algCode] == nil || pubTotals[algCode] != cTot {
				pubChunks[algCode] = make(map[byte][]byte)
				pubTotals[algCode] = cTot
			}
			chunk := make([]byte, n-4)
			copy(chunk, buf[4:n])
			pubChunks[algCode][cIdx] = chunk
			if byte(len(pubChunks[algCode])) == cTot {
				var full []byte
				for ci := byte(0); ci < cTot; ci++ {
					full = append(full, pubChunks[algCode][ci]...)
				}
				pubKeys[algCode] = string(full)
			}
			_, _ = pc.WriteTo([]byte{0x05, algCode, cIdx}, remote)
		case 0x01:
			if n < 9 {
				continue
			}
			tid := binary.BigEndian.Uint32(buf[1:5])
			fIdx := binary.BigEndian.Uint16(buf[5:7])
			data := make([]byte, n-9)
			copy(data, buf[9:n])
			m, ok := trials[tid]
			if !ok {
				m = make(map[uint16][]byte)
				trials[tid] = m
			}
			m[fIdx] = data
		case 0x02:
			if n < 10 {
				continue
			}
			tid := binary.BigEndian.Uint32(buf[1:5])
			total := binary.BigEndian.Uint16(buf[5:7])
			verifyFlag := buf[7]
			algCode := buf[8]
			kInt := int(buf[9])
			if completedTrials[tid] {
				if revLoss.drop() {
					continue
				}
				reply := make([]byte, 8)
				reply[0] = 0x03
				binary.BigEndian.PutUint32(reply[1:5], tid)
				reply[5] = 1
				binary.BigEndian.PutUint16(reply[6:8], 0)
				_, _ = pc.WriteTo(reply, remote)
				continue
			}
			m := trials[tid]
			missing := make([]uint16, 0)
			for i := uint16(0); i < total; i++ {
				if _, ok := m[i]; !ok {
					missing = append(missing, i)
				}
			}
			verifiedOK := byte(0)
			if len(missing) == 0 && verifyFlag == 1 {
				frags := make([][]byte, total)
				for i := uint16(0); i < total; i++ {
					frags[i] = m[i]
				}
				pkt, err := levis.ReassembleFragments(frags)
				if err == nil {
					outerAny, err1 := decodeJSONPreserveNumbers(pkt.OptionalData)
					if err1 == nil {
						outer := outerAny.(map[string]any)
						envAny, err2 := decodeJSONPreserveNumbers([]byte(outer["data"].(string)))
						if err2 == nil {
							env := envAny.(map[string]any)
							algName := "ml-dsa-44"
							if algCode == 1 {
								algName = "ed25519"
							} else if algCode == 3 {
								algName = "ed25519+ml-dsa-44"
							}
							if verifyChainRecords(env["records"].([]any), algName, pubKeys[algCode], kInt, nil) == nil {
								verifiedOK = 1
								completedTrials[tid] = true
							}
						}
					}
				}
				delete(trials, tid)
			} else if verifyFlag == 2 {
				// Clean up trial state in zero-ARQ mode
				delete(trials, tid)
			}
			if revLoss.drop() {
				continue
			}
			reply := make([]byte, 8+2*len(missing))
			reply[0] = 0x03
			binary.BigEndian.PutUint32(reply[1:5], tid)
			reply[5] = verifiedOK
			binary.BigEndian.PutUint16(reply[6:8], uint16(len(missing)))
			for i, idx := range missing {
				binary.BigEndian.PutUint16(reply[8+2*i:10+2*i], idx)
			}
			_, _ = pc.WriteTo(reply, remote)
		}
	}
}

func runUDPSender(addr string, trials int, lossPct float64, lossModel string, meanBurst float64) {
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		panic(err)
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	fwdLoss := newLossChannel(lossModel, lossPct, meanBurst, 2026122901)
	maxUDPObserved := 0

	type udpProfile struct {
		id      string
		alg     string
		algCode byte
		k       int
	}
	profiles := []udpProfile{
		{"ed25519_k10", "ed25519", 1, 10},
		{"mldsa44_k1", "ml-dsa-44", 2, 1},
		{"mldsa44_k10", "ml-dsa-44", 2, 10},
		{"hybrid_k10", "ed25519+ml-dsa-44", 3, 10},
	}

	// Build batches and register public keys using chunked <= 1,200 B UDP datagrams (R2-C3b)
	kbs := make(map[byte]*keyBundle)
	fragsByProf := make(map[string][][]byte)
	const maxPubChunk = defaultMTU - 4 // 1,196 B payload + 4 B header = 1,200 B exact cap
	for _, p := range profiles {
		kb, ok := kbs[p.algCode]
		if !ok {
			kb, err = genKeyBundle(p.alg)
			if err != nil {
				panic(err)
			}
			kbs[p.algCode] = kb
			pub := []byte(kb.publicKeyString())
			totalChunks := (len(pub) + maxPubChunk - 1) / maxPubChunk
			if totalChunks < 1 {
				totalChunks = 1
			}
			ackBuf := make([]byte, 16)
			for ci := 0; ci < totalChunks; ci++ {
				start := ci * maxPubChunk
				end := start + maxPubChunk
				if end > len(pub) {
					end = len(pub)
				}
				msg := make([]byte, 4+(end-start))
				msg[0] = 0x04
				msg[1] = p.algCode
				msg[2] = byte(ci)
				msg[3] = byte(totalChunks)
				copy(msg[4:], pub[start:end])
				if len(msg) > defaultMTU {
					panic(fmt.Sprintf("PUBKEY setup UDP datagram exceeded %d B MTU: %d", defaultMTU, len(msg)))
				}
				if len(msg) > maxUDPObserved {
					maxUDPObserved = len(msg)
				}
				registered := false
				for attempt := 0; attempt < 25; attempt++ {
					_, _ = conn.Write(msg)
					_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
					n, err := conn.Read(ackBuf)
					if err == nil && n >= 3 && ackBuf[0] == 0x05 && ackBuf[1] == p.algCode && ackBuf[2] == byte(ci) {
						registered = true
						break
					}
				}
				if !registered {
					panic(fmt.Sprintf("failed to register pubkey chunk %d/%d over UDP for %s", ci, totalChunks, p.id))
				}
			}
		}
		recs := buildCheckpointedChain("jetson-01", "udp-"+p.id, 20, p.k, kb)
		env := map[string]any{
			"kind":                "telemetry_chain",
			"device_id":           "jetson-01",
			"batch_id":            p.id,
			"checkpoint_interval": p.k,
			"signature_alg":       p.alg,
			"records":             recs,
		}
		name := fmt.Sprintf("iot/integrity/jetson-01/chain/%s", p.id)
		pkt := levis.BuildResponse(name, 1, string(canonicalJSON(env)), "udp-"+p.id)
		// Reserve 9 bytes for the UDP trial/ARQ envelope so every UDP datagram payload <= 1200 B.
		frags, err := levis.FragmentPacket(pkt, defaultMTU-9)
		if err != nil {
			panic(err)
		}
		fragsByProf[p.id] = frags
	}

	sendFrag := func(tid uint32, idx uint16, total uint16, payload []byte) {
		pkt := make([]byte, 9+len(payload))
		pkt[0] = 0x01
		binary.BigEndian.PutUint32(pkt[1:5], tid)
		binary.BigEndian.PutUint16(pkt[5:7], idx)
		binary.BigEndian.PutUint16(pkt[7:9], total)
		copy(pkt[9:], payload)
		if len(pkt) > defaultMTU {
			panic(fmt.Sprintf("UDP datagram exceeded %d B MTU: %d", defaultMTU, len(pkt)))
		}
		if len(pkt) > maxUDPObserved {
			maxUDPObserved = len(pkt)
		}
		if fwdLoss.drop() {
			return
		}
		_, _ = conn.Write(pkt)
	}

	pollStatus := func(tid uint32, total uint16, verifyFlag, algCode, kInt byte) (bool, []uint16, bool) {
		poll := make([]byte, 10)
		poll[0] = 0x02
		binary.BigEndian.PutUint32(poll[1:5], tid)
		binary.BigEndian.PutUint16(poll[5:7], total)
		poll[7] = verifyFlag
		poll[8] = algCode
		poll[9] = kInt
		reply := make([]byte, 2048)
		for attempt := 0; attempt < 25; attempt++ {
			if !fwdLoss.drop() {
				_, _ = conn.Write(poll)
			}
			_ = conn.SetReadDeadline(time.Now().Add(65 * time.Millisecond))
			n, err := conn.Read(reply)
			if err == nil && n >= 8 && reply[0] == 0x03 && binary.BigEndian.Uint32(reply[1:5]) == tid {
				verified := reply[5] == 1
				mc := binary.BigEndian.Uint16(reply[6:8])
				missing := make([]uint16, 0, mc)
				for i := uint16(0); i < mc && int(8+2*i+2) <= n; i++ {
					missing = append(missing, binary.BigEndian.Uint16(reply[8+2*i:10+2*i]))
				}
				return verified, missing, true
			}
		}
		return false, nil, false
	}

	var nextTID uint32 = uint32(time.Now().UnixNano() & 0x7fffffff)
	results := make([]map[string]any, 0, len(profiles))
	pLoss := lossPct / 100.0

	for _, prof := range profiles {
		frags := fragsByProf[prof.id]
		total := uint16(len(frags))
		singleShotOK := 0
		arqCompleted := 0
		arqTxTotal := 0
		arqLatMS := make([]float64, 0, trials)

		for t := 0; t < trials; t++ {
			nextTID++
			tid := nextTID
			t0 := time.Now()
			sent := 0
			for i := uint16(0); i < total; i++ {
				sendFrag(tid, i, total, frags[i])
				sent++
				time.Sleep(100 * time.Microsecond)
			}
			time.Sleep(3 * time.Millisecond)
			verified, missing, gotReply := pollStatus(tid, total, 1, prof.algCode, byte(prof.k))
			if gotReply && len(missing) == 0 && verified {
				singleShotOK++
				arqCompleted++
				arqTxTotal += sent
				arqLatMS = append(arqLatMS, float64(time.Since(t0).Nanoseconds())/1e6)
				continue
			}
			// Selective-ARQ retransmit missing fragments until complete & verified on Jetson Nano
			for round := 0; round < 20 && gotReply && len(missing) > 0; round++ {
				for _, idx := range missing {
					sendFrag(tid, idx, total, frags[idx])
					sent++
					time.Sleep(100 * time.Microsecond)
				}
				time.Sleep(3 * time.Millisecond)
				verified, missing, gotReply = pollStatus(tid, total, 1, prof.algCode, byte(prof.k))
				if gotReply && len(missing) == 0 && verified {
					break
				}
			}
			if gotReply && len(missing) == 0 && verified {
				arqCompleted++
				arqTxTotal += sent
				arqLatMS = append(arqLatMS, float64(time.Since(t0).Nanoseconds())/1e6)
			}
		}

		theoSingleShot := math.Pow(1.0-pLoss, float64(total)) * 100.0
		theoARQTx := float64(total) / (1.0 - pLoss)
		meanARQTx := 0.0
		if arqCompleted > 0 {
			meanARQTx = float64(arqTxTotal) / float64(arqCompleted)
		}
		results = append(results, map[string]any{
			"profile_id":                  prof.id,
			"algorithm":                   prof.alg,
			"checkpoint_interval":         prof.k,
			"loss_model":                  lossModel,
			"loss_pct":                    lossPct,
			"mean_burst_packets":          meanBurst,
			"fragments":                   total,
			"max_udp_datagram_bytes":      maxUDPObserved,
			"trials":                      trials,
			"single_shot_success_pct":     math.Round((float64(singleShotOK)/float64(trials))*10000) / 100,
			"theoretical_single_shot_pct": math.Round(theoSingleShot*100) / 100,
			"arq_verified_completion_pct": math.Round((float64(arqCompleted)/float64(trials))*10000) / 100,
			"arq_mean_tx_fragments":       math.Round(meanARQTx*100) / 100,
			"arq_mean_retransmissions":    math.Round((meanARQTx-float64(total))*100) / 100,
			"theoretical_arq_tx":          math.Round(theoARQTx*100) / 100,
			"arq_completion_latency":      statsMS(arqLatMS),
		})
	}
	b, _ := json.MarshalIndent(map[string]any{
		"loss_model":             lossModel,
		"loss_pct":               lossPct,
		"mean_burst_packets":     meanBurst,
		"max_udp_datagram_bytes": maxUDPObserved,
		"udp_results":            results,
	}, "", "  ")
	fmt.Println(string(b))
}

func main() {
	mode := flag.String("mode", "microbench", "microbench | tcp-server | tcp-client | udp-verifier | udp-sender")
	addr := flag.String("addr", "0.0.0.0:5691", "listen or target address")
	iters := flag.Int("iters", 200, "benchmark iterations")
	warmup := flag.Int("warmup", 10, "warmup iterations")
	chainReps := flag.Int("chain-reps", 15, "N=50 chain repetitions")
	trials := flag.Int("trials", 100, "UDP lossy-link trials per profile")
	lossPct := flag.Float64("loss-pct", 0.0, "configured loss percentage")
	lossModel := flag.String("loss-model", "none", "none | iid-2way | ge-burst-2way")
	meanBurst := flag.Float64("burst-len", 3.0, "mean burst length in packets for ge-burst-2way")
	flag.Parse()

	switch *mode {
	case "microbench":
		runMicrobench(*iters, *chainReps)
	case "tcp-server":
		runTCPServer(*addr)
	case "tcp-client":
		runTCPClient(*addr, *iters, *warmup)
	case "udp-verifier":
		runUDPVerifier(*addr, *lossModel, *lossPct, *meanBurst)
	case "udp-sender":
		runUDPSender(*addr, *trials, *lossPct, *lossModel, *meanBurst)
	default:
		fmt.Fprintf(os.Stderr, "unknown mode: %s\n", *mode)
		os.Exit(2)
	}
}
