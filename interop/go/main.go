package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	levis "github.com/jayluxferro/levis/v2"
)

const hybridDomainPrefix = "iot-integrity-hybrid-v2|ed25519+ml-dsa-44|"

// Exact RFC 8410 (Ed25519) and NIST FIPS 204 (ML-DSA-44/65/87) ASN.1 SPKI DER prefixes.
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

func decodeSPKI(pubB64 string, prefix []byte, expectedRawLen int) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return nil, err
	}
	if len(der) != len(prefix)+expectedRawLen || !bytes.HasPrefix(der, prefix) {
		return nil, fmt.Errorf("SPKI DER header or length mismatch (got %d bytes)", len(der))
	}
	return der[len(prefix):], nil
}

func marshalNoEscape(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func canonicalJSON(v any) ([]byte, error) {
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
			kb, err := marshalNoEscape(k)
			if err != nil {
				return nil, err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			vb, err := canonicalJSON(x[k])
			if err != nil {
				return nil, err
			}
			buf.Write(vb)
		}
		buf.WriteByte('}')
		return buf.Bytes(), nil
	case []any:
		var buf bytes.Buffer
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			vb, err := canonicalJSON(elem)
			if err != nil {
				return nil, err
			}
			buf.Write(vb)
		}
		buf.WriteByte(']')
		return buf.Bytes(), nil
	default:
		if num, ok := x.(json.Number); ok {
			return []byte(num.String()), nil
		}
		return marshalNoEscape(x)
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
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hybridSigningInput(canonicalPubKey string, msg []byte) []byte {
	pkHash := sha256.Sum256([]byte(canonicalPubKey))
	msgHash := sha256.Sum256(msg)
	out := make([]byte, 0, len(hybridDomainPrefix)+64)
	out = append(out, []byte(hybridDomainPrefix)...)
	out = append(out, pkHash[:]...)
	out = append(out, msgHash[:]...)
	return out
}

func verifySig(alg, pubKeyStr string, msg []byte, sigStr string) (bool, error) {
	if alg == "ed25519+ml-dsa-44" {
		var pubObj, sigObj map[string]string
		if err := json.Unmarshal([]byte(pubKeyStr), &pubObj); err != nil {
			return false, err
		}
		if err := json.Unmarshal([]byte(sigStr), &sigObj); err != nil {
			return false, err
		}
		if len(pubObj) != 2 || len(sigObj) != 2 {
			return false, errors.New("hybrid key/signature must have exact keys ed25519 and ml-dsa-44")
		}
		pubEd, ok1 := pubObj["ed25519"]
		pubPQ, ok2 := pubObj["ml-dsa-44"]
		sigEd, ok3 := sigObj["ed25519"]
		sigPQ, ok4 := sigObj["ml-dsa-44"]
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return false, errors.New("hybrid key/signature missing required component")
		}
		canonPubBytes, err := canonicalJSON(map[string]any{"ed25519": pubEd, "ml-dsa-44": pubPQ})
		if err != nil || string(canonPubBytes) != pubKeyStr {
			return false, errors.New("hybrid public_key must be canonical JSON")
		}
		canonSigBytes, err := canonicalJSON(map[string]any{"ed25519": sigEd, "ml-dsa-44": sigPQ})
		if err != nil || string(canonSigBytes) != sigStr {
			return false, errors.New("hybrid signature must be canonical JSON")
		}
		combined := hybridSigningInput(pubKeyStr, msg)
		v1, err := verifySig("ed25519", pubEd, combined, sigEd)
		if err != nil || !v1 {
			return false, err
		}
		return verifySig("ml-dsa-44", pubPQ, combined, sigPQ)
	}

	sig, err := base64.StdEncoding.DecodeString(sigStr)
	if err != nil {
		return false, err
	}

	switch alg {
	case "ed25519":
		rawPub, err := decodeSPKI(pubKeyStr, spkiPrefixEd25519, ed25519.PublicKeySize)
		if err != nil {
			return false, err
		}
		if len(sig) != ed25519.SignatureSize {
			return false, nil
		}
		return ed25519.Verify(ed25519.PublicKey(rawPub), msg, sig), nil
	case "ml-dsa-44":
		rawPub, err := decodeSPKI(pubKeyStr, spkiPrefixMLDSA44, mldsa44.PublicKeySize)
		if err != nil {
			return false, err
		}
		if len(sig) != mldsa44.SignatureSize {
			return false, nil
		}
		var pk mldsa44.PublicKey
		if err := pk.UnmarshalBinary(rawPub); err != nil {
			return false, err
		}
		return mldsa44.Verify(&pk, msg, nil, sig), nil
	case "ml-dsa-65":
		rawPub, err := decodeSPKI(pubKeyStr, spkiPrefixMLDSA65, mldsa65.PublicKeySize)
		if err != nil {
			return false, err
		}
		if len(sig) != mldsa65.SignatureSize {
			return false, nil
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(rawPub); err != nil {
			return false, err
		}
		return mldsa65.Verify(&pk, msg, nil, sig), nil
	case "ml-dsa-87":
		rawPub, err := decodeSPKI(pubKeyStr, spkiPrefixMLDSA87, mldsa87.PublicKeySize)
		if err != nil {
			return false, err
		}
		if len(sig) != mldsa87.SignatureSize {
			return false, nil
		}
		var pk mldsa87.PublicKey
		if err := pk.UnmarshalBinary(rawPub); err != nil {
			return false, err
		}
		return mldsa87.Verify(&pk, msg, nil, sig), nil
	default:
		return false, fmt.Errorf("unsupported algorithm %q", alg)
	}
}

type manifestCase struct {
	CaseID                   string   `json:"case_id"`
	Producer                 string   `json:"producer"`
	Algorithm                string   `json:"algorithm"`
	CheckpointInterval       int      `json:"checkpoint_interval"`
	PublicKey                string   `json:"public_key"`
	ExpectedBatchID          string   `json:"expected_batch_id,omitempty"`
	RequireBatchCompleteness bool     `json:"require_batch_completeness,omitempty"`
	FragmentFiles            []string `json:"fragment_files"`
	AEADFiles                []string `json:"aead_files,omitempty"`
	AEADSecret               string   `json:"aead_secret,omitempty"`
	AEADChannelID            string   `json:"aead_channel_id,omitempty"`
}

type manifestFile struct {
	Cases []manifestCase `json:"cases"`
}

func cmdVerify(manifestPath string) error {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var m manifestFile
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	results := make([]map[string]any, 0, len(m.Cases))
	for _, c := range m.Cases {
		var pkt *levis.LevisPacket
		wireBytes := 0
		maxFrameBytes := 0
		fragCount := 0
		aeadWrapped := len(c.AEADFiles) > 0

		if aeadWrapped {
			ch, err := levis.NewBinarySecureChannel([]byte(c.AEADSecret), c.AEADChannelID, nil)
			if err != nil {
				return err
			}
			rawFrags := make([][]byte, 0, len(c.AEADFiles))
			for _, fp := range c.AEADFiles {
				aeadWire, err := os.ReadFile(fp)
				if err != nil {
					return err
				}
				wireBytes += len(aeadWire)
				if len(aeadWire) > maxFrameBytes {
					maxFrameBytes = len(aeadWire)
				}
				fragPkt, err := ch.Decode(aeadWire)
				if err != nil {
					return fmt.Errorf("%s AEAD decode failed: %w", c.CaseID, err)
				}
				fragRaw, err := fragPkt.MarshalBinary()
				if err != nil {
					return fmt.Errorf("%s fragment marshal failed: %w", c.CaseID, err)
				}
				rawFrags = append(rawFrags, fragRaw)
			}
			fragCount = len(rawFrags)
			pkt, err = levis.ReassembleFragments(rawFrags)
			if err != nil {
				return fmt.Errorf("%s AEAD reassemble failed: %w", c.CaseID, err)
			}
		} else {
			frags := make([][]byte, 0, len(c.FragmentFiles))
			for _, fp := range c.FragmentFiles {
				b, err := os.ReadFile(fp)
				if err != nil {
					return err
				}
				frags = append(frags, b)
				wireBytes += len(b)
				if len(b) > maxFrameBytes {
					maxFrameBytes = len(b)
				}
			}
			fragCount = len(frags)
			pkt, err = levis.ReassembleFragments(frags)
			if err != nil {
				return fmt.Errorf("%s reassemble failed: %w", c.CaseID, err)
			}
		}

		outerAny, err := decodeJSONPreserveNumbers(pkt.OptionalData)
		if err != nil {
			return err
		}
		outer := outerAny.(map[string]any)
		envAny, err := decodeJSONPreserveNumbers([]byte(outer["data"].(string)))
		if err != nil {
			return err
		}
		env := envAny.(map[string]any)
		kind := env["kind"].(string)

		if kind == "telemetry_chain" {
			recs := env["records"].([]any)
			if len(recs) == 0 {
				return fmt.Errorf("%s empty telemetry chain rejected", c.CaseID)
			}
			var prevHash any = nil
			var unsignedOwner string
			unsignedRun := 0
			verifiedSigs := 0
			for i, recAny := range recs {
				r := recAny.(map[string]any)
				isTerminal := i == len(recs)-1
				devID, _ := r["device_id"].(string)
				if !isTerminal && r["batch_length"] != nil {
					return fmt.Errorf("%s non-terminal record %d carries batch_length", c.CaseID, i)
				}
				if isTerminal && (c.RequireBatchCompleteness || r["batch_length"] != nil) {
					if r["batch_length"] == nil {
						return fmt.Errorf("%s terminal record %d missing batch_length completeness commitment", c.CaseID, i)
					}
					blNum, ok := r["batch_length"].(json.Number)
					if !ok {
						return fmt.Errorf("%s record %d batch_length not an integer", c.CaseID, i)
					}
					blVal, err := blNum.Int64()
					if err != nil || int(blVal) != len(recs) {
						return fmt.Errorf("%s record %d batch_length mismatch (got %v want %d)", c.CaseID, i, blNum, len(recs))
					}
				}
				if c.ExpectedBatchID != "" {
					bid, _ := r["batch_id"].(string)
					if bid != c.ExpectedBatchID {
						return fmt.Errorf("%s record %d batch_id mismatch (got %q want %q)", c.CaseID, i, bid, c.ExpectedBatchID)
					}
				}
				if unsignedRun > 0 && devID != unsignedOwner {
					return fmt.Errorf("%s cross-device checkpoint attribution rejected at %d", c.CaseID, i)
				}
				core := map[string]any{
					"device_id":        r["device_id"],
					"payload":          r["payload"],
					"prev_record_hash": r["prev_record_hash"],
					"timestamp":        r["timestamp"],
				}
				if r["batch_id"] != nil {
					core["batch_id"] = r["batch_id"]
				}
				if r["batch_length"] != nil {
					core["batch_length"] = r["batch_length"]
				}
				coreBytes, _ := canonicalJSON(core)
				if r["record_hash"].(string) != sha256Hex(coreBytes) {
					return fmt.Errorf("%s record %d hash mismatch", c.CaseID, i)
				}
				if r["prev_record_hash"] != prevHash {
					return fmt.Errorf("%s record %d linkage mismatch", c.CaseID, i)
				}
				if r["signature"] != nil {
					sigFields := map[string]any{
						"device_id":        r["device_id"],
						"payload":          r["payload"],
						"prev_record_hash": r["prev_record_hash"],
						"timestamp":        r["timestamp"],
						"record_hash":      r["record_hash"],
						"key_id":           r["key_id"],
					}
					if r["batch_id"] != nil {
						sigFields["batch_id"] = r["batch_id"]
					}
					if r["batch_length"] != nil {
						sigFields["batch_length"] = r["batch_length"]
					}
					sa, hasSA := r["signature_alg"].(string)
					if !hasSA || sa == "" || sa != c.Algorithm {
						return fmt.Errorf("%s record %d algorithm mismatch (got %q want %q)", c.CaseID, i, sa, c.Algorithm)
					}
					sigFields["signature_alg"] = sa
					sfBytes, _ := canonicalJSON(sigFields)
					ok, err := verifySig(sa, c.PublicKey, sfBytes, r["signature"].(string))
					if err != nil || !ok {
						return fmt.Errorf("%s record %d sig verify failed: %v", c.CaseID, i, err)
					}
					unsignedRun = 0
					unsignedOwner = ""
					verifiedSigs++
				} else {
					if unsignedRun == 0 {
						unsignedOwner = devID
					}
					unsignedRun++
					if unsignedRun >= c.CheckpointInterval || i == len(recs)-1 {
						return fmt.Errorf("%s checkpoint invariant violated at %d", c.CaseID, i)
					}
				}
				prevHash = r["record_hash"]
			}
			results = append(results, map[string]any{
				"case_id":              c.CaseID,
				"producer":             c.Producer,
				"verifier":             "go",
				"algorithm":            c.Algorithm,
				"aead_wrapped":         aeadWrapped,
				"fragments":            fragCount,
				"wire_bytes":           wireBytes,
				"max_wire_frame_bytes": maxFrameBytes,
				"hash_hex":             hex.EncodeToString(pkt.NdnPayloadHash[:]),
				"verified_records":     len(recs),
				"verified_signatures":  verifiedSigs,
				"ok":                   true,
			})
		} else if kind == "enrollment_bundle" {
			bundle := env["bundle"].(map[string]any)
			sig := bundle["bundle_signature"].(string)
			alg := bundle["bundle_signature_alg"].(string)
			if alg != c.Algorithm {
				return fmt.Errorf("%s bundle algorithm mismatch (got %q want %q)", c.CaseID, alg, c.Algorithm)
			}
			copyMap := make(map[string]any, len(bundle))
			for k, v := range bundle {
				if k != "bundle_signature" {
					copyMap[k] = v
				}
			}
			payloadBytes, _ := canonicalJSON(copyMap)
			ok, err := verifySig(alg, c.PublicKey, payloadBytes, sig)
			if err != nil || !ok {
				return fmt.Errorf("%s bundle sig verify failed: %v", c.CaseID, err)
			}
			results = append(results, map[string]any{
				"case_id":                  c.CaseID,
				"producer":                 c.Producer,
				"verifier":                 "go",
				"algorithm":                alg,
				"aead_wrapped":             aeadWrapped,
				"fragments":                fragCount,
				"wire_bytes":               wireBytes,
				"max_wire_frame_bytes":     maxFrameBytes,
				"hash_hex":                 hex.EncodeToString(pkt.NdnPayloadHash[:]),
				"contains_secret_material": bundle["contains_secret_material"],
				"ok":                       true,
			})
		}
	}
	out, _ := json.Marshal(map[string]any{"ok": true, "results": results})
	fmt.Println(string(out))
	return nil
}

func cmdProduce(outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	pk, sk, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	rawPub, err := pk.MarshalBinary()
	if err != nil {
		return err
	}
	pubB64 := encodeSPKI(spkiPrefixMLDSA44, rawPub)

	deviceID := "go-sensor-01"
	keyID := "go-mldsa-v1"
	kInt := 5

	records := make([]any, 0, 5)
	var prevHash any = nil
	var lastSigFields []byte
	for i := 0; i < 5; i++ {
		ts := fmt.Sprintf("2026-12-19T08:20:%02dZ", i*5)
		payload := map[string]any{
			"seq":           i + 1,
			"temperature_c": json.Number(fmt.Sprintf("%.2f", 24.25+float64(i))),
			"humidity_pct":  52 + i,
		}
		core := map[string]any{
			"device_id":        deviceID,
			"payload":          payload,
			"prev_record_hash": prevHash,
			"timestamp":        ts,
		}
		coreBytes, _ := canonicalJSON(core)
		recHash := sha256Hex(coreBytes)
		rec := map[string]any{
			"device_id":        deviceID,
			"key_id":           keyID,
			"payload":          payload,
			"prev_record_hash": prevHash,
			"record_hash":      recHash,
			"signature":        nil,
			"timestamp":        ts,
		}
		if i == 4 {
			rec["signature_alg"] = "ml-dsa-44"
			sigFields := map[string]any{
				"device_id":        deviceID,
				"key_id":           keyID,
				"payload":          payload,
				"prev_record_hash": prevHash,
				"record_hash":      recHash,
				"signature_alg":    "ml-dsa-44",
				"timestamp":        ts,
			}
			lastSigFields, _ = canonicalJSON(sigFields)
		}
		records = append(records, rec)
		prevHash = recHash
	}

	sigBytes := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(sk, lastSigFields, nil, false, sigBytes); err != nil {
		return err
	}
	records[4].(map[string]any)["signature"] = base64.StdEncoding.EncodeToString(sigBytes)

	envelope := map[string]any{
		"kind":                "telemetry_chain",
		"device_id":           deviceID,
		"batch_id":            "interop-go",
		"checkpoint_interval": kInt,
		"signature_alg":       "ml-dsa-44",
		"records":             records,
	}
	envBytes, _ := canonicalJSON(envelope)
	name := fmt.Sprintf("iot/integrity/%s/chain/interop-go", deviceID)
	pkt := levis.BuildResponse(name, 1, string(envBytes), "go-interop-flow-1")
	frags, err := levis.FragmentPacket(pkt, 1200)
	if err != nil {
		return err
	}
	fragFiles := make([]string, 0, len(frags))
	wireBytes := 0
	for i, f := range frags {
		fp := filepath.Join(outDir, fmt.Sprintf("go-frag-%d.bin", i))
		if err := os.WriteFile(fp, f, 0o644); err != nil {
			return err
		}
		fragFiles = append(fragFiles, fp)
		wireBytes += len(f)
	}
	meta := map[string]any{
		"case_id":             "go_mldsa44_k5_chain",
		"producer":            "go",
		"device_id":           deviceID,
		"key_id":              keyID,
		"algorithm":           "ml-dsa-44",
		"checkpoint_interval": kInt,
		"public_key":          pubB64,
		"fragment_files":      fragFiles,
		"fragments":           len(frags),
		"wire_bytes":          wireBytes,
		"hash_hex":            hex.EncodeToString(pkt.NdnPayloadHash[:]),
	}
	out, _ := json.Marshal(meta)
	fmt.Println(string(out))
	return nil
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "usage: interop <verify|produce> <path>\n")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "verify":
		err = cmdVerify(os.Args[2])
	case "produce":
		err = cmdProduce(os.Args[2])
	default:
		err = fmt.Errorf("unknown mode: %s", os.Args[1])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
