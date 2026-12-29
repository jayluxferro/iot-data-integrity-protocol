import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const levisDist = path.resolve(__dirname, "../../../levis-ts-client/dist/index.js");
const {
  BinarySecureChannel,
  buildResponse,
  encodePacket,
  fragmentPacket,
  reassembleFragments,
  contentHash,
} = await import(levisDist);

const HYBRID_DOMAIN_PREFIX = Buffer.from("iot-integrity-hybrid-v2|ed25519+ml-dsa-44|", "utf8");

function canonicalJson(val) {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return "[" + val.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(val).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(val[k])).join(",") + "}";
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function hybridSigningInput(canonicalPubKey, msgBytes) {
  const pkHash = crypto.createHash("sha256").update(canonicalPubKey, "utf8").digest();
  const msgHash = crypto.createHash("sha256").update(msgBytes).digest();
  return Buffer.concat([HYBRID_DOMAIN_PREFIX, pkHash, msgHash]);
}

function verifySig(alg, pubKeyStr, msgBytes, sigStr) {
  if (alg === "ed25519+ml-dsa-44") {
    const pubObj = JSON.parse(pubKeyStr);
    const sigObj = JSON.parse(sigStr);
    const pubKeys = Object.keys(pubObj).sort();
    const sigKeys = Object.keys(sigObj).sort();
    if (
      pubKeys.length !== 2 ||
      pubKeys[0] !== "ed25519" ||
      pubKeys[1] !== "ml-dsa-44" ||
      canonicalJson(pubObj) !== pubKeyStr ||
      sigKeys.length !== 2 ||
      sigKeys[0] !== "ed25519" ||
      sigKeys[1] !== "ml-dsa-44" ||
      canonicalJson(sigObj) !== sigStr
    ) {
      return false;
    }
    const combined = hybridSigningInput(pubKeyStr, msgBytes);
    return (
      verifySig("ed25519", pubObj["ed25519"], combined, sigObj["ed25519"]) &&
      verifySig("ml-dsa-44", pubObj["ml-dsa-44"], combined, sigObj["ml-dsa-44"])
    );
  }
  const keyObj = crypto.createPublicKey({
    key: Buffer.from(pubKeyStr, "base64"),
    format: "der",
    type: "spki",
  });
  if (keyObj.asymmetricKeyType !== alg) {
    return false;
  }
  return crypto.verify(null, msgBytes, keyObj, Buffer.from(sigStr, "base64"));
}

function verifyChainRecords(
  records,
  pubKeyStr,
  expectedAlg,
  maxCheckpointInterval,
  expectedBatchId = null,
  requireBatchCompleteness = false
) {
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error("empty telemetry chain rejected");
  }
  let prevHash = null;
  let unsignedOwner = null;
  let unsignedRun = 0;
  let verifiedSigs = 0;
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    const isTerminal = i === records.length - 1;
    if (!isTerminal && r.batch_length !== undefined && r.batch_length !== null) {
      throw new Error(`non-terminal record ${i} carries batch_length`);
    }
    if (isTerminal && (requireBatchCompleteness || (r.batch_length !== undefined && r.batch_length !== null))) {
      if (r.batch_length === undefined || r.batch_length === null) {
        throw new Error(`terminal record ${i} missing batch_length completeness commitment`);
      }
      if (!Number.isInteger(r.batch_length) || r.batch_length !== records.length) {
        throw new Error(`record ${i} batch_length mismatch: got ${r.batch_length}, want ${records.length}`);
      }
    }
    if (expectedBatchId !== null && expectedBatchId !== undefined && r.batch_id !== expectedBatchId) {
      throw new Error(`record ${i} batch_id mismatch: got ${r.batch_id}, want ${expectedBatchId}`);
    }
    if (unsignedOwner !== null && r.device_id !== unsignedOwner) {
      throw new Error(`record ${i} cross-device checkpoint attribution rejected`);
    }
    const core = {
      device_id: r.device_id,
      payload: r.payload,
      prev_record_hash: r.prev_record_hash,
      timestamp: r.timestamp,
    };
    if (r.batch_id !== undefined && r.batch_id !== null) {
      core.batch_id = r.batch_id;
    }
    if (r.batch_length !== undefined && r.batch_length !== null) {
      core.batch_length = r.batch_length;
    }
    const expectedHash = sha256Hex(canonicalJson(core));
    if (r.record_hash !== expectedHash) {
      throw new Error(`record ${i} hash mismatch`);
    }
    if (r.prev_record_hash !== prevHash) {
      throw new Error(`record ${i} prev_record_hash linkage mismatch`);
    }
    if (r.signature) {
      if (!r.signature_alg || r.signature_alg !== expectedAlg) {
        throw new Error(`record ${i} algorithm mismatch: got ${r.signature_alg}, want ${expectedAlg}`);
      }
      const sigFields = {
        ...core,
        key_id: r.key_id,
        record_hash: r.record_hash,
        signature_alg: r.signature_alg,
      };
      const ok = verifySig(
        r.signature_alg,
        pubKeyStr,
        Buffer.from(canonicalJson(sigFields), "utf8"),
        r.signature
      );
      if (!ok) {
        throw new Error(`record ${i} ${r.signature_alg} signature verification failed`);
      }
      unsignedRun = 0;
      unsignedOwner = null;
      verifiedSigs++;
    } else {
      if (unsignedRun === 0) {
        unsignedOwner = r.device_id;
      }
      unsignedRun++;
      if (unsignedRun >= maxCheckpointInterval) {
        throw new Error(`record ${i} exceeded checkpoint interval`);
      }
      if (i === records.length - 1) {
        throw new Error("unanchored chain tail");
      }
    }
    prevHash = r.record_hash;
  }
  return { recordCount: records.length, verifiedSignatures: verifiedSigs };
}

async function cmdVerify(manifestPath) {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const results = [];
  for (const item of manifest.cases) {
    let pkt;
    let wireBytes = 0;
    let maxFrameBytes = 0;
    let fragCount = 0;
    const aeadWrapped = Array.isArray(item.aead_files) && item.aead_files.length > 0;
    if (aeadWrapped) {
      const aead = new BinarySecureChannel({
        secret: item.aead_secret,
        channelId: item.aead_channel_id,
      });
      const rawFrags = [];
      for (const fp of item.aead_files) {
        const aeadWire = new Uint8Array(fs.readFileSync(fp));
        wireBytes += aeadWire.length;
        if (aeadWire.length > maxFrameBytes) maxFrameBytes = aeadWire.length;
        const fragPkt = aead.decode(aeadWire);
        rawFrags.push(encodePacket(fragPkt));
      }
      fragCount = rawFrags.length;
      pkt = reassembleFragments(rawFrags);
    } else {
      const frags = item.fragment_files.map((fp) => new Uint8Array(fs.readFileSync(fp)));
      fragCount = frags.length;
      for (const f of frags) {
        wireBytes += f.length;
        if (f.length > maxFrameBytes) maxFrameBytes = f.length;
      }
      pkt = reassembleFragments(frags);
    }
    const payloadJson = JSON.parse(Buffer.from(pkt.optionalData).toString("utf8"));
    const env = JSON.parse(payloadJson.data);
    if (env.kind === "telemetry_chain") {
      const check = verifyChainRecords(
        env.records,
        item.public_key,
        item.algorithm,
        item.checkpoint_interval,
        item.expected_batch_id ?? null,
        Boolean(item.require_batch_completeness)
      );
      results.push({
        case_id: item.case_id,
        producer: item.producer,
        verifier: "typescript",
        algorithm: item.algorithm,
        aead_wrapped: aeadWrapped,
        fragments: fragCount,
        wire_bytes: wireBytes,
        max_wire_frame_bytes: maxFrameBytes,
        hash_hex: Buffer.from(pkt.ndnPayloadHash).toString("hex"),
        verified_records: check.recordCount,
        verified_signatures: check.verifiedSignatures,
        ok: true,
      });
    } else if (env.kind === "enrollment_bundle") {
      const bundle = env.bundle;
      if (bundle.bundle_signature_alg !== item.algorithm) {
        throw new Error(`bundle ${item.case_id} algorithm mismatch`);
      }
      const sig = bundle.bundle_signature;
      const copy = { ...bundle };
      delete copy.bundle_signature;
      const ok = verifySig(
        bundle.bundle_signature_alg,
        item.public_key,
        Buffer.from(canonicalJson(copy), "utf8"),
        sig
      );
      if (!ok) throw new Error(`bundle ${item.case_id} signature failed`);
      results.push({
        case_id: item.case_id,
        producer: item.producer,
        verifier: "typescript",
        algorithm: bundle.bundle_signature_alg,
        aead_wrapped: aeadWrapped,
        fragments: fragCount,
        wire_bytes: wireBytes,
        max_wire_frame_bytes: maxFrameBytes,
        hash_hex: Buffer.from(pkt.ndnPayloadHash).toString("hex"),
        contains_secret_material: bundle.contains_secret_material,
        ok: true,
      });
    }
  }
  console.log(JSON.stringify({ ok: true, results }));
}

async function cmdProduce(outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-44");
  const pubB64 = publicKey.export({ format: "der", type: "spki" }).toString("base64");

  const deviceId = "ts-sensor-01";
  const keyId = "ts-mldsa-v1";
  const kInt = 5;
  const records = [];
  let prevHash = null;
  for (let i = 0; i < 5; i++) {
    const ts = `2026-12-19T08:10:${String(i * 5).padStart(2, "0")}Z`;
    const payload = { seq: i + 1, temperature_c: 23.25 + i, humidity_pct: 50 + i };
    const core = {
      device_id: deviceId,
      payload,
      prev_record_hash: prevHash,
      timestamp: ts,
    };
    const recordHash = sha256Hex(canonicalJson(core));
    const isCheckpoint = (i + 1) % kInt === 0 || i === 4;
    let signature = null;
    let signatureAlg = null;
    if (isCheckpoint) {
      signatureAlg = "ml-dsa-44";
      const sigFields = {
        ...core,
        key_id: keyId,
        record_hash: recordHash,
        signature_alg: signatureAlg,
      };
      const sigBuf = crypto.sign(
        null,
        Buffer.from(canonicalJson(sigFields), "utf8"),
        privateKey
      );
      signature = sigBuf.toString("base64");
    }
    const rec = {
      device_id: deviceId,
      key_id: keyId,
      payload,
      prev_record_hash: prevHash,
      record_hash: recordHash,
      signature,
      timestamp: ts,
      ...(signatureAlg ? { signature_alg: signatureAlg } : {}),
    };
    records.push(rec);
    prevHash = recordHash;
  }

  const envelope = {
    kind: "telemetry_chain",
    device_id: deviceId,
    batch_id: "interop-ts",
    checkpoint_interval: kInt,
    signature_alg: "ml-dsa-44",
    records,
  };
  const name = `iot/integrity/${deviceId}/chain/interop-ts`;
  const pkt = await buildResponse(name, 1, canonicalJson(envelope), "ts-interop-flow-1");
  const frags = fragmentPacket(pkt, { mtu: 1200 });
  const fragFiles = [];
  for (let i = 0; i < frags.length; i++) {
    const fp = path.join(outDir, `ts-frag-${i}.bin`);
    fs.writeFileSync(fp, frags[i]);
    fragFiles.push(fp);
  }
  const meta = {
    case_id: "ts_mldsa44_k5_chain",
    producer: "typescript",
    device_id: deviceId,
    key_id: keyId,
    algorithm: "ml-dsa-44",
    checkpoint_interval: kInt,
    public_key: pubB64,
    fragment_files: fragFiles,
    fragments: frags.length,
    wire_bytes: frags.reduce((a, b) => a + b.length, 0),
    hash_hex: Buffer.from(await contentHash(name)).toString("hex"),
  };
  console.log(JSON.stringify(meta));
}

const [mode, arg] = process.argv.slice(2);
if (mode === "verify") {
  await cmdVerify(arg);
} else if (mode === "produce") {
  await cmdProduce(arg);
} else {
  console.error("Usage: node verify_and_sign.mjs <verify|produce> <path>");
  process.exit(2);
}
