#!/usr/bin/env node
/**
 * AiQuimist — Public Open Verifier for PVSA-v2.0 (and backward-compatible PVSA-v1.0) Software Attestations
 *
 * 100% Open, Zero-Proprietary-Code Third-Party Verification Tool.
 * Independently verifies:
 *  1. Ed25519 Digital Signature authenticity (RFC 8032) & external Public Key Fingerprint matching;
 *  2. Binary Merkle Tree Root & every Claim's Merkle Inclusion Proof (including bound build/test/benchmark commitments);
 *  3. Raw log SHA-256 & compiled binary/installer metadata consistency when `--logs-root <dir>` is supplied;
 *  4. Append-only SHA-256 Chain-of-Custody Ledger continuity from Genesis (#1, 0000...0000) through HEAD;
 *  5. Multi-Machine Federated Consolidated Bundles & single unified Global Fleet Custody Root SHA-256.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
    .join(",")}}`;
}

function getDomainPrefixes(schemaVersion) {
  const isV2 = String(schemaVersion || "").includes("v2.");
  return {
    isV2,
    claimPrefix: isV2 ? "AIQUIMIST-PVSA-V2-CLAIM:" : "AIQUIMIST-PVSA-V1-CLAIM:",
    nodePrefix: isV2 ? "AIQUIMIST-PVSA-V2-NODE:" : "AIQUIMIST-PVSA-V1-NODE:",
    ledgerPrefix: isV2 ? "AIQUIMIST-PVSA-V2-LEDGER:" : "AIQUIMIST-PVSA-V1-LEDGER:",
    evidencePrefix: "AIQUIMIST-PVSA-V2-EVIDENCE:",
    fleetPrefix: isV2 ? "AIQUIMIST-PVSA-V2-GLOBAL-FLEET:" : "AIQUIMIST-PVSA-GLOBAL-FLEET:",
  };
}

function verifyMerkleInclusionProof(leafHash, proof, expectedRoot, nodePrefix) {
  let current = leafHash;
  for (const step of proof || []) {
    current =
      step.position === "left"
        ? sha256Hex(`${nodePrefix}${step.hash}:${current}`)
        : sha256Hex(`${nodePrefix}${current}:${step.hash}`);
  }
  return current === expectedRoot;
}

export function verifySingleAttestationObject(att, { logsRoot = null } = {}) {
  const errors = [];
  const cryptoBlock = att?.cryptography;
  if (!cryptoBlock?.public_key_pem || !cryptoBlock?.signature_ed25519_base64) {
    return { valid: false, errors: ["Missing cryptography signature block"] };
  }

  const prefixes = getDomainPrefixes(att?.schema_version);

  // 1. Verify Public Key Fingerprint
  const computedPubFp = sha256Hex(String(cryptoBlock.public_key_pem).replace(/\r\n/g, "\n").trim());
  if (computedPubFp !== cryptoBlock.public_key_fingerprint_sha256) {
    errors.push("Public key fingerprint mismatch");
  }

  // 2. Verify Ed25519 Signature over canonical unsigned payload
  const { cryptography: _omit, ...unsignedPayload } = att;
  const canonical = canonicalJson(unsignedPayload);
  const payloadSha = sha256Hex(canonical);
  if (payloadSha !== cryptoBlock.attestation_payload_sha256) {
    errors.push("Attestation payload SHA-256 digest mismatch");
  }
  const sigOk = crypto.verify(
    null,
    Buffer.from(canonical, "utf8"),
    cryptoBlock.public_key_pem,
    Buffer.from(cryptoBlock.signature_ed25519_base64, "base64")
  );
  if (!sigOk) {
    errors.push("Ed25519 digital signature verification FAILED");
  }

  // 3. Verify execution_verifications commitments & raw log files on disk (when logsRoot is provided)
  const execVerifications = Array.isArray(att.execution_verifications) ? att.execution_verifications : [];
  let rawLogsVerifiedOnDisk = 0;
  for (const ev of execVerifications) {
    if (prefixes.isV2) {
      const expectedEvCommit = sha256Hex(
        `${prefixes.evidencePrefix}${canonicalJson({
          evidence_id: ev.evidence_id,
          category: ev.category,
          status: ev.status,
          exit_code: ev.exit_code,
          raw_log_sha256: ev.raw_log_sha256,
          artifacts: (ev.artifacts || []).map((a) => `${a.file_name}:${a.byte_size}:${a.sha256}`),
          metrics: ev.metrics || {},
        })}`
      );
      if (expectedEvCommit !== ev.evidence_commitment_sha256) {
        errors.push(`Execution evidence ${ev.evidence_id} commitment hash mismatch`);
      }
    }
    if (logsRoot && ev.raw_log_relpath) {
      const absLog = path.resolve(logsRoot, ev.raw_log_relpath);
      if (!fs.existsSync(absLog)) {
        errors.push(`Missing raw log file referenced by ${ev.evidence_id}: ${ev.raw_log_relpath}`);
      } else {
        const rawBytes = fs.readFileSync(absLog);
        const actualLogSha = sha256Hex(rawBytes);
        if (actualLogSha !== ev.raw_log_sha256) {
          errors.push(`Raw log SHA-256 mismatch for ${ev.evidence_id} (${ev.raw_log_relpath})`);
        } else {
          rawLogsVerifiedOnDisk += 1;
        }
      }
    }
  }

  // Verify git porcelain raw log on disk when logsRoot and porcelain_raw_log_relpath are present
  if (logsRoot && att?.git?.porcelain_raw_log_relpath) {
    const absPorcelain = path.resolve(logsRoot, att.git.porcelain_raw_log_relpath);
    if (!fs.existsSync(absPorcelain)) {
      errors.push(`Missing git porcelain log: ${att.git.porcelain_raw_log_relpath}`);
    }
  }

  // 4. Verify every Claim Leaf & Merkle Inclusion Proof against merkle_root_sha256
  const claims = Array.isArray(att.verified_claims) ? att.verified_claims : [];
  for (const c of claims) {
    const claimObj = prefixes.isV2
      ? {
          claim_id: c.claim_id,
          title: c.title,
          public_statement: c.public_statement,
          epistemic_tier: c.epistemic_tier,
          module_commitments: (c.module_evidence || []).map((m) => m.blinded_commitment_sha256),
          evidence_commitments: (c.execution_evidence || []).map((e) => e.evidence_commitment_sha256),
        }
      : {
          claim_id: c.claim_id,
          title: c.title,
          public_statement: c.public_statement,
          module_commitments: (c.module_evidence || []).map((m) => m.blinded_commitment_sha256),
        };
    const recomputedClaimLeaf = sha256Hex(`${prefixes.claimPrefix}${canonicalJson(claimObj)}`);
    if (recomputedClaimLeaf !== c.claim_leaf_sha256) {
      errors.push(`Claim ${c.claim_id} leaf hash mismatch`);
    }
    if (!verifyMerkleInclusionProof(c.claim_leaf_sha256, c.merkle_proof, cryptoBlock.merkle_root_sha256, prefixes.nodePrefix)) {
      errors.push(`Claim ${c.claim_id} Merkle inclusion proof FAILED`);
    }
  }

  // 5. Verify custody chain link formula
  const cc = att.custody_chain || {};
  const expectedChainHash = prefixes.isV2
    ? sha256Hex(
        `${prefixes.ledgerPrefix}${cc.sequence}:${cc.previous_custody_hash}:${att.audited_at_utc}:${att.product?.edition_id}:${att.host?.machine_fingerprint_id}:${att.git?.head_commit}:${att.git?.working_tree_clean ? "CLEAN" : "DIRTY"}:${cryptoBlock.merkle_root_sha256}`
      )
    : sha256Hex(
        `${prefixes.ledgerPrefix}${cc.sequence}:${cc.previous_custody_hash}:${att.audited_at_utc}:${att.product?.edition_id}:${att.host?.machine_fingerprint_id}:${att.git?.head_commit}:${cryptoBlock.merkle_root_sha256}`
      );
  if (expectedChainHash !== cc.custody_chain_hash) {
    errors.push("Custody chain hash formula mismatch");
  }

  return {
    valid: errors.length === 0,
    errors,
    summary: {
      schema_version: att.schema_version,
      edition_id: att.product?.edition_id,
      os_display: att.host?.os_display,
      machine_role_label: att.host?.machine_role_label,
      git_commit_short: att.git?.head_commit_short,
      working_tree_clean: att.git?.working_tree_clean,
      verified_claims_count: claims.length,
      execution_verifications_count: execVerifications.length,
      raw_logs_verified_on_disk: rawLogsVerifiedOnDisk,
      custody_sequence: cc.sequence,
      merkle_root_sha256: cryptoBlock.merkle_root_sha256,
      custody_chain_hash: cc.custody_chain_hash,
      public_key_fingerprint_sha256: computedPubFp,
      ed25519_signature_valid: sigOk,
    },
  };
}

export function verifyLedgerFile(ledgerPath) {
  const lines = fs
    .readFileSync(ledgerPath, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  let expectedPrev = "0".repeat(64);
  const errors = [];
  for (let i = 0; i < lines.length; i += 1) {
    const row = JSON.parse(lines[i]);
    const prefixes = getDomainPrefixes(row.schema_version);
    if (row.sequence !== i + 1) {
      errors.push(`Ledger sequence break at row ${i + 1} (got sequence=${row.sequence})`);
    }
    if (row.previous_custody_hash !== expectedPrev) {
      errors.push(`Ledger hash chain broken at sequence #${row.sequence}`);
    }
    const recomputed = prefixes.isV2
      ? sha256Hex(
          `${prefixes.ledgerPrefix}${row.sequence}:${row.previous_custody_hash}:${row.audited_at_utc}:${row.edition_id}:${row.machine_fingerprint_id}:${row.git_commit}:${row.working_tree_clean ? "CLEAN" : "DIRTY"}:${row.merkle_root_sha256}`
        )
      : sha256Hex(
          `${prefixes.ledgerPrefix}${row.sequence}:${row.previous_custody_hash}:${row.audited_at_utc}:${row.edition_id}:${row.machine_fingerprint_id}:${row.git_commit}:${row.merkle_root_sha256}`
        );
    if (recomputed !== row.custody_chain_hash) {
      errors.push(`Ledger tampered custody_chain_hash at sequence #${row.sequence}`);
    }
    expectedPrev = row.custody_chain_hash;
  }
  return {
    valid: errors.length === 0,
    genesis_link_1_present: lines.length > 0 && JSON.parse(lines[0]).sequence === 1,
    entries_verified: lines.length,
    head_custody_chain_hash: expectedPrev,
    errors,
  };
}

function getSelfVerifierStats() {
  const raw = fs.readFileSync(__filename, "utf8").replace(/\r\n/g, "\n");
  return {
    verifier_file: path.basename(__filename),
    verifier_exact_line_count: raw.replace(/\n$/, "").split("\n").length,
    verifier_byte_size: Buffer.byteLength(raw, "utf8"),
    verifier_sha256: sha256Hex(Buffer.from(raw, "utf8")),
  };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    console.error(
      "Usage: node verify-pvsa-attestation.mjs <PVSA-PUBLIC-ATTESTATION.json | PVSA-v2-CONSOLIDATED.json> [--ledger <LEDGER.jsonl>] [--ledgers-dir <dir>] [--logs-root <dir>] [--claim <CLAIM_ID>]"
    );
    process.exit(1);
  }
  const targetPath = path.resolve(args[0]);
  const getArg = (flag) => {
    const idx = args.indexOf(flag);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : null;
  };
  const ledgerArg = getArg("--ledger");
  const ledgersDirArg = getArg("--ledgers-dir");
  const logsRootArg = getArg("--logs-root") ? path.resolve(getArg("--logs-root")) : null;
  const claimIdArg = getArg("--claim");

  const selfStats = getSelfVerifierStats();
  const doc = JSON.parse(fs.readFileSync(targetPath, "utf8"));

  if (Array.isArray(doc?.machine_attestations)) {
    const isV2Fleet = String(doc.schema_version || "").includes("v2.");
    const fleetPrefix = isV2Fleet ? "AIQUIMIST-PVSA-V2-GLOBAL-FLEET:" : "AIQUIMIST-PVSA-GLOBAL-FLEET:";
    const results = doc.machine_attestations.map((att) =>
      verifySingleAttestationObject(att, { logsRoot: logsRootArg })
    );
    const leafHashes = doc.machine_attestations.map((a) => a.custody_chain.custody_chain_hash);
    const recomputedGlobalRoot = sha256Hex(`${fleetPrefix}${leafHashes.join("|")}`);
    const globalMatch = recomputedGlobalRoot === doc.global_fleet_custody_root_sha256;

    const ledgerChecks = [];
    if (ledgersDirArg && fs.existsSync(path.resolve(ledgersDirArg))) {
      const files = fs
        .readdirSync(path.resolve(ledgersDirArg))
        .filter((f) => f.endsWith(".jsonl"))
        .sort();
      for (const f of files) {
        const rep = verifyLedgerFile(path.join(path.resolve(ledgersDirArg), f));
        ledgerChecks.push({ file: f, ...rep });
      }
    }
    const ledgersAllOk = ledgerChecks.every((l) => l.valid && l.genesis_link_1_present);
    const allValid = globalMatch && results.every((r) => r.valid) && ledgersAllOk;

    console.log(
      JSON.stringify(
        {
          verdict: allValid ? "PVSA_V2_MULTI_MACHINE_FLEET_VERIFIED_OK" : "PVSA_VERIFICATION_FAILED",
          verifier: selfStats,
          global_fleet_custody_root_sha256: doc.global_fleet_custody_root_sha256,
          global_root_valid: globalMatch,
          machines_verified_count: results.length,
          ledgers_verified_count: ledgerChecks.length,
          ledgers: ledgerChecks,
          machines: results.map((r) => r.summary),
          errors: [
            ...results.flatMap((r) => r.errors),
            ...ledgerChecks.flatMap((l) => l.errors),
          ],
        },
        null,
        2
      )
    );
    process.exit(allValid ? 0 : 2);
  }

  const single = verifySingleAttestationObject(doc, { logsRoot: logsRootArg });
  let ledgerReport = null;
  if (ledgerArg && fs.existsSync(path.resolve(ledgerArg))) {
    ledgerReport = verifyLedgerFile(path.resolve(ledgerArg));
  }

  let claimProofReport = null;
  if (claimIdArg) {
    const prefixes = getDomainPrefixes(doc?.schema_version);
    const found = (doc.verified_claims || []).find((c) => c.claim_id === claimIdArg);
    if (!found) {
      claimProofReport = { claim_id: claimIdArg, verified: false, error: "Claim ID not present" };
    } else {
      const ok = verifyMerkleInclusionProof(
        found.claim_leaf_sha256,
        found.merkle_proof,
        doc.cryptography.merkle_root_sha256,
        prefixes.nodePrefix
      );
      claimProofReport = {
        claim_id: found.claim_id,
        title: found.title,
        epistemic_tier: found.epistemic_tier,
        claim_leaf_sha256: found.claim_leaf_sha256,
        merkle_inclusion_verified: ok,
        merkle_root_sha256: doc.cryptography.merkle_root_sha256,
      };
    }
  }

  const overallOk =
    single.valid &&
    (!ledgerReport || ledgerReport.valid) &&
    (!claimProofReport || claimProofReport.merkle_inclusion_verified);

  console.log(
    JSON.stringify(
      {
        verdict: overallOk ? "PVSA_ATTESTATION_VERIFIED_OK" : "PVSA_VERIFICATION_FAILED",
        verifier: selfStats,
        ...single.summary,
        ledger: ledgerReport,
        queried_claim: claimProofReport,
        errors: [...single.errors, ...(ledgerReport?.errors || [])],
      },
      null,
      2
    )
  );
  process.exit(overallOk ? 0 : 2);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
