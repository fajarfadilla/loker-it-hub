#!/usr/bin/env node
/**
 * Self-contained CLI to inspect and update the AES-256-GCM encrypted index.html
 * without storing plaintext job data or passwords in the public repository.
 *
 * Usage:
 *   HUB_PASSWORD="<pw>" node scripts/hub_tool.js export /tmp/existing_jobs.json
 *   HUB_PASSWORD="<pw>" node scripts/hub_tool.js append /tmp/new_jobs.json
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execSync } = require("child_process");

const REPO_DIR = path.resolve(__dirname, "..");
const INDEX_PATH = path.join(REPO_DIR, "index.html");
const PASSWORD = process.env.HUB_PASSWORD;

if (!PASSWORD) {
  console.error("Error: HUB_PASSWORD env var is required.");
  process.exit(1);
}

const [cmd, argPath] = process.argv.slice(2);
if (!["export", "append"].includes(cmd) || !argPath) {
  console.error("Usage: HUB_PASSWORD=... node scripts/hub_tool.js <export|append> <json_path>");
  process.exit(1);
}

async function decryptIndex(lockHtml) {
  const m = lockHtml.match(/<script id="enc-payload" type="application\/json">([\s\S]*?)<\/script>/);
  if (!m) throw new Error("enc-payload script tag not found in index.html");
  const payload = JSON.parse(m[1]);
  const { webcrypto } = crypto;
  const baseKey = await webcrypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(PASSWORD),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const decKey = await webcrypto.subtle.deriveKey(
    { name: "PBKDF2", salt: Buffer.from(payload.salt, "base64"), iterations: payload.iter, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plainBuf = await webcrypto.subtle.decrypt(
    { name: "AES-GCM", iv: Buffer.from(payload.iv, "base64") },
    decKey,
    Buffer.from(payload.ct, "base64")
  );
  return new TextDecoder().decode(plainBuf);
}

function extractJobs(appHtml) {
  const m = appHtml.match(/const JOBS = (\[[\s\S]*?\]);/);
  if (!m) throw new Error("const JOBS = [...]; not found inside decrypted HTML");
  // Unescape escaped closing tags if any
  const rawJson = m[1].replace(/<\\\//g, "</");
  return JSON.parse(rawJson);
}

async function main() {
  const lockHtml = fs.readFileSync(INDEX_PATH, "utf8");
  let appHtml = await decryptIndex(lockHtml);
  const jobs = extractJobs(appHtml);

  if (cmd === "export") {
    fs.writeFileSync(argPath, JSON.stringify(jobs, null, 2), "utf8");
    const fajarCount = jobs.filter((j) => j.profile === "fajar").length;
    const rahmatCount = jobs.filter((j) => j.profile === "rahmat").length;
    console.log(JSON.stringify({ ok: true, action: "export", totalCount: jobs.length, fajarCount, rahmatCount, outPath: argPath }));
    return;
  }

  // cmd === "append"
  const incoming = JSON.parse(fs.readFileSync(argPath, "utf8"));
  if (!Array.isArray(incoming)) throw new Error("new_jobs JSON must be an array");

  const existingUrls = new Set(jobs.map((j) => String(j.url || "").replace(/\/+$/, "").toLowerCase()));
  let added = 0;
  for (const item of incoming) {
    const norm = String(item.url || "").replace(/\/+$/, "").toLowerCase();
    if (!norm || existingUrls.has(norm)) continue;
    jobs.push(item);
    existingUrls.add(norm);
    added++;
  }

  jobs.forEach((j, i) => { j.id = i + 1; });
  const totalCount = jobs.length;
  const emailCount = jobs.filter((j) => !!j.email).length;
  const todayLabel = new Date().toLocaleDateString("id-ID", {
    day: "numeric",
    month: "short",
    year: "numeric",
    timeZone: "Asia/Jakarta"
  });

  appHtml = appHtml.replace(/<title>Master Hub \d+ Loker/g, `<title>Master Hub ${totalCount} Loker`);
  appHtml = appHtml.replace(/Master Hub \d+ Loker — Filter Profil CV/g, `Master Hub ${totalCount} Loker — Filter Profil CV`);
  appHtml = appHtml.replace(/Master Hub · [^<]+<\/span>/g, `Master Hub · ${todayLabel}</span>`);
  appHtml = appHtml.replace(/\d+ Email Resmi Terverifikasi/g, `${emailCount} Email Resmi Terverifikasi`);
  appHtml = appHtml.replace(/Menampilkan \d+ dari \d+ lowongan/g, `Menampilkan ${totalCount} dari ${totalCount} lowongan`);

  const jobsJson = JSON.stringify(jobs).replace(/<\//g, "<\\/");
  appHtml = appHtml.replace(/const JOBS = \[[\s\S]*?\];/, () => `const JOBS = ${jobsJson};`);

  // Validate inline JS syntax of the main app script
  const scriptMatches = [...appHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  if (scriptMatches.length === 0) throw new Error("No inline script found");
  for (let i = 0; i < scriptMatches.length; i++) {
    const tmpJs = `/tmp/check_hub_script_${i}.js`;
    fs.writeFileSync(tmpJs, scriptMatches[i][1], "utf8");
    execSync(`node --check ${tmpJs}`, { stdio: "inherit" });
    fs.unlinkSync(tmpJs);
  }

  // Re-encrypt with AES-256-GCM + PBKDF2-SHA256 (200k iterations)
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(Buffer.from(PASSWORD, "utf8"), salt, 200000, 32, "sha256");
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(Buffer.from(appHtml, "utf8")), cipher.final()]);
  const combined = Buffer.concat([enc, cipher.getAuthTag()]);
  const payload = { v: 1, iter: 200000, salt: salt.toString("base64"), iv: iv.toString("base64"), ct: combined.toString("base64") };

  const nextLock = lockHtml.replace(
    /<script id="enc-payload" type="application\/json">[\s\S]*?<\/script>/,
    () => `<script id="enc-payload" type="application/json">${JSON.stringify(payload)}</script>`
  );

  // Verify round-trip decryption and zero plaintext leakage before writing
  const verifyPlain = await decryptIndex(nextLock);
  if (verifyPlain !== appHtml) throw new Error("WebCrypto round-trip verification failed");
  if (nextLock.includes("Rahmat Fauzan") || nextLock.includes("Ajaib Group")) {
    throw new Error("Plaintext leakage detected!");
  }

  fs.writeFileSync(INDEX_PATH, nextLock, "utf8");
  console.log(JSON.stringify({
    ok: true,
    action: "append",
    added,
    totalCount,
    emailCount,
    encryptedBytes: Buffer.byteLength(nextLock, "utf8")
  }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
