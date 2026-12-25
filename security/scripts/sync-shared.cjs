#!/usr/bin/env node
"use strict";

/**
 * Synchronizes or verifies byte-for-byte parity of shared assets (`engines/`, root license/harness docs,
 * and `scripts/triage-diff*.cjs`) from `security` -> `security-delegate`, removing stale files and
 * rejecting/unlinking symlinks so the two skills never drift or write through symlink targets.
 *
 * Usage:
 *   node sync-shared.cjs --apply   # Copy shared files & prune stale files in security-delegate
 *   node sync-shared.cjs --check   # Exit 0 if in sync, exit 1 if any difference exists
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const SRC_SKILL = path.resolve(__dirname, "..");
const DST_SKILL = path.resolve(SRC_SKILL, "..", "security-delegate");
const SHARED_DIRS = ["engines"];
const SHARED_FILES = [
  "LICENSE",
  "NOTICE.md",
  "HARNESSES.md",
  "CLAUDE.md",
  "AGENTS.md",
  "scripts/triage-diff.cjs",
  "scripts/triage-diff.test.cjs",
];
const IGNORED_FILES = new Set([".DS_Store", "Thumbs.db"]);

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function listTree(rootDir, relDir, map = new Map()) {
  const fullDir = path.join(rootDir, relDir);
  if (!fs.existsSync(fullDir)) return map;
  for (const entry of fs.readdirSync(fullDir, { withFileTypes: true })) {
    if (IGNORED_FILES.has(entry.name)) continue;
    const rel = path.join(relDir, entry.name).split(path.sep).join("/");
    const full = path.join(rootDir, rel);
    if (entry.isSymbolicLink()) map.set(rel, `symlink:${fs.readlinkSync(full)}`);
    else if (entry.isDirectory()) listTree(rootDir, rel, map);
    else if (entry.isFile()) map.set(rel, sha256(full));
  }
  return map;
}

function collectMap(skillDir) {
  const map = new Map();
  for (const d of SHARED_DIRS) listTree(skillDir, d, map);
  for (const f of SHARED_FILES) {
    const full = path.join(skillDir, f);
    let st;
    try { st = fs.lstatSync(full); } catch (_) { continue; }
    if (st.isSymbolicLink()) map.set(f, `symlink:${fs.readlinkSync(full)}`);
    else if (st.isFile()) map.set(f, sha256(full));
  }
  return map;
}

function pruneEmptyDirs(dir, stopAt) {
  if (!fs.existsSync(dir) || path.resolve(dir) === path.resolve(stopAt)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) pruneEmptyDirs(path.join(dir, entry.name), stopAt);
  }
  const remaining = fs.readdirSync(dir);
  if (remaining.every((name) => IGNORED_FILES.has(name))) {
    for (const name of remaining) fs.rmSync(path.join(dir, name), { force: true });
    fs.rmdirSync(dir);
  }
}

function main() {
  const mode = process.argv[2] || "--check";
  if (mode !== "--apply" && mode !== "--check") {
    console.error("Usage: node sync-shared.cjs [--apply | --check]");
    process.exit(2);
  }
  if (!fs.existsSync(DST_SKILL)) {
    console.error(`Target skill directory not found: ${DST_SKILL}`);
    process.exit(2);
  }

  const srcMap = collectMap(SRC_SKILL);
  const dstMap = collectMap(DST_SKILL);

  for (const [rel, val] of srcMap.entries()) {
    if (val.startsWith("symlink:")) {
      console.error(`Refusing to sync symlink from source skill: ${rel} (${val})`);
      process.exit(2);
    }
  }

  const diffs = [];
  for (const rel of dstMap.keys()) {
    if (!srcMap.has(rel)) diffs.push({ type: "stale", rel });
  }
  for (const [rel, hash] of srcMap.entries()) {
    if (dstMap.get(rel) !== hash) diffs.push({ type: dstMap.has(rel) ? "modified" : "missing", rel });
  }

  if (mode === "--check") {
    if (diffs.length > 0) {
      console.error(`Parity check FAILED (${diffs.length} difference(s)):`);
      for (const d of diffs.slice(0, 25)) console.error(`  [${d.type}] ${d.rel}`);
      process.exit(1);
    }
    console.log(`Parity check OK: ${srcMap.size} shared files match byte-for-byte.`);
    return;
  }

  // Delete all stale entries first so file->directory replacements never fail with EEXIST.
  let copied = 0;
  let removed = 0;
  for (const d of diffs.filter((x) => x.type === "stale")) {
    fs.rmSync(path.join(DST_SKILL, d.rel), { recursive: true, force: true });
    removed += 1;
  }
  for (const d of diffs.filter((x) => x.type !== "stale")) {
    const srcFile = path.join(SRC_SKILL, d.rel);
    const dstFile = path.join(DST_SKILL, d.rel);
    fs.mkdirSync(path.dirname(dstFile), { recursive: true });
    try {
      const dstSt = fs.lstatSync(dstFile);
      if (dstSt.isSymbolicLink() || dstSt.isDirectory()) {
        fs.rmSync(dstFile, { recursive: true, force: true });
      }
    } catch (_) {}
    fs.copyFileSync(srcFile, dstFile);
    fs.chmodSync(dstFile, fs.statSync(srcFile).mode);
    copied += 1;
  }
  for (const d of SHARED_DIRS) pruneEmptyDirs(path.join(DST_SKILL, d), DST_SKILL);
  console.log(`Sync complete: ${copied} copied/updated, ${removed} stale removed (${srcMap.size} total shared files).`);
}

main();
