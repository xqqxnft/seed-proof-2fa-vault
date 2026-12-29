// Compile script (solc 0.8.28, viaIR). Recurses into contracts/vendor for the vendored ZKNox ETHFALCON verifier.
// Copyright (c) 2026 XQ. All Rights Reserved.
import solc from "solc";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const dir = path.join(root, "contracts");
const sources: Record<string, { content: string }> = {};
function walk(d: string) {
  for (const f of fs.readdirSync(d)) {
    const p = path.join(d, f);
    if (fs.statSync(p).isDirectory()) walk(p);
    else if (f.endsWith(".sol")) sources[path.relative(dir, p).split(path.sep).join("/")] = { content: fs.readFileSync(p, "utf8") };
  }
}
walk(dir);
// Upstream import paths of the vendored verifier, resolved to contracts/vendor/* (files themselves unmodified).
function findImports(p: string) {
  for (const cand of [p, "vendor/" + p]) if (sources[cand]) return { contents: sources[cand].content };
  const f = path.join(dir, p);
  if (fs.existsSync(f)) return { contents: fs.readFileSync(f, "utf8") };
  return { error: "not found: " + p };
}
const input = { language: "Solidity", sources, settings: { optimizer: { enabled: true, runs: 50 }, viaIR: true, evmVersion: "paris", outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object", "evm.bytecode.linkReferences"] } } } };
const out = JSON.parse(solc.compile(JSON.stringify(input), { import: findImports }));
const errs = (out.errors ?? []).filter((e: any) => e.severity === "error");
const warns = (out.errors ?? []).filter((e: any) => e.severity !== "error");
for (const w of warns) console.log("warning:", w.formattedMessage);
if (errs.length) { for (const e of errs) console.error(e.formattedMessage); process.exit(1); }
fs.mkdirSync(path.join(root, "artifacts"), { recursive: true });
for (const file of Object.keys(out.contracts)) for (const name of Object.keys(out.contracts[file])) {
  const c = out.contracts[file][name];
  fs.writeFileSync(path.join(root, "artifacts", name + ".json"), JSON.stringify({ contractName: name, compiler: solc.version(), abi: c.abi, bytecode: "0x" + c.evm.bytecode.object, linkReferences: c.evm.bytecode.linkReferences, deployedBytecode: "0x" + c.evm.deployedBytecode.object }, null, 2));
  console.log(`Compiled ${name} with solc ${solc.version()} — 0 errors, bytecode ${c.evm.bytecode.object.length / 2} bytes, deployed ${c.evm.deployedBytecode.object.length / 2} bytes`);
}
console.log(`Warnings: ${warns.length}`);
