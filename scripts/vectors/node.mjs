// Runs the qxp-vectors suites as WebAssembly under Node.
//   node scripts/vectors/node.mjs <pkg dir from wasm-bindgen --target web>
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { checkReport } from "./expected.mjs";

const pkg = resolve(process.argv[2] ?? "target/vectors-pkg");
const wasm = await import(join(pkg, "qxp_vectors.js"));
wasm.initSync({ module: readFileSync(join(pkg, "qxp_vectors_bg.wasm")) });
const started = Date.now();
const report = JSON.parse(wasm.runAll());
const problems = checkReport(`node-${process.version} ${report.target}`, report);
console.log(`node: ${((Date.now() - started) / 1000).toFixed(1)} s, ${problems} problem(s)`);
process.exit(problems === 0 ? 0 : 1);
