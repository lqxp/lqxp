// Runs the qxp-vectors suites as WebAssembly in a module Web Worker (where
// the web client runs qxp-core) in headless Chromium and Firefox.
//   node scripts/vectors/browsers.mjs <pkg dir>
// Playwright is imported from QXP_PLAYWRIGHT (path to its package
// directory) or else resolved as "playwright".
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { checkReport } from "./expected.mjs";

const pkg = resolve(process.argv[2] ?? "target/vectors-pkg");
const pw = await import(process.env.QXP_PLAYWRIGHT ? pathToFileURL(join(process.env.QXP_PLAYWRIGHT, "index.mjs")).href : "playwright");

const pages = {
  "/index.html": [
    "text/html",
    `<!doctype html><meta charset="utf-8"><title>qxp-vectors</title><script type="module">
const w = new Worker("/worker.js", { type: "module" });
window.result = new Promise((ok, fail) => { w.onmessage = (e) => ok(e.data); w.onerror = (e) => fail(String(e.message)); });
</script>`,
  ],
  "/worker.js": [
    "text/javascript",
    `import init, { runAll } from "/pkg/qxp_vectors.js";
await init({ module_or_path: "/pkg/qxp_vectors_bg.wasm" });
postMessage(runAll());`,
  ],
};
const types = { ".js": "text/javascript", ".wasm": "application/wasm" };

const server = createServer(async (req, res) => {
  const path = new URL(req.url, "http://127.0.0.1").pathname;
  try {
    if (pages[path]) {
      res.writeHead(200, { "content-type": pages[path][0] });
      return res.end(pages[path][1]);
    }
    const name = path.startsWith("/pkg/") ? path.slice(5) : null;
    if (name !== "qxp_vectors.js" && name !== "qxp_vectors_bg.wasm") throw new Error("not found");
    res.writeHead(200, { "content-type": types[name.slice(name.lastIndexOf("."))] });
    res.end(await readFile(join(pkg, name)));
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const url = `http://127.0.0.1:${server.address().port}/index.html`;

let problems = 0;
for (const name of ["chromium", "firefox"]) {
  const browser = await pw[name].launch();
  try {
    const page = await browser.newPage();
    page.on("pageerror", (e) => console.log(`${name} page error: ${e.message}`));
    const started = Date.now();
    await page.goto(url);
    const report = JSON.parse(await page.evaluate(() => window.result));
    problems += checkReport(`${name}-${browser.version()} ${report.target}`, report);
    console.log(`${name}: ${((Date.now() - started) / 1000).toFixed(1)} s`);
  } catch (e) {
    console.log(`${name}: ${e.message}`);
    problems += 1;
  } finally {
    await browser.close();
  }
}
server.close();
console.log(`browsers: ${problems} problem(s)`);
process.exit(problems === 0 ? 0 : 1);
