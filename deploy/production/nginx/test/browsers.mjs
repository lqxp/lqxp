// Run by run.sh. Stands in for `qxp` behind nginx, then opens the page and the
// WebSocket in Firefox and Chromium: at first, after every connection was cut,
// and when a kept connection turns out dead at the next request (a restarted
// request is where Firefox 150 and older leaves ML-KEM out).
import { createHash, X509Certificate } from "node:crypto";
import { createSocket } from "node:dgram";
import { readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { connect, createServer as createTcp } from "node:net";
import { chromium, firefox } from "/node_modules/playwright-core/index.mjs";

// `qxp`: a page and a WebSocket that says one word.
createServer((_, res) => res.setHeader("content-type", "text/html").end("<!doctype html><title>qxp</title>ok"))
  .on("upgrade", (req, socket) => {
    const accept = createHash("sha1").update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
    socket.on("error", () => {});
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    socket.write(Buffer.from([0x81, 2, 0x6f, 0x6b]));
  })
  .listen(8090);

// Its name server: every name is this pod (A), nothing else exists.
const dns = createSocket("udp4");
dns.on("message", (q, from) => {
  let end = 12;
  while (q[end]) end += q[end] + 1;
  end += 5;
  const a = q.readUInt16BE(end - 4) === 1;
  const head = Buffer.from([q[0], q[1], 0x81, 0x80, 0, 1, 0, a ? 1 : 0, 0, 0, 0, 0]);
  const answer = a ? Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 127, 0, 0, 1]) : Buffer.alloc(0);
  dns.send(Buffer.concat([head, q.subarray(12, end), answer]), from.port, from.address);
});
await new Promise((done) => dns.bind(53, "127.0.0.1", done));

// The line between browser and server, which can be cut.
const line = new Set();
createTcp((client) => {
  const server = connect(443, "127.0.0.1");
  const pair = { cut: () => (client.resetAndDestroy(), server.destroy()), dead: false };
  line.add(pair);
  client.on("data", (d) => (pair.dead ? pair.cut() : server.write(d)));
  server.on("data", (d) => client.write(d));
  for (const [s, other] of [[client, server], [server, client]]) {
    s.on("error", () => other.destroy());
    s.on("close", () => (line.delete(pair), other.destroy()));
  }
}).listen(8443);

const failures = [];
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failures.push(what);
};
const spki = createHash("sha256").update(new X509Certificate(readFileSync("/tls/fullchain.pem")).publicKey.export({ type: "spki", format: "der" })).digest("base64");
process.env.PLAYWRIGHT_FIREFOX_POLICIES_JSON = "/tmp/policies.json";
writeFileSync("/tmp/policies.json", JSON.stringify({ policies: { Certificates: { Install: ["/tls/ca.pem"] } } }));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const socket = () => new Promise((done) => {
  const ws = new WebSocket(`wss://${location.host}/v2/poste/feed${location.search}`);
  ws.onmessage = () => done("open");
  ws.onclose = (e) => done(`closed ${e.code}`);
  setTimeout(() => done("no answer"), 10_000);
});
console.log("ready");
const up = () => new Promise((done) => connect(443, "127.0.0.1", () => done(true)).on("error", () => done(false)));
for (let i = 0; i < 60 && !(await up()); i++) await sleep(500);
await sleep(1000);
for (const [name, kind, options] of [["firefox", firefox, {}], ["chromium", chromium, { args: [`--ignore-certificate-errors-spki-list=${spki}`] }]]) {
  const browser = await kind.launch({ headless: true, timeout: 60_000, ...options });
  const who = `${name} ${browser.version()}`;
  try {
    const page = await browser.newPage();
    const visit = async (step, load, mayFail = false) => {
      let status;
      try { status = (await load()).status(); } catch (e) { status = String(e).split("\n")[0]; }
      if (status !== 200 && mayFail) return console.log(`known ${who}, ${step}: page ${status}`);
      check(status === 200, `${who}, ${step}: page ${status}`);
      if (status !== 200) return;
      const got = await page.evaluate(socket);
      check(got === "open", `${who}, ${step}: WebSocket ${got}`);
    };
    await visit("first visit", () => page.goto(`https://chat.test:8443/app/?${name}`, { timeout: 20_000 }));
    for (const pair of line) pair.cut();
    await sleep(500);
    await visit("reload after a cut", () => page.reload({ timeout: 20_000 }));
    for (const pair of line) pair.dead = true;
    // Firefox up to 150 asks again without ML-KEM and is refused, never served
    // without it: that one reload fails. The next one must work.
    const old = name === "firefox" && parseInt(browser.version(), 10) <= 150;
    await visit("reload on a dead connection", () => page.reload({ timeout: 20_000 }), old);
    await visit("the reload after that", () => page.reload({ timeout: 20_000 }));
  } finally {
    await browser.close();
  }
  await sleep(500);
  const log = readFileSync("/log/access", "utf8").split("\n").filter((l) => l.endsWith(`?${name}`));
  for (const [what, some] of [["page", log.filter((l) => l.includes(" /app/"))], ["WebSocket", log.filter((l) => l.includes(" 101 "))]]) {
    const groups = [...new Set(some.map((l) => l.split(" ").slice(0, 2).join(" over ")))];
    check(groups.length > 0 && groups.every((g) => g.startsWith("X25519MLKEM768 ")), `${who}, group of the ${what}, ${some.length} times: ${groups.join(", ") || "none"}`);
  }
}
console.log(failures.length ? `${failures.length} failed` : "all passed");
process.exit(failures.length ? 1 : 0);
