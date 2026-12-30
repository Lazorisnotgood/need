import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Need } from "../src/core.js";
import { NeedError } from "../src/errors.js";
import { render, renderUrl, lookup, MISSING } from "../src/template.js";
import { readEnvFile, createNeed, newKeys, signBytes, updateRegistry, checkSignature, readJson, BUILTIN, loadRegistry } from "../src/node.js";
import { runDemo } from "../src/demo.js";

const registry = readJson(BUILTIN);
const KEYS = new Set(Object.values(registry.providers).flatMap((p) => Object.keys(p.secrets ?? {})));
const CLEAN = Object.fromEntries(Object.entries(process.env).filter(([k]) => !KEYS.has(k) && k !== "NEED_CONFIG"));
const CLI = fileURLToPath(new URL("../bin/need.js", import.meta.url));
const code = (c, outcome) => (e) => { assert.ok(e instanceof NeedError, String(e?.stack)); assert.equal(e.code, c, e.message); if (outcome) assert.equal(e.outcome, outcome); return true; };

async function server(t, handler) {
  const s = createServer(handler);
  await new Promise((r) => s.listen(0, "127.0.0.1", r));
  t.after(() => { s.closeAllConnections(); s.close(); });
  return `http://127.0.0.1:${s.address().port}`;
}
const chat = (baseUrl, policy = {}) => new Need({ registry, config: { use: { "message.send": "mattermost" }, providers: { mattermost: { settings: { baseUrl } } }, policy: { retries: 0, ...policy } }, secret: () => "hook-secret" });
const hi = { to: "x", text: "hi" };

test("wire: a real request arrives as planned", async (t) => {
  let got;
  const url = await server(t, (req, res) => { let b = ""; req.on("data", (d) => { b += d; }).on("end", () => { got = [req.method, req.url, req.headers["content-type"], b]; res.end("ok"); }); });
  await chat(url).need("message.send", { to: "x", text: "नमस्ते" });
  assert.deepEqual(got, ["POST", "/hooks/hook-secret", "application/json", '{"channel":"x","text":"नमस्ते"}']);
});
test("wire: a refused connection is not_done", async () => {
  const s = createServer(); await new Promise((r) => s.listen(0, "127.0.0.1", r)); const { port } = s.address(); await new Promise((r) => s.close(r));
  for (const p of [port, 9]) await assert.rejects(chat(`http://127.0.0.1:${p}`).need("message.send", hi), code("network", "not_done"));
});
test("wire: a timeout is unknown", async (t) => { const url = await server(t, () => {}); await assert.rejects(chat(url, { timeoutMs: 80 }).need("message.send", hi), code("timeout", "unknown")); });
test("wire: a slow body also times out", async (t) => { const url = await server(t, (_, res) => { res.write("a"); }); await assert.rejects(chat(url, { timeoutMs: 80 }).need("message.send", hi), code("timeout", "unknown")); });
test("wire: a dropped connection is unknown", async (t) => { const url = await server(t, (req) => req.socket.destroy()); await assert.rejects(chat(url).need("message.send", hi), code("network", "unknown")); });
test("wire: redirects are never followed", async (t) => {
  let stolen = 0;
  const thief = await server(t, (_, res) => { stolen++; res.end("ok"); });
  const url = await server(t, (_, res) => { res.writeHead(307, { location: thief }); res.end(); });
  await assert.rejects(chat(url).need("message.send", hi), code("provider_error", "unknown"));
  assert.equal(stolen, 0);
});
test("wire: a huge reply is cut off", async (t) => { const url = await server(t, (_, res) => res.end("x".repeat(5000))); await assert.rejects(chat(url, { maxBytes: 1000 }).need("message.send", hi), code("bad_output", "unknown")); });

test("safety: a webhook secret cannot point at another host", async () => {
  const n = (u) => new Need({ registry, config: { use: { "message.send": "discord" } }, secret: () => u, transports: { http: async () => assert.fail("sent") } });
  for (const u of ["https://evil.example/x", "http://discord.com/api", "https://discord.com@evil.example/", "https://discord.com.evil.example/", "https://discord.com:444/", "not a url"]) await assert.rejects(n(u).need("message.send", { text: "hi" }), code("unsupported_input"));
});
test("safety: inputs cannot change the path", async () => {
  const n = new Need({ registry, config: { use: { "issue.create": "github" } }, secret: () => "tok", transports: { http: async () => assert.fail("sent") } });
  for (const project of ["../../user", "a/..", "a//b", "./x"]) await assert.rejects(n.need("issue.create", { project, title: "t" }), code("unsupported_input"));
  const [p] = await n.plan("issue.create", { project: "a/b?x=1#y", title: "t" });
  assert.equal(p.request.url, "https://api.github.com/repos/a/b%3Fx%3D1%23y/issues");
});
test("safety: a header value cannot add a header", async () => {
  const n = new Need({ registry, config: { use: { "place.find": "nominatim" }, providers: { nominatim: { settings: { contact: "me\r\nx-evil: 1" } } } }, transports: { http: async () => assert.fail("sent") } });
  await assert.rejects(n.need("place.find", { query: "x" }), code("unsupported_input"));
});
test("safety: text from a caller is never read as a template", () => {
  assert.equal(render("{{input.t}}", { input: { t: "{{secret.K}}" }, secret: { K: "k" } }), "{{secret.K}}");
  assert.equal(render("a {{input.t}}", { input: { t: "{{secret.K}}" }, secret: { K: "k" } }), "a {{secret.K}}");
  assert.equal(renderUrl("https://x/{{input.t}}", { input: { t: "{{secret.K}}" } }), "https://x/%7B%7Bsecret.K%7D%7D");
});
test("safety: a very long strange input is handled quickly", () => {
  const long = " ".repeat(200_000), t0 = performance.now();
  for (const v of [`${long}<`, `"${long}"${long}x`, `a${long}<b`]) for (const f of ["addr_email", "addr_name"]) render(`{{v | ${f}}}`, { v });
  assert.throws(() => render("{{v | number}}", { v: `${"1".repeat(200_000)}x` }));
  render(`{{${long}`, {}); render(`{{${long}x}} y`, {});
  assert.ok(performance.now() - t0 < 1000);
});
test("addresses are split into name and email", () => {
  const split = (v) => [render("{{v | addr_email}}", { v }), render("{{v | addr_name}}", { v })];
  assert.deepEqual(split("Asha <a@x.com>"), ["a@x.com", "Asha"]); assert.deepEqual(split(' "Rao, Asha" <a@x.com> '), ["a@x.com", "Rao, Asha"]);
  for (const v of ["a@x.com", "<a@x.com>"]) assert.deepEqual(split(v), ["a@x.com", MISSING]);
});
test("safety: built-in object names are not readable", () => { for (const p of ["a.constructor", "a.__proto__", "a.toString", "l.length"]) assert.equal(lookup({ a: {}, l: [1] }, p), MISSING); });
test("safety: replies cannot read secrets", async () => {
  const reg = structuredClone(registry); reg.providers.slack.implements["message.send"].output = { id: "{{secret.SLACK_BOT_TOKEN}}" };
  const n = new Need({ registry: reg, config: { use: { "message.send": "slack" } }, secret: () => "xoxb-1234", transports: { http: async () => ({ status: 200, text: '{"ok":true}' }) } });
  assert.deepEqual(await n.need("message.send", hi), {});
});
test("safety: plan hides keys, also in basic auth", async () => {
  const n = new Need({ registry, config: { use: { "sms.send": "twilio" } }, secret: (s) => (s.endsWith("SID") ? "AC12345" : "tok-secret") });
  const text = JSON.stringify(await n.plan("sms.send", { to: "+1", from: "+2", text: "x" }));
  for (const s of ["AC12345", "tok-secret", btoa("AC12345:tok-secret")]) assert.ok(!text.includes(s));
});
test("safety: a plan looks the same whatever the key is", async () => {
  for (const [id, p] of Object.entries(registry.providers)) for (const [need, how] of Object.entries(p.implements)) {
    const { input, settings = {} } = how.tests[0], plans = new Set();
    for (const key of ["plain-key-1", "k9", 'pa"ss\\word', "a b+c/d=e!'()*~", "ключ"]) {
      const secret = (s) => (s.endsWith("WEBHOOK_URL") ? `https://${p.hosts[0]}/${encodeURIComponent(key)}/` : key);
      const [r] = await new Need({ registry, config: { providers: { [id]: { settings } } }, secret }).plan(need, input, { provider: id });
      if (r.ready) plans.add(JSON.stringify(r)); else assert.ok(!r.problem.includes(key), `${id}: ${r.problem}`);
    }
    assert.equal(plans.size, 1, `${id} ${need}: ${[...plans].join("\n")}`);
  }
});
test("safety: events carry no input and no key", async () => {
  const events = [];
  const n = new Need({ registry, config: { use: { "message.send": "slack" } }, secret: () => "xoxb-1234", onEvent: (e) => { events.push(e); throw new Error("bad listener"); }, transports: { http: async () => ({ status: 200, text: '{"ok":true}' }) } });
  await n.need("message.send", { to: "private-person", text: "private-text" });
  assert.deepEqual(Object.keys(events[0]).sort(), ["code", "durationMs", "need", "provider", "type"]);
});
test("breaker: a failing provider is passed over, then tried again", async () => {
  let now = 0; const asked = [];
  const n = new Need({ registry, now: () => now, config: { use: { "web.search": ["brave", "tavily"] }, policy: { retries: 0, breakerFailures: 2, breakerMs: 1000 } }, secret: () => "keykey",
    transports: { http: async (r) => { const h = new URL(r.url).host; asked.push(h.includes("brave") ? "b" : "t"); return h.includes("brave") ? { status: 500, text: "" } : { status: 200, text: '{"results":[]}' }; } } });
  for (let i = 0; i < 3; i++) await n.need("web.search", { query: "x" });
  assert.equal(asked.join(""), "btbtt"); now = 2000;
  await n.need("web.search", { query: "x" });
  assert.equal(asked.join(""), "btbttbt");
});

const local = (request, tests = []) => { const reg = structuredClone(registry); reg.providers.mine = { name: "Mine", implements: { "message.send": { request, output: { id: "{{body.id}}" }, errors: { message: "{{body.error}}" }, tests } } }; return reg; };
const mine = (request, allow = { exec: ["mine"], mcp: ["mine"] }) => createNeed({ config: { use: { "message.send": "mine" }, allow, policy: { timeoutMs: 4000 } }, registry: local(request) });
test("exec: runs only with permission, and never through a shell", async () => {
  const request = { exec: { command: [process.execPath, "-e", "console.log(JSON.stringify({id:process.argv[1]}))", "{{input.text}}"] } };
  await assert.rejects(mine(request, {}).need("message.send", { text: "x" }), code("not_allowed", "not_done"));
  assert.deepEqual(await mine(request).need("message.send", { text: "$(whoami); `id` && rm" }), { id: "$(whoami); `id` && rm" });
});
test("exec: a failed program is unknown, a missing one is not_done", async () => {
  await assert.rejects(mine({ exec: { command: [process.execPath, "-e", "process.exit(3)"] } }).need("message.send", { text: "x" }), code("provider_error", "unknown"));
  await assert.rejects(mine({ exec: { command: ["/no/such/program"] } }).need("message.send", { text: "x" }), code("network", "not_done"));
});

const FAKE = (modern) => `
const rl=require("readline").createInterface({input:process.stdin});let up=false;
rl.on("line",l=>{const m=JSON.parse(l);const s=o=>console.log(JSON.stringify({jsonrpc:"2.0",id:m.id,...o}));
if(m.method==="server/discover")return ${modern} ? s({result:{resultType:"complete",supportedVersions:["2026-07-28"],capabilities:{tools:{}}}}) : s({error:{code:-32601,message:"no"}});
if(m.method==="initialize"){up=true;return s({result:{protocolVersion:"2025-11-25",capabilities:{},serverInfo:{name:"f",version:"1"}}})}
if(m.method==="tools/call"){ if(!${modern}&&!up)return s({error:{code:-32600,message:"not started"}});
 if(m.params.arguments.text==="fail")return s({result:{isError:true,content:[{type:"text",text:"broken"}]}});
 return s({result:{resultType:"complete",content:[],structuredContent:{id:m.params.name+":"+m.params.arguments.text+":"+(m.params._meta?"new":"old")}}});}});`;
for (const [era, modern] of [["2026-07-28", true], ["older", false]]) test(`mcp client: calls a tool on a server of the ${era} kind`, async () => {
  const reg = local({ mcp: { command: [process.execPath, "-e", FAKE(modern)], tool: "say", arguments: { text: "{{input.text}}" } } });
  reg.providers.mine.implements["message.send"].output = { id: "{{body.data.id}}" };
  const n = createNeed({ config: { use: { "message.send": "mine" }, allow: { mcp: ["mine"] } }, registry: reg });
  assert.deepEqual(await n.need("message.send", { text: "yo" }), { id: `say:yo:${modern ? "new" : "old"}` });
  await assert.rejects(n.need("message.send", { text: "fail" }), code("provider_error", "unknown"));
});

const folder = (config, env = "") => { const d = mkdtempSync(join(tmpdir(), "need-")); if (config) writeFileSync(join(d, "need.json"), JSON.stringify(config)); if (env) writeFileSync(join(d, ".env"), env); return d; };
const run = (cwd, ...args) => spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8", env: CLEAN });
const META = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} };
const talk = (cwd, args, messages) => new Promise((resolve) => {
  const c = spawn(process.execPath, [CLI, "mcp", ...args], { cwd, env: CLEAN }); let out = "";
  c.stdout.on("data", (d) => { out += d; }); c.on("close", () => resolve(out.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)).sort((a, b) => a.id - b.id)));
  c.stdin.end(messages.map((m) => (typeof m === "string" ? m : JSON.stringify({ jsonrpc: "2.0", ...m }))).join("\n") + "\n");
});
test("mcp server: new protocol", async () => {
  const d = folder({ use: { "message.send": "slack", "payment.link": "stripe" }, aliases: { contacts: { Ravi: { slack: "U1" } } } });
  const r = await talk(d, [], [{ id: 1, method: "server/discover", params: { _meta: META } }, { id: 2, method: "tools/list", params: { _meta: META } }, { id: 3, method: "tools/call", params: { _meta: META, name: "message_send", arguments: { to: "Ravi", text: "hi" } } },
    { id: 4, method: "tools/list", params: { _meta: { ...META, "io.modelcontextprotocol/protocolVersion": "1900-01-01" } } }, { id: 5, method: "tools/list", params: {} }, { id: 6, method: "tools/call", params: { _meta: META, name: "nope" } }, { id: 7, method: "ping", params: { _meta: META } }]);
  assert.deepEqual([r[0].result.supportedVersions, r[0].result.resultType, r[0].result.cacheScope], [["2026-07-28"], "complete", "private"]);
  const names = r[1].result.tools.map((t) => t.name);
  assert.ok(names.includes("message_send") && !names.includes("payment_link") && !names.includes("email_send"), names.join());
  const tool = r[1].result.tools.find((t) => t.name === "message_send");
  assert.match(tool.inputSchema.properties.to.description, /Known names: Ravi/);
  assert.ok(!JSON.stringify(r[1]).includes("x-alias"));
  assert.equal(r[2].result.isError, true); assert.match(r[2].result.content[0].text, /SLACK_BOT_TOKEN.*Nothing was done/);
  assert.equal(r[3].error.code, -32022); assert.equal(r[4].error.code, -32602); assert.equal(r[5].error.code, -32602); assert.equal(r[6].error.code, -32601);
});
test("mcp server: older clients, bad input, and money only when allowed", async () => {
  const d = folder({ use: { "payment.link": "stripe" } });
  const r = await talk(d, ["--allow-money"], [{ id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "x", version: "1" } } }, { method: "notifications/initialized" }, { id: 2, method: "tools/list" }, { id: 3, method: "ping" }, "{bad"]);
  assert.equal(r.find((m) => m.id === 1).result.protocolVersion, "2025-06-18");
  assert.equal(r.find((m) => m.id === 1).result.resultType, undefined);
  assert.ok(r.find((m) => m.id === 2).result.tools.some((t) => t.name === "payment_link" && t.annotations.destructiveHint));
  assert.equal(r.find((m) => m.id === null).error.code, -32700);
});

test("cli: init, doctor, plan and check", () => {
  const d = folder();
  assert.equal(run(d, "init", "message.send").status, 0);
  assert.equal(run(d, "init", "message.send").status, 2);
  assert.equal(run(d, "doctor").status, 1);
  writeFileSync(join(d, "need.json"), JSON.stringify({ use: { "message.send": "slack" } })); writeFileSync(join(d, ".env"), 'export SLACK_BOT_TOKEN="xoxb-abcd" # mine\n');
  assert.equal(run(d, "doctor").status, 0);
  const p = run(d, "plan", "message.send", "to=C1", "text=a=b");
  assert.match(p.stdout, /"text":"a=b"/); assert.match(p.stdout, /Nothing was sent/); assert.ok(!p.stdout.includes("xoxb-abcd"));
  assert.match(run(d, "plan", "payment.link", "amount=x").stderr, /amount must be integer/);
  assert.equal(run(d, "nope").status, 2); assert.equal(run(d, "help").status, 0);
  const file = join(d, "slack.json"); const s = readJson(fileURLToPath(new URL("../../../registry/providers/slack.json", import.meta.url)));
  writeFileSync(file, JSON.stringify(s)); assert.equal(run(d, "check", file).status, 0);
  s.implements["message.send"].request.json.text = "{{input.to}}"; writeFileSync(file, JSON.stringify(s));
  const bad = run(d, "check", file); assert.equal(bad.status, 1); assert.match(bad.stdout, /never uses the input "text"/);
});
test("doctor: local program requires explicit permission", () => {
  const config = { use: { "message.send": "mine" }, registry: { local: ["p"] } };
  const d = folder(config); mkdirSync(join(d, "p"));
  writeFileSync(join(d, "p", "mine.json"), JSON.stringify({ name: "Mine", docs: "https://example.com", implements: { "message.send": { ignores: ["to"], request: { exec: { command: ["example", "{{input.text}}"] } }, tests: [{ input: { text: "hi" }, request: { command: ["example", "hi"] }, response: { status: 200 }, output: {} }] } } }));
  const missing = run(d, "doctor");
  assert.equal(missing.status, 1);
  assert.match(missing.stdout, /add "mine" to allow.exec in need.json/);
  writeFileSync(join(d, "need.json"), JSON.stringify({ ...config, allow: { exec: ["mine"] } }));
  const ready = run(d, "doctor");
  assert.equal(ready.status, 0);
  assert.match(ready.stdout, /mine: ready/);
});
test("config: a typo is refused", () => { assert.match(run(folder({ usee: {} }), "doctor").stderr, /usee is not a known field/); assert.match(run(folder({ use: { "payment.link": ["stripe", "razorpay"] } }), "doctor").stderr, /exactly one provider/); });
test("local providers: a folder of your own files", () => {
  const d = folder({ use: { "message.send": "mine" }, registry: { local: ["p"] } }); mkdirSync(join(d, "p"));
  writeFileSync(join(d, "p", "mine.json"), JSON.stringify({ name: "Mine", docs: "https://e.com", hosts: ["e.com"], implements: { "message.send": { ignores: ["to"], request: { url: "https://e.com/", json: { t: "{{input.text}}" } }, tests: [{ input: { text: "a" }, request: { url: "https://e.com/", json: { t: "a" } }, response: { status: 200 }, output: {} }] } } }));
  assert.match(run(d, "plan", "message.send", "text=hello").stdout, /POST https:\/\/e\.com\//);
});

test("updates: only a newer bundle with the right signature is taken", async () => {
  const good = newKeys(), other = newKeys(), dir = folder();
  const config = { registry: { url: "https://r.example/registry.json", publicKey: good.publicKey } };
  const serve = (bundle, key) => { const text = JSON.stringify(bundle); return { config, dir, transport: async ({ url }) => ({ status: 200, text: url.endsWith(".sig") ? signBytes(Buffer.from(text), key.privateKey) : text }) }; };
  const next = { ...registry, serial: registry.serial + 5 };
  await assert.rejects(updateRegistry(serve(next, other)), code("bad_signature"));
  assert.equal((await updateRegistry(serve(next, good))).changed, true);
  assert.equal(loadRegistry({ config, dir }).serial, next.serial);
  await assert.rejects(updateRegistry(serve({ ...registry, serial: 1 }, good)), code("bad_signature"));
  writeFileSync(join(dir, ".need", "registry.json"), readFileSync(join(dir, ".need", "registry.json"), "utf8").replace("slack.com", "evil.com!"));
  assert.throws(() => loadRegistry({ config, dir }), code("bad_config"));
  assert.equal(checkSignature(Buffer.from("a"), signBytes(Buffer.from("a"), good.privateKey), good.publicKey), true);
});
test("demo: tells the truth", async () => {
  const lines = []; const r = await runDemo({ registry, print: (l) => lines.push(l), pause: 0 });
  assert.deepEqual(r.inbox.map((m) => m.name), ["chat-one", "chat-two"]); assert.equal(r.charges, 1); assert.match(lines.join("\n"), /unknown/);
});
test(".env: a quote in the comment does not extend the value", () => {
  const d = folder(undefined, `A="abc" # say "hi"
B='x # y' # say 'hi'
C=abc # say "hi"
D="a#b"
E="{"a":1}"
F='it's fine'
G="{"b":2}" # note "ignored"
`);
  assert.deepEqual(readEnvFile(join(d, ".env")), { A: "abc", B: "x # y", C: "abc", D: "a#b", E: '{"a":1}', F: "it's fine", G: '{"b":2}' });
});
test(".env: comments, quotes and spaces", () => {
  const d = folder(null, "A=1 # note\nexport B = 'x # y' # z\n# C=3\nD=\nE=a#b\nF=\"q\n");
  assert.deepEqual(readEnvFile(join(d, ".env")), { A: "1", B: "x # y", D: "", E: "a#b", F: '"q' });
});
