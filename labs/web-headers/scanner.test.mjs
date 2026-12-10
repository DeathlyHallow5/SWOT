import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { fixture, token } from "./server.mjs";

const exec = promisify(execFile);
const binary = resolve(process.env.ADRENALINE_TEST_BIN ?? "target/debug/adrenaline");

test("Adrenaline crawls the fixture and does not resolve findings it could not recheck", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "adrenaline-crawl-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  fixture.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => fixture.close(close)));
  await once(fixture, "listening");
  const url = `http://127.0.0.1:${fixture.address().port}/`;
  const first = join(directory, "first.json");
  const second = join(directory, "second.json");

  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http,headers,wellknown", "--skip", "ports", "--out", first], { timeout: 30000 });
  const result = JSON.parse(await readFile(first, "utf8"));
  const routes = new Map(result.assets.filter((asset) => asset.kind === "url")
    .map((asset) => [asset.attrs.route, asset.attrs.coverage]));
  assert.equal(routes.get("/pages/baseline"), "checked");
  assert.equal(routes.get("/pages/header-sample"), "checked");
  assert.equal(routes.get("/api/baseline"), "checked");
  assert.equal(routes.get("/openapi.json"), "checked");
  assert.equal(routes.get("/account"), "unavailable");
  assert.equal(result.assets.find((asset) => asset.attrs?.route === "/account").attrs.status, 401);
  assert.equal(result.authentication, undefined);
  assert.deepEqual(result.modules.map((module) => [module.name, module.impact, module.ok]),
    [["seed", "passive", true], ["http", "safe", true], ["headers", "passive", true], ["wellknown", "safe", true]]);
  assert.equal(result.completed, true);

  const checksFor = (path) => Object.fromEntries(
    result.assets.find((asset) => asset.attrs?.route === path).attrs.rule_checks
      .map((check) => [check.rule, check.result]),
  );
  assert.equal(checksFor("/pages/baseline")["headers.csp.missing"], "passed");
  assert.equal(checksFor("/pages/header-sample")["headers.csp.missing"], "finding");
  assert.equal(checksFor("/api/baseline")["headers.csp.missing"], "not_applicable");
  const wellknown = result.findings.filter((finding) => finding.module === "wellknown");
  assert.deepEqual(wellknown.map((finding) => [finding.rule, finding.confidence]), [["wellknown.securitytxt.expires-missing", "likely"]]);
  assert.deepEqual(result.assets.find((asset) => asset.kind === "url" && asset.key.endsWith("/.well-known/security.txt")).attrs.contacts, ["mailto:security@example.test"]);
  assert.deepEqual(result.modules.filter((module) => module.name === "wellknown").map((module) => [module.impact, module.ok]), [["safe", true]]);
  const findings = result.findings.filter((finding) => finding.module === "headers");
  assert.deepEqual(findings.map((finding) => finding.observation.rule).sort(),
    ["headers.csp.missing", "headers.framing.missing", "headers.nosniff.missing", "headers.permissions.missing"]);
  assert.ok(findings.every((finding) => finding.observation.route === "/pages/header-sample"));

  const gate = async (args, exitCode) => {
    try {
      const { stdout } = await exec(binary, args);
      assert.equal(exitCode, 0);
      return JSON.parse(stdout);
    } catch (error) {
      assert.equal(error.code, exitCode);
      return JSON.parse(error.stdout);
    }
  };
  const supported = await gate(["coverage", first, "--json", "--min-percent", "85", "--require", "GET /pages/baseline"], 0);
  assert.equal(supported.version, 1);
  assert.equal(supported.scope, "known_routes");
  assert.equal(supported.passes, true);
  assert.equal(supported.checked, supported.total - 1);
  const anonymousGate = await gate(["coverage", first, "--json", "--require", "GET /account"], 2);
  assert.deepEqual(anonymousGate.missing_required, ["GET /account"]);

  const contract = join(directory, "openapi.json");
  await writeFile(contract, JSON.stringify({
    openapi: "3.0.3", paths: { "/api/baseline": { get: {} }, "/api/missing": { get: {} } },
  }));
  const declared = await gate(["coverage", first, "--openapi", contract, "--min-percent", "100", "--require", "GET /api/missing", "--json"], 2);
  assert.equal(declared.scope, "declared_operations");
  assert.equal(declared.checked, 1);
  assert.equal(declared.total, 2);
  assert.deepEqual(declared.missing_required, ["GET /api/missing"]);

  const interrupted = join(directory, "interrupted.json");
  await writeFile(interrupted, JSON.stringify({ ...result, completed: false, findings: [] }));
  const incompleteCoverage = await gate(["coverage", interrupted, "--min-percent", "100", "--json"], 2);
  assert.equal(incompleteCoverage.checked, incompleteCoverage.total - 1);
  assert.equal(incompleteCoverage.passes, false);
  const incompleteDiff = await gate(["diff", first, interrupted, "--fail-on", "critical", "--json"], 2);
  assert.equal(incompleteDiff.incomplete, true);
  assert.equal(incompleteDiff.resolved_findings.length, 0);
  assert.equal(incompleteDiff.unverified_findings.length, 5);

  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http", "--skip", "ports", "--out", second], { timeout: 30000 });
  const withoutChecks = JSON.parse(await readFile(second, "utf8"));
  assert.equal(withoutChecks.assets.find((asset) => asset.attrs?.route === "/pages/header-sample").attrs.coverage, "observed");
  const comparison = JSON.parse((await exec(binary, ["diff", first, second, "--json"])).stdout);
  assert.equal(comparison.resolved_findings.length, 0);
  assert.equal(comparison.unverified_findings.length, 5);
});

test("an authenticated scan covers the protected route and keeps the secret out of every output", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "adrenaline-auth-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const seen = [];
  fixture.on("request", (request) => seen.push([request.url, request.headers.authorization]));
  fixture.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => fixture.close(close)));
  await once(fixture, "listening");
  const url = `http://127.0.0.1:${fixture.address().port}/`;
  const headersFile = join(directory, "headers.txt");
  await writeFile(headersFile, `# synthetic lab credentials\nAuthorization: Bearer ${token}\nCookie: sid=synthetic-cookie-secret\n`);
  const authenticated = join(directory, "authenticated.json");
  const { stdout, stderr } = await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http,headers", "--skip", "ports", "--headers-file", headersFile, "--json", "--out", authenticated], { timeout: 30000 });
  const result = JSON.parse(await readFile(authenticated, "utf8"));
  assert.deepEqual(result.authentication, { origin: url.slice(0, -1), headers: ["authorization", "cookie"] });
  const account = result.assets.find((asset) => asset.attrs?.route === "/account");
  assert.equal(account.attrs.coverage, "checked");
  assert.equal(account.attrs.status, 200);
  assert.equal(account.attrs.authenticated, true);
  assert.equal(result.assets.find((asset) => asset.kind === "web_app").attrs.authenticated, true);
  assert.deepEqual(result.assets.find((asset) => asset.kind === "web_app").attrs.auth_headers, ["authorization", "cookie"]);
  const csp = result.findings.filter((finding) => finding.observation?.rule === "headers.csp.missing").map((finding) => finding.observation.route).sort();
  assert.deepEqual(csp, ["/account", "/pages/header-sample"]);
  for (const text of [JSON.stringify(result), stdout, stderr]) {
    assert.ok(!text.includes(token), "the bearer token leaked");
    assert.ok(!text.includes("synthetic-cookie-secret"), "the cookie leaked");
  }
  assert.ok(stderr.includes("authenticated requests to"));
  // Every request to the origin carried the token; the CORS probe stays anonymous.
  const anonymousRequests = seen.filter(([, authorization]) => authorization === undefined).map(([path]) => path);
  assert.deepEqual(anonymousRequests, ["/"]);
  assert.ok(seen.some(([path, authorization]) => path === "/account" && authorization === `Bearer ${token}`));

  const anonymous = join(directory, "anonymous.json");
  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http,headers", "--skip", "ports", "--out", anonymous], { timeout: 30000 });
  const later = JSON.parse(await readFile(anonymous, "utf8"));
  assert.equal(later.assets.find((asset) => asset.attrs?.route === "/account").attrs.coverage, "unavailable");
  assert.equal(later.assets.find((asset) => asset.attrs?.route === "/account").attrs.authenticated, undefined);
  const comparison = JSON.parse((await exec(binary, ["diff", authenticated, anonymous, "--json"])).stdout);
  assert.equal(comparison.resolved_findings.filter((finding) => finding.observation?.route === "/account").length, 0);
  assert.equal(comparison.unverified_findings.filter((finding) => finding.observation?.route === "/account").length, 1);

  await assert.rejects(exec(binary, ["scan", "127.0.0.1", "--allow-private", "--only", "seed", "--header", "Authorization: Bearer x"]), /URL target/);
  await assert.rejects(exec(binary, ["scan", url, "--allow-private", "--only", "seed", "--header", "Host: other.test"]), /reserved/);
});

test("exports are valid SARIF and a CycloneDX inventory the dependency audit accepts", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "adrenaline-export-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  fixture.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => fixture.close(close)));
  await once(fixture, "listening");
  const url = `http://127.0.0.1:${fixture.address().port}/`;
  const records = resolve("labs/advisories/fixture-osv.json");
  const snapshot = join(directory, "scan.json");
  const sarifPath = join(directory, "scan.sarif");
  const bomPath = join(directory, "bom.json");
  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http,headers,advisories", "--skip", "ports", "--advisories", records, "--out", snapshot, "--sarif", sarifPath, "--cyclonedx", bomPath], { timeout: 30000 });
  const result = JSON.parse(await readFile(snapshot, "utf8"));
  const sarif = JSON.parse(await readFile(sarifPath, "utf8"));
  assert.equal(sarif.version, "2.1.0");
  const run = sarif.runs[0];
  assert.equal(run.results.length, result.findings.length);
  const ruleIds = new Set(run.tool.driver.rules.map((rule) => rule.id));
  assert.ok(run.results.every((item) => ruleIds.has(item.ruleId) && run.tool.driver.rules[item.ruleIndex].id === item.ruleId));
  assert.ok(run.results.every((item) => item.locations[0].physicalLocation.artifactLocation.uri));
  const advisory = run.results.find((item) => item.ruleId === "advisories.match");
  assert.equal(advisory.level, "warning");
  assert.equal(advisory.rank, 25);
  assert.equal(advisory.properties.classification.cve, "CVE-0000-0001");
  assert.ok(run.results.every((item) => item.baselineState === undefined));

  const bom = JSON.parse(await readFile(bomPath, "utf8"));
  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.6");
  const jquery = bom.components.find((component) => component.name === "jQuery");
  assert.equal(jquery.purl, "pkg:npm/jquery@3.4.1");
  assert.equal(bom.services[0].name, url.slice(0, -1));
  assert.ok(bom.services[0].endpoints.includes(`${url}pages/baseline`));
  assert.equal(bom.vulnerabilities.length, result.findings.length);
  assert.ok(bom.vulnerabilities.every((item) => item.analysis.state === "in_triage"));
  const audit = JSON.parse((await exec(binary, ["dependencies", bomPath, "--advisories", records, "--json"])).stdout);
  assert.equal(audit.matches.length, 1);
  assert.equal(audit.matches[0].package, "jquery");

  const anonymous = join(directory, "anonymous.json");
  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http,headers", "--skip", "ports", "--out", anonymous], { timeout: 30000 });
  const baselinePath = join(directory, "baseline.sarif");
  await exec(binary, ["export", "sarif", anonymous, "--baseline", snapshot, "--out", baselinePath]);
  const withBaseline = JSON.parse(await readFile(baselinePath, "utf8"));
  const states = withBaseline.runs[0].results.map((item) => item.baselineState);
  assert.ok(states.every((state) => ["new", "unchanged", "absent"].includes(state)));
  const notRechecked = withBaseline.runs[0].results.filter((item) => item.properties.recheck === "not_rechecked");
  assert.equal(notRechecked.length, 2);
  assert.ok(notRechecked.every((item) => item.ruleId === "advisories.match" && item.baselineState === "unchanged"));
  const viaDiff = join(directory, "diff.sarif");
  await exec(binary, ["diff", snapshot, anonymous, "--sarif", viaDiff]);
  assert.deepEqual(JSON.parse(await readFile(viaDiff, "utf8")).runs[0].results.map((item) => item.baselineState).sort(), states.sort());
  const printed = JSON.parse((await exec(binary, ["export", "cyclonedx", snapshot])).stdout);
  assert.equal(printed.serialNumber, bom.serialNumber);
});

test("the advisories module correlates fingerprinted versions with local OSV records", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "adrenaline-advisories-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  fixture.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => fixture.close(close)));
  await once(fixture, "listening");
  const url = `http://127.0.0.1:${fixture.address().port}/`;
  const records = resolve("labs/advisories/fixture-osv.json");

  const summary = JSON.parse((await exec(binary, ["advisories", records, "--json"])).stdout);
  assert.equal(summary.records, 4);
  assert.equal(summary.withdrawn, 1);
  assert.deepEqual(summary.ecosystems, ["Adrenaline", "npm"]);
  assert.deepEqual(summary.covered_products, ["jquery"]);

  const snapshot = join(directory, "scan.json");
  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http,advisories", "--skip", "ports", "--advisories", records, "--out", snapshot], { timeout: 30000 });
  const result = JSON.parse(await readFile(snapshot, "utf8"));
  const jquery = result.assets.find((asset) => asset.kind === "technology" && asset.key === "jQuery@3.4.1");
  assert.equal(jquery.attrs.advisories_checked, true);
  assert.equal(jquery.attrs.advisories, 2);
  const findings = result.findings.filter((finding) => finding.module === "advisories");
  assert.deepEqual(findings.map((finding) => finding.classification.reference).sort(), ["ADRENALINE-FIXTURE-0001", "ADRENALINE-FIXTURE-0002"]);
  assert.ok(findings.every((finding) => finding.confidence === "tentative" && finding.asset === "technology:jQuery@3.4.1"));
  const mapped = findings.find((finding) => finding.classification.reference === "ADRENALINE-FIXTURE-0001");
  assert.equal(mapped.severity, "medium");
  assert.equal(mapped.classification.cve, "CVE-0000-0001");
  assert.equal(mapped.classification.cwe, "CWE-79");
  assert.equal(mapped.classification.url, "https://example.test/advisories/ADRENALINE-FIXTURE-0001");
  assert.equal(mapped.remediation, "Upgrade jQuery to 3.5.0 or later.");
  assert.ok(!JSON.stringify(result).includes("ADRENALINE-FIXTURE-0003"));
  assert.ok(!JSON.stringify(result).includes("ADRENALINE-FIXTURE-0004"));

  const unchecked = join(directory, "unchecked.json");
  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http", "--skip", "ports", "--out", unchecked], { timeout: 30000 });
  const withoutModule = JSON.parse((await exec(binary, ["diff", snapshot, unchecked, "--json"])).stdout);
  assert.equal(withoutModule.resolved_findings.length, 0);
  assert.equal(withoutModule.unverified_findings.filter((finding) => finding.module === "advisories").length, 2);

  const empty = join(directory, "empty.json");
  await writeFile(empty, "[]");
  const rechecked = join(directory, "rechecked.json");
  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http,advisories", "--skip", "ports", "--advisories", empty, "--out", rechecked], { timeout: 30000 });
  const withEmptyCatalogue = JSON.parse((await exec(binary, ["diff", snapshot, rechecked, "--json"])).stdout);
  assert.equal(withEmptyCatalogue.unverified_findings.filter((finding) => finding.module === "advisories").length, 2);
});

test("route coverage records unavailable responses and never follows a redirect to another origin", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "adrenaline-crawl-boundary-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  let otherRequests = 0;
  const other = createServer((_, response) => {
    otherRequests += 1;
    response.end("Outside the selected origin");
  });
  other.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => other.close(close)));
  await once(other, "listening");
  const otherOrigin = `http://127.0.0.1:${other.address().port}`;

  const visited = new Set();
  let hidden = "affected";
  const app = createServer((req, res) => {
    visited.add(req.url);
    if (req.url === "/sitemap.xml") {
      const origin = `http://127.0.0.1:${app.address().port}`;
      res.writeHead(200, { "Content-Type": "application/xml" }).end(
        `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${origin}/hidden</loc></url><url><loc>${otherOrigin}/outside</loc></url></urlset>`
      );
    } else if (req.url === "/hidden") {
      if (hidden === "unavailable") {
        res.writeHead(401).end();
        return;
      }
      res.writeHead(200, hidden === "fixed" ? {
        "Content-Type": "text/html",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
      } : {"Content-Type": "text/html"}).end("Hidden by navigation");
    } else if (req.url === "/error") {
      res.writeHead(500, { "Content-Type": "text/plain" }).end('Traceback (most recent call last):\n  File "synthetic-private-marker.py"\nError: test');
    } else if (req.url === "/redirect") {
      res.writeHead(302, { Location: otherOrigin + "/other" }).end();
    } else if (req.url === "/login") {
      res.writeHead(401).end();
    } else {
      const links = {
        "/": '<a href="/redirect">Redirect</a><a href="/login">Login</a><a href="/error">Error</a><a href="/one">One</a><a href="/search?q=sample">Search</a>',
        "/one": '<a href="/two">Two</a>',
        "/two": '<a href="/three">Three</a>',
      };
      res.writeHead(200, { "Content-Type": "text/html" }).end(links[req.url] ?? "");
    }
  });
  app.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => app.close(close)));
  await once(app, "listening");
  const target = `http://127.0.0.1:${app.address().port}/`;
  const snapshot = join(directory, "snapshot.json");
  await exec(binary, ["scan", target, "--allow-private", "--only", "seed,http,headers", "--skip", "ports", "--out", snapshot], { timeout: 30000 });
  const result = JSON.parse(await readFile(snapshot, "utf8"));
  const routes = new Map(result.assets.filter((asset) => asset.kind === "url")
    .map((asset) => [asset.attrs.route, asset.attrs]));
  assert.equal(routes.get("/login").status, 401);
  assert.equal(routes.get("/login").coverage, "unavailable");
  assert.equal(routes.get("/redirect").coverage_reason, "redirect_not_followed");
  assert.equal(routes.get("/three").coverage, "skipped");
  assert.equal(routes.get("/three").coverage_reason, "depth_limit");
  assert.equal(routes.get("/hidden").route_source, "sitemap");
  assert.equal(routes.get("/hidden").coverage, "checked");
  const original = result.findings.filter((finding) => finding.observation?.route === "/hidden");
  assert.equal(original.length, 5);
  assert.ok(result.findings.some((finding) => finding.observation?.rule === "http.error.python-traceback"));
  assert.ok(!JSON.stringify(result).includes("synthetic-private-marker.py"));

  const followup = join(directory, "followup.json");
  const scan = () => exec(binary, ["scan", target, "--allow-private", "--only", "seed,http,headers", "--skip", "ports", "--out", followup], { timeout: 30000 });
  const compare = async () => JSON.parse((await exec(binary, ["diff", snapshot, followup, "--json"])).stdout);
  await scan();
  assert.equal((await compare()).persistent_findings.filter((f) => f.observation?.route === "/hidden").length, 5);
  hidden = "unavailable";
  await scan();
  assert.equal((await compare()).unverified_findings.filter((f) => f.observation?.route === "/hidden").length, 5);

  hidden = "fixed";
  await scan();
  assert.equal((await compare()).resolved_findings.filter((f) => f.observation?.route === "/hidden").length, 5);

  hidden = "affected";
  await scan();
  assert.equal((await compare()).persistent_findings.filter((f) => f.observation?.route === "/hidden").length, 5);

  assert.equal(otherRequests, 0);
  assert.ok(!visited.has("/three"));
  assert.ok(!visited.has("/search?q=sample"));
});
