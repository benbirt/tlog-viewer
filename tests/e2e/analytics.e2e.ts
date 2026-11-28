// Usage analytics (web/js/analytics.ts) in the built site, run as an ordinary
// visitor to the deployed address. Requests to PostHog are answered by the
// harness and *.posthog.com resolves nowhere, so nothing reaches PostHog.

import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import type { Browser } from "playwright-core";
import { PRODUCTION_HOST } from "../../web/js/analytics_events.js";
import { siteVerifier } from "../../tools/wasm.js";
import { launch, type SentEvent, SITE, Viewer } from "./harness.js";
import { buildWorld, type World } from "./testlog.js";

const PRODUCTION = `https://${PRODUCTION_HOST}/`;
const BUNDLE = "/js/analytics_client.js";
const SIZE = 300;

/** Looks like an ordinary browser to the page: navigator.webdriver is false. */
let visitor: Browser;
/** Says it is automated, as the other browser tests do. */
let automated: Browser;
let userAgent: string;
let world: World;
const verifier = await siteVerifier(new URL("../../site/", import.meta.url));

before(async () => {
  // A request the harness cannot intercept, such as one made as a page closes, must fail.
  const nowhere = "--host-resolver-rules=MAP *.posthog.com ~NOTFOUND";
  [visitor, automated, world] = await Promise.all([
    launch([nowhere, "--disable-blink-features=AutomationControlled"]),
    launch([nowhere]),
    buildWorld(verifier),
  ]);
  await world.main.append(SIZE);
  // PostHog's SDK drops events from user agents that look like bots, as headless Chrome's does.
  const page = await visitor.newPage();
  userAgent = (await page.evaluate(() => navigator.userAgent)).replace("HeadlessChrome", "Chrome");
  await page.close();
});
after(() => Promise.all([visitor?.close(), automated?.close()]));

const open = (browser: Browser, site: string): Promise<Viewer> =>
  Viewer.open(browser, { ...world, main: world.main.fork() }, { site, userAgent });

const named = (v: Viewer, name: string): SentEvent[] => v.events.filter((e) => e.event === name);

/** Waits for the page to have sent `count` events called `name`; PostHog sends in batches. */
async function sent(v: Viewer, name: string, count = 1): Promise<SentEvent[]> {
  for (let waited = 0; named(v, name).length < count; waited += 100) {
    if (waited > 15_000) {
      assert.fail(`${count} ${name} wanted; sent ${v.events.map((e) => e.event).join(", ") || "nothing"}`);
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  return named(v, name);
}

/** Long enough for an event, had one been queued, to have been sent. */
const quiet = (v: Viewer) => v.page.waitForTimeout(4000);

test("a visit is counted, with what was done but not what was looked at", async () => {
  const v = await open(visitor, PRODUCTION);
  try {
    await v.goto("#log=test.example/log/0&q=SECRET-SEARCH");
    assert.equal(await v.page.evaluate(() => navigator.webdriver), false);
    await sent(v, "$pageview");
    const [checked] = await sent(v, "log_checked");
    assert.deepEqual(
      Object.fromEntries(
        ["log", "entries", "log_signature", "witness_quorum", "merkle_root", "entry_checks", "simulated_fault"].map(
          (k) => [k, checked!.properties[k]],
        ),
      ),
      {
        log: "test.example/log/0",
        entries: SIZE,
        log_signature: "ok",
        witness_quorum: "ok",
        merkle_root: "ok",
        entry_checks: "ok",
        simulated_fault: null,
      },
    );

    // Opening an entry counts once, even when the log reloads beneath it.
    await v.page.fill("#q", "");
    await v.page.locator("#rows .row a").first().click();
    await v.drawer(true);
    await sent(v, "entry_opened");
    await v.page.evaluate(() => document.querySelector<HTMLButtonElement>("#refresh")!.click());
    await sent(v, "log_checked", 2);
    await v.settled();
    await v.drawer(true);

    await Promise.all([v.page.waitForEvent("download"), v.page.click("#download-proof")]);
    assert.deepEqual((await sent(v, "proof_downloaded"))[0]!.properties.log, "test.example/log/0");

    // Closed and opened again, it counts again.
    await v.page.click("#detail .detail-head button");
    await v.drawer(false);
    await v.page.locator("#rows .row a").nth(1).click();
    await sent(v, "entry_opened", 2);
    await v.page.click("#detail .detail-head button");
    await v.drawer(false);

    // A simulated failure is counted when turned on, and marks the load made under it.
    await v.goto("#log=test.example/log/0&fault=no-quorum");
    const [simulated] = await sent(v, "fault_simulated");
    assert.equal(simulated!.properties.fault, "no-quorum");
    const failed = (await sent(v, "log_checked", 3))[2]!.properties;
    assert.deepEqual(
      [failed.simulated_fault, failed.log_signature, failed.witness_quorum, failed.merkle_root, failed.entry_checks],
      ["no-quorum", "ok", "fail", "not_reached", "not_reached"],
    );
    await v.page.evaluate(() => document.querySelector<HTMLButtonElement>("#refresh")!.click());
    await sent(v, "log_checked", 4);

    await quiet(v);
    assert.deepEqual(
      Object.fromEntries(
        ["$pageview", "log_checked", "entry_opened", "proof_downloaded", "fault_simulated"].map((n) => [
          n,
          named(v, n).length,
        ]),
      ),
      // One page view: following a link to another view does not load the page again.
      { $pageview: 1, log_checked: 4, entry_opened: 2, proof_downloaded: 1, fault_simulated: 1 },
    );
    assert.equal(v.events.length, 9);

    // The fragment is stripped, so neither the search nor the open entry appears.
    const everything = JSON.stringify(v.events);
    assert.ok(!everything.includes("SECRET-SEARCH"));
    assert.ok(!everything.includes("entry="));
    for (const e of v.events) {
      assert.equal(e.properties.$current_url, PRODUCTION);
      assert.equal(e.properties.$cookieless_mode, true);
      assert.equal(e.properties.$process_person_profile, false);
    }

    // Nothing kept in the browser, and nothing the page's CSP refused.
    assert.deepEqual(await v.context.cookies(), []);
    assert.deepEqual(
      await v.page.evaluate(() => [document.cookie, Object.keys(localStorage), Object.keys(sessionStorage)]),
      ["", [], []],
    );
    assert.deepEqual(
      v.errors.filter((e) => /Content Security Policy/.test(e)),
      [],
    );
  } finally {
    await v.close();
  }
});

// Visits that must not be counted: nothing is sent, and PostHog is not even fetched.
for (const [what, browser, site, script] of [
  ["anywhere but the deployed site", () => visitor, SITE, undefined],
  ["automation", () => automated, PRODUCTION, undefined],
  [
    "Do Not Track",
    () => visitor,
    PRODUCTION,
    () => Object.defineProperty(Navigator.prototype, "doNotTrack", { get: () => "1" }),
  ],
  [
    "Global Privacy Control",
    () => visitor,
    PRODUCTION,
    () => Object.defineProperty(Navigator.prototype, "globalPrivacyControl", { get: () => true }),
  ],
] as const) {
  test(`not counted: ${what}`, async () => {
    const v = await open(browser(), site);
    try {
      if (script) await v.page.addInitScript(script);
      await v.goto("#log=test.example/log/0&entry=5");
      await v.drawer(true);
      await quiet(v);
      assert.deepEqual(v.events, []);
      assert.ok(!v.fetched.includes(BUNDLE));
      assert.ok(v.fetched.includes("/js/analytics.js"));
    } finally {
      await v.close();
    }
  });
}

test("not counted: turned off in the footer, at once and on later visits", async () => {
  const v = await open(visitor, PRODUCTION);
  try {
    await v.goto();
    await sent(v, "log_checked");
    assert.equal(await v.page.isChecked("#counting"), true);
    await v.page.uncheck("#counting");
    const before = v.events.length;
    await v.page.locator("#rows .row a").first().click();
    await v.drawer(true);
    await quiet(v);
    assert.equal(v.events.length, before);
    await v.page.click("#detail .detail-head button");
    await v.drawer(false);
    // The address follows a moment after the drawer closes.
    await v.page.waitForFunction(() => !location.hash.includes("entry="));
    assert.deepEqual(await v.page.evaluate(() => ({ ...localStorage })), { "tlog-viewer.analytics": "off" });

    v.fetched.length = 0;
    await v.page.reload();
    await v.settled();
    await quiet(v);
    assert.equal(v.events.length, before);
    assert.ok(!v.fetched.includes(BUNDLE));
    assert.equal(await v.page.isChecked("#counting"), false);

    // Turning counting back on removes the opt-out key rather than storing a new value.
    await v.page.check("#counting");
    assert.deepEqual(await v.page.evaluate(() => Object.keys(localStorage)), []);
    await v.page.evaluate(() => document.querySelector<HTMLButtonElement>("#refresh")!.click());
    await sent(v, "log_checked", 2);
  } finally {
    await v.close();
  }
});
