import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  type Environment,
  EVENT_NAMES,
  mayCount,
  PRODUCTION_HOST,
  stepOutcome,
  withoutFragment,
} from "../web/js/analytics_events.js";

const visitor: Environment = {
  hostname: PRODUCTION_HOST,
  webdriver: false,
  doNotTrack: null,
  globalPrivacyControl: undefined,
  optedOut: false,
};

test("only an ordinary visit to the deployed site is counted", () => {
  assert.equal(mayCount(visitor), true);
  assert.equal(mayCount({ ...visitor, doNotTrack: "0" }), true);
  assert.equal(mayCount({ ...visitor, globalPrivacyControl: false }), true);
  for (const change of [
    { hostname: "localhost" },
    { hostname: "127.0.0.1" },
    { hostname: "benbirt.github.io" },
    { hostname: `evil.${PRODUCTION_HOST}` },
    { webdriver: true },
    { doNotTrack: "1" },
    { globalPrivacyControl: true },
    { optedOut: true },
  ]) {
    assert.equal(mayCount({ ...visitor, ...change }), false, JSON.stringify(change));
  }
});

test("a step's outcome is one of four, whatever the page shows", () => {
  assert.deepEqual(["ok", "warn", "fail", "", "busy", undefined].map(stepOutcome), [
    "ok",
    "warn",
    "fail",
    "not_reached",
    "not_reached",
    "not_reached",
  ]);
});

test("the fragment is dropped from an address", () => {
  assert.equal(withoutFragment("https://tlog.benbirt.io/#log=a/b&q=x#y"), "https://tlog.benbirt.io/");
  assert.equal(withoutFragment("https://tlog.benbirt.io/?a=1"), "https://tlog.benbirt.io/?a=1");
});

test("the site serves PostHog apart from its own code, and may reach only PostHog's EU host", () => {
  const site = new URL("../site/", import.meta.url);
  const own = readFileSync(new URL("js/analytics.js", site), "utf8");
  assert.match(own, /import\("\.\/analytics_client\.js"\)/);
  assert.doesNotMatch(own, /posthog-js/);
  const bundle = readFileSync(new URL("js/analytics_client.js", site), "utf8");
  assert.doesNotMatch(bundle, /^\s*import\b/m);
  assert.match(bundle, /https:\/\/eu\.i\.posthog\.com/);
  const csp = /Content-Security-Policy"\s+content="([^"]+)"/.exec(readFileSync(new URL("index.html", site), "utf8"));
  assert.ok(csp);
  const hosts = /connect-src ([^;]+)/.exec(csp[1]!)![1]!.split(" ");
  assert.deepEqual(
    hosts.filter((h) => h.includes("posthog")),
    ["https://eu.i.posthog.com"],
  );
  assert.match(readFileSync(new URL("third-party-licenses.txt", site), "utf8"), /^posthog-js \d/m);
  assert.deepEqual([...EVENT_NAMES].sort(), [
    "$pageview",
    "entry_opened",
    "fault_simulated",
    "log_checked",
    "proof_downloaded",
  ]);
});
