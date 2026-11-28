// Cookieless usage analytics with PostHog, active only on the deployed site.
// PostHog lives in a separate bundle (analytics_client.js) that is imported
// only when a visit may be counted.

import { type AnalyticsEvent, mayCount } from "./analytics_events.js";

type Client = typeof import("./analytics_client.js");

/** localStorage key holding an opt-out ("off"); absent when counting is on. */
const SETTING = "tlog-viewer.analytics";

function readSetting(): boolean {
  try {
    return localStorage.getItem(SETTING) !== "off";
  } catch {
    return true; // Storage unavailable, so no opt-out could have been saved.
  }
}

let counting = readSetting();

/** The footer preference: on unless the visitor turned it off. */
export const countingOn = (): boolean => counting;

function allowed(): boolean {
  return mayCount({
    hostname: location.hostname,
    webdriver: navigator.webdriver,
    doNotTrack: navigator.doNotTrack,
    globalPrivacyControl: (navigator as { globalPrivacyControl?: boolean }).globalPrivacyControl,
    optedOut: !counting,
  });
}

let client: Client | undefined;
let loading: Promise<void> | undefined;
/** Events queued while the client bundle is loading. */
const queue: AnalyticsEvent[] = [];

function load(): void {
  loading ??= import("./analytics_client.js")
    .then((loaded: Client) => {
      loaded.start();
      client = loaded;
      for (const event of queue.splice(0)) if (allowed()) client.capture(event);
    })
    .catch(() => undefined); // Blocked by an ad blocker or offline: count nothing.
}

/** Sends an event, if this visit may be counted. */
export function countEvent(event: AnalyticsEvent): void {
  if (!allowed()) return;
  if (client) client.capture(event);
  else {
    queue.push(event);
    load();
  }
}

/** Turns counting on or off, saving an opt-out in localStorage. */
export function setCounting(on: boolean): void {
  counting = on;
  if (!on) queue.length = 0;
  try {
    if (on) localStorage.removeItem(SETTING);
    else localStorage.setItem(SETTING, "off");
  } catch {
    // Nowhere to remember it: the choice lasts for this visit.
  }
}

// Count the page view once the page has loaded, so PostHog never delays it.
const pageview = () => countEvent({ name: "$pageview" });
if (document.readyState === "complete") pageview();
else window.addEventListener("load", pageview, { once: true });
