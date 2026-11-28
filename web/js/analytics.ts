// Cookieless usage analytics with PostHog, active only on the deployed site.
// PostHog lives in a separate bundle (analytics_client.js) that is imported
// only when a visit may be counted.

import { type AnalyticsEvent, mayCount } from "./analytics_events.js";

type Client = typeof import("./analytics_client.js");

function allowed(): boolean {
  return mayCount({
    hostname: location.hostname,
    webdriver: navigator.webdriver,
    doNotTrack: navigator.doNotTrack,
    globalPrivacyControl: (navigator as { globalPrivacyControl?: boolean }).globalPrivacyControl,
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

// Count the page view once the page has loaded, so PostHog never delays it.
const pageview = () => countEvent({ name: "$pageview" });
if (document.readyState === "complete") pageview();
else window.addEventListener("load", pageview, { once: true });
