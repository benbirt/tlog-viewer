// PostHog wrapper, bundled on its own as js/analytics_client.js (see
// //web/js:analytics_bundle). analytics.ts imports it only when a visit may be
// counted, so uncounted visits never download it.

import posthog from "posthog-js";
import { type AnalyticsEvent, withoutFragment } from "./analytics_events.js";

/**
 * Public token for a PostHog project shared with other sites of the same
 * owner (distinguished by host). It can only send events.
 */
const PROJECT_TOKEN = "phc_CsD5BihrYmNJRWUcFcugc5npamyPnW8666Y4bVGeYYDw";

/** Properties in which PostHog reports an address of this page. */
const URL_PROPERTIES = ["$current_url", "$initial_current_url", "$session_entry_url"];

export function start(): void {
  posthog.init(PROJECT_TOKEN, {
    api_host: "https://eu.i.posthog.com",
    // Nothing is stored in the browser. PostHog counts daily visitors from a
    // hash of IP address and user agent using a salt discarded each day; the
    // PostHog project must have "Cookieless server hash mode" enabled.
    cookieless_mode: "always",
    person_profiles: "never",
    // Only events sent explicitly: nothing automatic.
    autocapture: false,
    capture_pageview: false,
    capture_pageleave: false,
    rageclick: false,
    capture_dead_clicks: false,
    capture_heatmaps: false,
    capture_performance: false,
    capture_exceptions: false,
    disable_session_recording: true,
    disable_surveys: true,
    disable_product_tours: true,
    disable_conversations: true,
    disable_web_experiments: true,
    advanced_disable_flags: true,
    // No scripts from PostHog's servers.
    disable_external_dependency_loading: true,
    mask_personal_data_properties: true,
    // Strip the fragment: it holds search text, filters and the open entry.
    before_send: (event) => {
      if (event?.properties) {
        for (const key of URL_PROPERTIES) {
          const value: unknown = event.properties[key];
          if (typeof value === "string") event.properties[key] = withoutFragment(value);
        }
      }
      return event;
    },
  });
}

export function capture(event: AnalyticsEvent): void {
  const { name, ...properties } = event;
  posthog.capture(name, properties);
}
