// Insights for PostHog's "tlog-viewer usage" dashboard. The query builders
// come from benbirt/posthog and are typed against web/js/analytics_events.ts,
// so a chart can only name an event the site sends and a property that event
// or PostHog's SDK provides. Every query filters $host to tlog.benbirt.io
// because the PostHog project is shared with other sites. //posthog:insights
// writes this to insights.json for dashboard.tf. //posthog:insights.check
// runs each query through PostHog's query API because tofu plan does not
// check queries.

import { dashboard, type Insight } from "@benbirt/posthog-dashboard";
import { type AnalyticsEvent, PRODUCTION_HOST } from "../web/js/analytics_events.js";

const { trend } = dashboard<AnalyticsEvent>(PRODUCTION_HOST);

// A load of a log as served, not under a simulated failure.
const NOT_SIMULATED = [{ property: "simulated_fault", is: "not_set" }] as const;

/** How one of the four verification steps ended, over the last 90 days. */
function step(
  property: "log_signature" | "witness_quorum" | "merkle_root" | "entry_checks",
  name: string,
  x: number,
): Insight {
  return {
    name,
    description: `How the ${name[0]!.toLowerCase()}${name.slice(1)} step ended, last 90 days, simulated failures left out.`,
    tile: { x, y: 10, w: 3, h: 5 },
    query: trend("log_checked", {
      math: "total",
      interval: "day",
      breakdown: property,
      asBars: true,
      where: NOT_SIMULATED,
    }),
  };
}

/** The dashboard, row by row. The keys name the resources in OpenTofu, so renaming one replaces its insight. */
export const INSIGHTS: Record<string, Insight> = {
  visitors: {
    name: "Visitors per day",
    description:
      "Unique visitors each day. Cookieless, so visitors can't be told apart across days: don't add days up.",
    tile: { x: 0, y: 0, w: 6, h: 5 },
    query: trend("$pageview", { math: "dau", interval: "day" }),
  },
  referrers: {
    name: "Page views, by referrer",
    description: "Page views in the last 90 days, by the site that linked here ($direct: none).",
    tile: { x: 6, y: 0, w: 6, h: 5 },
    query: trend("$pageview", { math: "total", interval: "day", breakdown: "$referring_domain", asBars: true }),
  },
  logs: {
    name: "Logs checked, by log",
    description: "Times a log finished loading each week, by log. Loads under a simulated failure are left out.",
    tile: { x: 0, y: 5, w: 6, h: 5 },
    query: trend("log_checked", { math: "total", interval: "week", breakdown: "log", where: NOT_SIMULATED }),
  },
  actions: {
    name: "Entries opened and proofs downloaded",
    description: "Entry drawers opened and tlog-proofs downloaded, each week.",
    tile: { x: 6, y: 5, w: 6, h: 5 },
    query: trend(["entry_opened", "proof_downloaded"], { math: "total", interval: "week" }),
  },
  log_signature: step("log_signature", "Log signature", 0),
  witness_quorum: step("witness_quorum", "Witness quorum", 3),
  merkle_root: step("merkle_root", "Merkle root", 6),
  entry_checks: step("entry_checks", "Entries", 9),
  faults: {
    name: "Simulated failures",
    description: "Times a simulated failure was turned on from the debug menu or a link, last 90 days, by failure.",
    tile: { x: 0, y: 15, w: 12, h: 5 },
    query: trend("fault_simulated", { math: "total", interval: "day", breakdown: "fault", asBars: true }),
  },
};
