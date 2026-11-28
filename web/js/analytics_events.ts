// What usage analytics counts, and when it may count at all. Pure, so it can
// be tested without a browser or PostHog.

/** How one of the page's four verification steps ended. */
export type StepOutcome = "ok" | "warn" | "fail" | "not_reached";

/**
 * Every event sent, with its properties. Nothing here says what a visitor
 * searched for or which entry they opened.
 */
export type AnalyticsEvent =
  /** The page opened (PostHog's own name, so its web analytics count it). */
  | { name: "$pageview" }
  /** A log finished loading: which, how large, and how each step ended. */
  | {
      name: "log_checked";
      log: string;
      entries: number;
      log_signature: StepOutcome;
      witness_quorum: StepOutcome;
      merkle_root: StepOutcome;
      entry_checks: StepOutcome;
      /** The simulated failure the load ran under, if any. */
      simulated_fault: string | null;
    }
  | { name: "entry_opened"; log: string }
  | { name: "proof_downloaded"; log: string }
  /** A simulated failure was turned on from the debug menu or a link. */
  | { name: "fault_simulated"; fault: string; log: string };

export type EventName = AnalyticsEvent["name"];

// A record, so the compiler insists on every event's name being listed.
const NAMES: Record<EventName, true> = {
  $pageview: true,
  log_checked: true,
  entry_opened: true,
  proof_downloaded: true,
  fault_simulated: true,
};

/** Every event name. */
export const EVENT_NAMES = Object.keys(NAMES) as readonly EventName[];

/** The only site whose visits are counted: not development, tests or forks. */
export const PRODUCTION_HOST = "tlog.benbirt.io";

export interface Environment {
  hostname: string;
  /** Driven by automation, such as the browser tests. */
  webdriver: boolean;
  /** navigator.doNotTrack; "1" opts out. */
  doNotTrack: string | null | undefined;
  /** navigator.globalPrivacyControl; true opts out. */
  globalPrivacyControl: boolean | undefined;
  /** The visitor turned counting off in the footer. */
  optedOut: boolean;
}

/** Whether this visit may be counted. */
export function mayCount(env: Environment): boolean {
  return (
    env.hostname === PRODUCTION_HOST &&
    !env.webdriver &&
    env.doNotTrack !== "1" &&
    env.globalPrivacyControl !== true &&
    !env.optedOut
  );
}

/** A step's outcome from its state on the page (the `data-state` of its element). */
export function stepOutcome(state: string | undefined): StepOutcome {
  return state === "ok" || state === "warn" || state === "fail" ? state : "not_reached";
}

/**
 * The URL without its fragment. The fragment holds the view, including search
 * text, filters and the open entry, so it is never sent.
 */
export function withoutFragment(url: string): string {
  const at = url.indexOf("#");
  return at < 0 ? url : url.slice(0, at);
}
