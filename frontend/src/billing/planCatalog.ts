// Single source of truth for plan DISPLAY data in the UI. Mirrors the backend
// catalog `backend/crates/wayve-server/src/billing/catalog.rs` (which seeds the
// `plans` table). The in-app pricing/billing CARDS already render live from the
// API (`/api/billing/plans`); this file backs only the things that can't fetch
// it — the logged-out marketing page and the code→name labels.
//
// To change pricing/plans, edit THIS file and `billing/catalog.rs`.

export type PlanTier = {
  /** DB plan code (matches catalog.rs `code`). */
  code: string;
  name: string;
  audience: "personal" | "organization";
  tier: "personal" | "startups" | "business" | "enterprise";
  /** Marketing price display, e.g. "Free", "7.00 USD". */
  price: string;
  interval: string | null;
  tagline: string;
  features: string[];
  cta: string;
};

export const PLAN_CATALOG: PlanTier[] = [
  {
    code: "basic_user",
    name: "Personal",
    audience: "personal",
    tier: "personal",
    price: "Free",
    interval: null,
    tagline: "Free plan for individual accounts.",
    features: [
      "1 GB encrypted storage",
      "Up to 1,000 emails per day",
      "End-to-end encrypted chat",
      "1 seat",
    ],
    cta: "Get started",
  },
  {
    code: "business_startups",
    name: "Organization",
    audience: "organization",
    tier: "startups",
    price: "Free",
    interval: null,
    tagline: "Free plan for teams up to 25 members.",
    features: [
      "Up to 25 members",
      "25 GB shared storage",
      "Shared org workspace",
      "Admin & billing controls",
    ],
    cta: "Get started",
  },
  {
    code: "organization",
    name: "Advanced Organization",
    audience: "organization",
    tier: "business",
    price: "12.00 USD",
    interval: "user / month",
    tagline: "For growing organizations up to 100 members.",
    features: [
      "Up to 100 members",
      "Unlimited storage & email",
      "SSO + role-based access",
      "Audit logs & priority support",
    ],
    cta: "Get started",
  },
  {
    code: "enterprise",
    name: "Enterprise",
    audience: "organization",
    tier: "enterprise",
    price: "49.00 USD",
    interval: "user / month",
    tagline: "100+ members with unlimited everything.",
    features: [
      "Unlimited members",
      "Dedicated success manager",
      "Custom onboarding & SLA",
      "SSO, SCIM & advanced security",
    ],
    cta: "Contact sales",
  },
];

// Plans no longer offered (RETIRED_PLAN_CODES in catalog.rs). Kept only so an
// existing subscription or an old invoice still shows a readable name.
const RETIRED_PLAN_NAMES: Record<string, string> = {
  advance_user: "Advanced Personal",
  business_basic: "Basic",
  most_advance_user: "Most Advance",
};

/** code → display name. */
export const PLAN_NAMES: Record<string, string> = {
  ...RETIRED_PLAN_NAMES,
  ...Object.fromEntries(PLAN_CATALOG.map((p) => [p.code, p.name])),
};

/** Display order of plan codes. */
export const PLAN_DISPLAY_ORDER: string[] = PLAN_CATALOG.map((p) => p.code);

/** code → { price, interval, features } for spots that show plan copy without the API. */
export const PLAN_COPY: Record<
  string,
  { price: string; interval: string | null; features: string[] }
> = Object.fromEntries(
  PLAN_CATALOG.map((p) => [
    p.code,
    { price: p.price, interval: p.interval, features: p.features },
  ])
);

/** Friendly name for a plan code; "Free" when there is no plan. */
export const planName = (code: string | null | undefined): string =>
  code ? (PLAN_NAMES[code] ?? code) : "Free";
