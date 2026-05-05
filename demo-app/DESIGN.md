---
version: alpha
name: Hawcx Admin Console
author: Selva Kumaraswamy, CTO
description: Editorial-meets-operator admin console for the Hawcx authentication platform — dark-first, brand-blue accented, hairline-rendered tables and panels with a subtle cool bias in every neutral.
colors:
  # Canonical primary — hawcx-blue-600. Called out explicitly (not just as
  # hawcx-blue-600) so agents reach for the contrast-safe variant by default.
  primary: "#0552B5"
  on-primary: "#FFFFFF"

  # Brand
  hawcx-blue: "#147FFD"
  hawcx-blue-strong: "#3B82F6"
  hawcx-blue-600: "#0552B5"
  hawcx-blue-700: "#1D4ED8"

  # Default palette = dark (html mounts with class="dark"; next-themes flips
  # to --light-* values via CSS custom properties at hydration).
  bg-page: "#0A0D12"
  bg-chrome: "#14181E"
  bg-surface: "#1A1E25"
  bg-raised: "#23272F"

  fg-1: "#FAFAFA"
  fg-2: "#A3A3A3"
  fg-3: "#909090"
  fg-invert: "#171717"

  # Link / accent text — flips per theme so body-sized brand-colored text
  # always clears WCAG AA body (4.5:1).
  link-fg: "#147FFD"

  # Light-palette companions (used when `.dark` is dropped from <html>).
  light-bg-page: "#F7F9FC"
  light-bg-chrome: "#F1F4F9"
  light-bg-surface: "#FBFCFE"
  light-bg-raised: "#EEF2F7"
  light-fg-1: "#0A0A0A"
  light-fg-2: "#404040"
  light-fg-3: "#6A6A6A"
  light-link-fg: "#0552B5"

  # Semantic
  success: "#16A34A"
  warning: "#FEF08A"
  danger: "#EF4444"
  danger-strong: "#DC2626"
  info: "#147FFD"

  # Tone-pair foregrounds (dark-bg variants; light-bg variants in prose)
  tone-success-fg: "#86EFAC"
  tone-warn-fg: "#FEF08A"
  tone-danger-fg: "#FDA4AF"
  tone-info-fg: "#93C5FD"
  tone-violet-fg: "#C4B5FD"

typography:
  # Display — editorial headlines (NotConnectedHero, login split-screen)
  display-lg:
    fontFamily: Radio Canada Big
    fontSize: 2.625rem
    fontWeight: 500
    lineHeight: 1.05
    letterSpacing: -0.02em

  # Page titles (PageHeader h1)
  h1:
    fontFamily: Radio Canada Big
    fontSize: 1.5rem
    fontWeight: 500
    lineHeight: 1.2
    letterSpacing: -0.01em

  # Section titles (SplitRow label, card titles)
  h2:
    fontFamily: Geist
    fontSize: 0.875rem
    fontWeight: 500
    lineHeight: 1.4

  # Body — default prose
  body-md:
    fontFamily: Geist
    fontSize: 0.8125rem
    lineHeight: 1.55

  # Body-sm — table cells, descriptions
  body-sm:
    fontFamily: Geist
    fontSize: 0.75rem
    lineHeight: 1.5

  # Caption / sub-text — SummaryStrip sub, DiagnosticRow step
  caption:
    fontFamily: Geist
    fontSize: 0.6875rem
    lineHeight: 1.4

  # Eyebrow — 10px uppercase tracked labels (section headers, KPI labels)
  eyebrow:
    fontFamily: Geist
    fontSize: 0.625rem
    fontWeight: 600
    letterSpacing: 0.08em

  # KPI value (SummaryStrip numeric values)
  value-lg:
    fontFamily: Geist
    fontSize: 1.125rem
    fontWeight: 500
    letterSpacing: -0.01em

  # Mono — IDs, timestamps, URLs, code
  mono-sm:
    fontFamily: Geist Mono
    fontSize: 0.75rem

  mono-code:
    fontFamily: Geist Mono
    fontSize: 0.75rem

  # Brand wordmark (Michroma) — reserved for logo lockups, not for body text
  wordmark:
    fontFamily: Michroma
    fontSize: 1rem
    letterSpacing: 0.06em

rounded:
  xs: 2px
  sm: 4px
  md: 6px
  lg: 8px
  xl: 12px
  2xl: 16px
  full: 999px

spacing:
  xs: 4px
  sm: 8px
  md: 16px
  lg: 24px
  xl: 32px
  2xl: 48px
  3xl: 64px

components:
  # Primary CTA — darker brand-blue so white text clears AA body (7.29:1)
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    typography: "{typography.body-md}"
    rounded: "{rounded.md}"
    padding: 10px 16px
    height: 36px

  button-primary-hover:
    backgroundColor: "{colors.hawcx-blue-700}"

  # Text link — flips per theme via the --link-fg CSS token (dark: hawcx-blue;
  # light: hawcx-blue-600). Use for body-sized brand-colored text.
  link:
    textColor: "{colors.link-fg}"
    typography: "{typography.body-md}"

  # Chip — tone pairs flip per theme in CSS; this entry captures the neutral
  # shape/typography and the dark-mode info variant as the exemplar.
  chip-info:
    backgroundColor: "{colors.bg-raised}"
    textColor: "{colors.tone-info-fg}"
    typography: "{typography.eyebrow}"
    rounded: "{rounded.full}"
    padding: 2px 8px

  # Alert / toast — danger exemplar. Tone variants (success/warn/info/violet)
  # swap the textColor for the matching tone-*-fg token.
  alert-danger:
    backgroundColor: "{colors.bg-raised}"
    textColor: "{colors.tone-danger-fg}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.md}"
    padding: 12px 16px

  # Secondary / outline button
  button-secondary:
    backgroundColor: "{colors.bg-raised}"
    textColor: "{colors.fg-1}"
    typography: "{typography.body-md}"
    rounded: "{rounded.md}"
    padding: 10px 16px
    height: 36px

  # Destructive button
  button-destructive:
    backgroundColor: "{colors.danger-strong}"
    textColor: "#FFFFFF"
    typography: "{typography.body-md}"
    rounded: "{rounded.md}"
    padding: 10px 16px
    height: 36px

  # Ghost icon button (delete, copy, overflow ⋯)
  button-icon-ghost:
    textColor: "{colors.fg-2}"
    rounded: "{rounded.md}"
    height: 28px
    width: 28px

  # Inputs
  input:
    backgroundColor: "{colors.bg-surface}"
    textColor: "{colors.fg-1}"
    typography: "{typography.body-md}"
    rounded: "{rounded.md}"
    padding: 8px 12px
    height: 36px

  # Hairline card / surface — the foundational container in this product
  card:
    backgroundColor: "{colors.bg-surface}"
    rounded: "{rounded.lg}"
    padding: 24px

  # SummaryStrip cell
  summary-cell:
    backgroundColor: "{colors.bg-surface}"
    padding: 16px 20px

  # Chip / pill
  chip:
    backgroundColor: "{colors.bg-raised}"
    textColor: "{colors.fg-2}"
    typography: "{typography.eyebrow}"
    rounded: "{rounded.full}"
    padding: 2px 8px

  # Page shell frame (PageHeader + 1120px column)
  page-shell:
    backgroundColor: "{colors.bg-page}"
    padding: 40px 48px 80px
    width: 1120px

  # Code block (integration guide)
  code-block:
    backgroundColor: "{colors.bg-raised}"
    textColor: "{colors.fg-1}"
    typography: "{typography.mono-code}"
    rounded: "{rounded.lg}"
    padding: 12px
---

## Overview

The Hawcx Admin Console is the operator cockpit for tenants running the Hawcx authentication platform — customer admins, partner admins, and Hawcx super-admins all share the surface. The visual direction is deliberately *editorial*, not "SaaS-blue-glass": hairline dividers instead of drop-shadowed cards, a single brand-blue accent against layered neutrals, large display headlines on hero surfaces, and tabular numerics for every count and timestamp. The aesthetic borrows from financial terminals and broadsheet newspapers — dense, legible, low-chrome.

The product mounts in dark by default (`<html class="dark">`) so the first paint is the intended palette; `next-themes` flips to the light companion at hydration if the user opts in. Every neutral carries a ~2% cool bias toward the brand blue (`#147FFD`) so the surface reads as "Hawcx" even when no element is overtly branded — a deliberate departure from pure neutrals which feel dead next to the accents.

## Colors

The palette is a dominant-neutrals system with a single saturated accent. The YAML `colors` block above lists the canonical dark palette; the `light-*` keys mirror it for the light theme.

- **Brand**
  - `hawcx-blue` (`#147FFD`) is the recognizable hue — used for focus rings, the aurora glow, the top-accent gradient on SummaryStrip, and dark-mode link/eyebrow text.
  - `hawcx-blue-600` (`#0552B5`) is the darker variant used wherever white text sits on brand-blue (primary buttons, light-mode links). White on `#147FFD` only clears 3.83:1 (fails AA body); on `#0552B5` it clears 7.29:1.
  - `hawcx-blue-strong` (`#3B82F6`) and `hawcx-blue-700` (`#1D4ED8`) are reserved for gradients and the hover state of primary buttons.
- **Surfaces** are a four-step scale per theme — `bg-page` (the outermost page), `bg-chrome` (sticky header and sidebar), `bg-surface` (cards, tables, primary content containers), `bg-raised` (inset controls like chips, code blocks, subtle hover states).
- **Foregrounds** are three tiers — `fg-1` for primary text, `fg-2` for secondary/metadata, `fg-3` for captions and deemphasized sub-text. All three clear WCAG AA body (≥ 4.5:1) on every surface in their own theme.
- **Semantic** colors (`success`, `warning`, `danger`, `info`) are paired with tone-pair tokens (`tone-*-fg`, `tone-*-bg`, `tone-*-bd`) that flip foreground luminance per theme so Chips and StatusPills stay legible without a per-theme override in every component.
- **Light-mode tone-pair foregrounds** (not duplicated in the YAML to keep the token count sane): `tone-success-fg: #15803D`, `tone-warn-fg: #854D0E`, `tone-danger-fg: #B91C1C`, `tone-info-fg: #1D4ED8`, `tone-violet-fg: #6D28D9`.

The aurora glow — a 480px brand-blue radial with 110px blur at 6–8% opacity in the bottom-right of the viewport — is the one decorative flourish. It's disabled entirely when `prefers-reduced-motion: reduce` is active.

## Typography

- **Radio Canada Big** is the display face. Used only for page titles and hero headlines; never for body copy. Its slightly condensed uppercase forms and subtle modernist geometry give the editorial feel.
- **Geist** is the body and UI workhorse. Variable weight, excellent at small sizes.
- **Geist Mono** carries all numeric and identifier content: key IDs, timestamps, URLs, dates, latencies, JSON payloads, and code blocks. The monospace treatment is a deliberate differentiator — the product surfaces a lot of opaque tokens and UUIDs; mono treatment says "this is a literal".
- **Michroma** is reserved for the `Hawcx` wordmark in lockup contexts (footer, login hero). Do not use for body or UI labels.

Key pattern: 10px uppercase-tracked labels (`eyebrow`) mark every section and KPI. They're `font-weight: 600` with 0.08em letter-spacing and set in `fg-3`. Combined with the hairline table treatment, the eyebrow labels give every page the feel of a dashboard in a trading terminal.

## Layout

The standard content frame is an 1120px centered column (`page-shell` component) with 48px horizontal padding and 40px top / 80px bottom padding. Every `/dashboard/**` route lives inside this frame — no exceptions. Exception: the login page (`/login`) uses a full-viewport editorial split-screen.

Spacing follows a 4-8-16-24-32-48-64 scale. Tailwind defaults are used directly; there is no custom spacing scale in the codebase. Cards and surfaces use 24px padding by default; inline controls use 8–16px.

Every row-like element (table rows, list items, SplitRow entries) is delineated by a 1px `border-2` (a very faint white-on-dark / black-on-light) hairline — never a shadow, never a heavier divider. This is the dominant visual convention in the product.

## Elevation & Depth

The product intentionally has *almost no elevation*. Cards do not cast shadows. The depth cue is hairline borders + a four-step background surface scale (`bg-page` → `bg-chrome` → `bg-surface` → `bg-raised`). Popovers, dropdowns, and dialogs are the only elements that use a subtle drop-shadow to signal they float above the page, and even there the shadow is tight and low-opacity.

The aurora glow is a decorative element, not a depth cue.

## Shapes

Four radii dominate: 4px (`sm`), 6px (`md`), 8px (`lg`), 12px (`xl`). Buttons use `md`, inputs use `md`, cards use `lg`, page shells and large containers use `xl`. Chips use `full` (pills). The two extremes (`xs` 2px, `2xl` 16px) are used sparingly — 2xl for the login hero card, xs for inline inset chips.

## Components

- **PageHeader + 1120px page shell** is the foundational layout. It provides the breadcrumb trail, h1 title, optional description, and the centered content column. Every dashboard route uses it.
- **SummaryStrip** — a hairline-bordered horizontal KPI row with 2-4 cells. Each cell is a 10px eyebrow label + 18px tabular-num value + 11px caption sub. A 2px brand-blue gradient top-accent unifies it across the product.
- **SplitRow** — the foundational content row: left column is the label + description, right column is the value / action. Stacked SplitRows with `border-2` dividers make up every settings panel and info card.
- **Hairline table** — `bg-surface` outer frame with `rounded-lg` + `border-1`, header row in `bg-subtle` with 10px uppercase eyebrow column headers, body rows with `border-2` dividers and a subtle `bg-hover` on hover. Numeric cells in `Geist Mono`.
- **Chip / StatusPill** — tone-pair-colored pill for status communication. `full` radius, 10px uppercase eyebrow typography, 2px vertical padding. Tone is one of: `success`, `warn`, `danger`, `info`, `violet`, `neutral`.
- **CodeBlock** — filename eyebrow + `Geist Mono` content + copy-to-clipboard button. Background is `bg-raised` to differentiate from surrounding card content.
- **Button** — four variants: `primary` (hawcx-blue-600), `secondary` (bg-raised), `destructive` (danger-strong), `ghost` (transparent). All 36px tall, 6px radius. Primary buttons always show white text on the `hawcx-blue-600` variant for contrast.

## Do's and Don'ts

**Do:**
- Use `hawcx-blue-600` (or the `link-fg` token, which auto-flips per theme) for any body-sized brand-colored text. It's the only variant that clears AA body on every surface.
- Use `Geist Mono` for any opaque identifier, timestamp, URL, or numeric count. Mono treatment is a differentiator in this product, not a casual choice.
- Wrap decorative animations in `@media (prefers-reduced-motion: reduce) { ... }` — the product disables the aurora glow entirely under reduced-motion and zeroes all animation/transition durations.
- Label every icon-only button with `aria-label`. The audit found multiple gaps here and they're all plugged; regressions will be caught.
- Use the 1120px page shell for every `/dashboard/**` route. Breaking out of it is a design decision, not a default.

**Don't:**
- Do NOT use `hawcx-blue` (`#147FFD`) for primary button backgrounds. White text on `#147FFD` fails AA body. Route through `--primary` (which is `hawcx-blue-600`) or use `button-primary` component tokens.
- Do NOT use drop shadows on cards. Depth in this product is communicated via hairline borders and surface-level color, not shadows.
- Do NOT use pure neutrals for backgrounds (`#FFFFFF`, `#000000`, `#0A0A0A`). Every surface carries a ~2% cool-blue bias; reaching for a pure neutral breaks that intentional bias.
- Do NOT mix display and body font families on the same line. Radio Canada Big is for headlines only; body text is always Geist.
- Do NOT add component-level `:focus-visible` overrides. There is a single global ring treatment (`2px solid var(--hawcx-blue)` with offset) — components should inherit it.
- Do NOT introduce a new chip/pill shape outside the `Chip` / `StatusPill` primitives. Six tone pairs are already defined and flip per theme.
