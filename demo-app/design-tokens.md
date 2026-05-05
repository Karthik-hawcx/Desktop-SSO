# Hawcx Design Tokens

_Author: Selva Kumaraswamy, CTO_

Source of truth: `src/app/globals.css` (`:root` + `.dark` blocks).
Both blocks carry identical values because the app mounts with
`<html className="dark">` and Tailwind's `darkMode: "class"` is active.

Use these CSS variables directly (`var(--hawcx-blue)`) or via arbitrary
Tailwind values (`bg-[var(--bg-surface)]`). Shadcn primitives continue to
read their conventional names (`--background`, `--primary`, etc.) which
are aliased to the tokens below.

## Brand

| Token                  | Value     | Use when                                   |
| ---------------------- | --------- | ------------------------------------------ |
| `--hawcx-blue`         | `#147FFD` | Primary buttons, links, focus ring, info.  |
| `--hawcx-blue-strong`  | `#3B82F6` | Emphasis variant on dense surfaces.        |
| `--hawcx-blue-600`     | `#0552B5` | Pressed / active state for primary.        |
| `--hawcx-blue-700`     | `#1D4ED8` | High-contrast overlays, badges on blue.    |

## Backgrounds (dark-first, layered)

| Token          | Value                         | Use when                                   |
| -------------- | ----------------------------- | ------------------------------------------ |
| `--bg-page`    | `#0A0A0A`                     | Root page background.                      |
| `--bg-chrome`  | `#171717`                     | Sidebar, top bar, popovers.                |
| `--bg-surface` | `#1D1D1D`                     | Cards, panels, modals.                     |
| `--bg-raised`  | `#262626`                     | Elevated chips, inputs, hover surfaces.    |
| `--bg-hover`   | `rgba(255,255,255,0.04)`      | Row / button hover overlay.                |
| `--bg-active`  | `rgba(255,255,255,0.08)`      | Row / button pressed overlay.              |

## Foreground scale

| Token         | Value     | Use when                          |
| ------------- | --------- | --------------------------------- |
| `--fg-1`      | `#FAFAFA` | Primary text, headings.           |
| `--fg-2`      | `#A3A3A3` | Secondary / body text, labels.    |
| `--fg-3`      | `#737373` | Tertiary / disabled / placeholder.|
| `--fg-invert` | `#171717` | Text on light or brand-blue fills.|

## Borders

| Token             | Value                    | Use when                                |
| ----------------- | ------------------------ | --------------------------------------- |
| `--border-1`      | `rgba(255,255,255,0.10)` | Default card / divider border.          |
| `--border-2`      | `rgba(255,255,255,0.06)` | Subtle in-card dividers.                |
| `--border-strong` | `rgba(255,255,255,0.16)` | Focus outlines, selected rows.          |

## Radii

| Token            | Value   | Use when                         |
| ---------------- | ------- | -------------------------------- |
| `--radius-xs`    | `2px`   | Pills inside dense tables.       |
| `--radius-sm`    | `4px`   | Small chips, tags.               |
| `--radius-md`    | `6px`   | Buttons, inputs.                 |
| `--radius-lg`    | `8px`   | Cards, panels, modals.           |
| `--radius-xl`    | `12px`  | Hero cards, prominent surfaces.  |
| `--radius-2xl`   | `16px`  | Marketing-grade surfaces.        |
| `--radius-full`  | `999px` | Avatars, circular buttons.       |

## Semantic

| Token             | Value                    | Use when                              |
| ----------------- | ------------------------ | ------------------------------------- |
| `--success`       | `#16A34A`                | Success text / icon.                  |
| `--success-soft`  | `rgba(22,163,74,0.12)`   | Success background fill.              |
| `--warning`       | `#FEF08A`                | Warning text / icon.                  |
| `--warning-bg`    | `#422006`                | Warning background fill.              |
| `--danger`        | `#EF4444`                | Error / destructive text.             |
| `--danger-strong` | `#DC2626`                | Pressed state for destructive action. |
| `--info`          | `#147FFD`                | Informational accents.                |
