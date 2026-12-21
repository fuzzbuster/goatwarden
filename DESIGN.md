---
name: Goatwarden Broker
description: Authenticated HTMX management interface
colors:
  background: "#0f172a"
  surface: "#1e293b"
  surface-alt: "#0b1220"
  border: "#334155"
  text: "#f1f5f9"
  muted: "#94a3b8"
  accent: "#38bdf8"
  accent-hover: "#0ea5e9"
  success: "#22c55e"
  danger: "#ef4444"
  warning: "#f59e0b"
  button-primary-text: "#082f49"
  button-success-text: "#052e16"
  button-danger-text: "#fff"
  error-text: "#fecaca"
  warning-text: "#fde68a"
  success-text: "#bbf7d0"
  success-background: "rgba(34, 197, 94, 0.14)"
  danger-background: "rgba(239, 68, 68, 0.14)"
  warning-background: "rgba(245, 158, 11, 0.14)"
  neutral-background: "rgba(148, 163, 184, 0.16)"
rounded:
  card: "0.625rem"
  control: "0.45rem"
  compact: "0.375rem"
  panel: "0.5rem"
  pill: "999px"
spacing:
  page-margin: "1.5rem"
  page-padding: "1.25rem"
---

## Overview

Goatwarden uses its existing dark management interface. The Secrets flow extends the same system as Approvals, Leases, and Audit Events. The interface favors clear task labels and visible operation results.

## Colors

Use the existing CSS variables in `internal/webui/static/style.css`. Accent identifies primary actions and active navigation. Success, warning, and error states use the existing semantic colors with text labels.

## Typography

Use the existing system sans-serif stack for controls and prose. Use monospace for Secret References, versions, IDs, and structured data. Existing page headings use 1.4rem; normal controls use 0.9rem.

## Layout

Authenticated pages use the wrapping top bar and a centered container up to 1120px wide. Group related controls and align filters with neighboring pages. On small screens, wrap actions and preserve readable references without horizontal page overflow.

At widths up to 640px, Secrets table rows stack their reference, labeled metadata, and actions. Edit and Delete remain visible without horizontal scrolling and have at least 44px touch targets.

## Elevation & Depth

Separate sections with existing surface fills and full borders. Keep normal management forms in the page flow. Deletion confirmation names the affected reference before its final action.

## Shapes

Use the existing card and control corner radii. Maintain the established button, input, badge, and table shapes.

## Components

Reuse `.btn`, `.form-group`, `.filter-grid`, `.table-wrap`, `.alert`, and the existing navigation. Forms have visible labels and error feedback. Empty states offer a next action. Secret reveal is deliberate, non-cacheable, and temporary; existing values never populate edit fields.

## Do's and Don'ts

- **Do** use the existing palette and system fonts.
- **Do** provide keyboard focus, descriptive labels, and responsive action placement.
- **Do** distinguish successful changes, unchanged imports, and failed operations.
- **Don't** display secret values in lists, errors, audit rows, or edit defaults.
- **Don't** replace neighboring page layouts or add decorative motion to management tasks.
