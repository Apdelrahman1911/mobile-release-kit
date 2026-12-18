"""Programmatic UI geometry, CSP, interactive-flow, and screenshot audit via ui-test-actions v5.6.0.

Drives the live Vite browser preview through ui-test-actions' loopback WebDriver transport
across all 11 workspace pages, all tabs (including Direct Delivery #79), disclosures, modals,
3 viewport sizes (1440x900, 1280x840, 920x640), and Light/Dark themes.
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import sys
import time

from macos_release_ui import PAGE_HEADINGS, UI_TEST_ACTION_REVISION
from test_ui_with_ui_test_actions import PAGE_TABS, load_example, preview_browser

GEOMETRY_JS = r"""
const label = arguments[0];
const doc = document.documentElement;
const overflowX = Math.max(0, Math.round(doc.scrollWidth - doc.clientWidth));
const isVis = (el) => {
  if (!el || typeof el.getBoundingClientRect !== 'function') return false;
  if (typeof el.checkVisibility === 'function' && !el.checkVisibility()) return false;
  const r = el.getBoundingClientRect();
  return r.width > 0.5 && r.height > 0.5;
};
const describe = (el) => {
  const tag = el.tagName.toLowerCase();
  const cls = typeof el.className === 'string' ? el.className.trim().split(/\s+/).slice(0, 3).join('.') : '';
  const text = (el.getAttribute('aria-label') || el.innerText || el.value || '').trim().replace(/\s+/g, ' ').slice(0, 48);
  return `${tag}${cls ? '.' + cls : ''}${text ? '[' + text + ']' : ''}`;
};

const interactive = [...document.querySelectorAll('button, a[href], input, select, textarea, [role="tab"], summary')]
  .filter(isVis);

const tinyTargets = [];
const clippedControls = [];
const rawUnstyledButtons = [];
for (const el of interactive) {
  const r = el.getBoundingClientRect();
  const tag = el.tagName.toLowerCase();
  const type = (el.getAttribute('type') || '').toLowerCase();
  if (tag !== 'input' || (type !== 'checkbox' && type !== 'radio')) {
    if (r.width < 24 || r.height < 24) {
      tinyTargets.push({ el: describe(el), w: Math.round(r.width), h: Math.round(r.height) });
    }
  }
  if ((tag === 'button' || el.getAttribute('role') === 'tab') && el.scrollWidth > el.clientWidth + 2) {
    clippedControls.push({ el: describe(el), scrollW: el.scrollWidth, clientW: el.clientWidth });
  }
  if (tag === 'button' && !el.className.trim()) {
    const cs = getComputedStyle(el);
    const padX = parseFloat(cs.paddingLeft || '0') + parseFloat(cs.paddingRight || '0');
    const radius = parseFloat(cs.borderTopLeftRadius || '0');
    const inStyledGroup = Boolean(el.closest('.shell-theme, .tabs, .ui-data-table, .asc-distribution, .guided-step-nav, .guided-groups'));
    if (!inStyledGroup && (padX < 8 || radius < 4)) {
      rawUnstyledButtons.push(describe(el));
    }
  }
}

// Check sibling interactive controls that touch (gap < 3px) or overlap.
const touchingControls = [];
const overlappingControls = [];
const byParent = new Map();
for (const el of interactive) {
  const p = el.parentElement;
  if (!p) continue;
  if (!byParent.has(p)) byParent.set(p, []);
  byParent.get(p).push(el);
}
for (const [parent, children] of byParent.entries()) {
  const isSegmented = Boolean(parent.matches('.shell-theme, [role="tablist"], .tabs, .ui-tabs__list, .ui-data-table__filter-group'));
  for (let i = 0; i < children.length; i++) {
    const a = children[i].getBoundingClientRect();
    for (let j = i + 1; j < children.length; j++) {
      const b = children[j].getBoundingClientRect();
      const ix = Math.max(0, Math.min(a.right, b.right) - Math.max(a.left, b.left));
      const iy = Math.max(0, Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top));
      if (ix * iy > 4) {
        overlappingControls.push({ a: describe(children[i]), b: describe(children[j]), area: Math.round(ix * iy) });
        continue;
      }
      // Same horizontal row: vertical overlap >= 8px (skip intentional segmented tab/theme bars)
      if (!isSegmented && iy >= 8) {
        const gapX = Math.max(b.left - a.right, a.left - b.right);
        if (gapX >= 0 && gapX < 3) {
          touchingControls.push({ axis: 'x', gap: Number(gapX.toFixed(1)), a: describe(children[i]), b: describe(children[j]) });
        }
      }
    }
  }
}

// Check inline style attributes (blocked by native Tauri CSP `style-src 'self'`).
const inlineStyleNodes = [...document.querySelectorAll('[style]')]
  .filter(isVis)
  .map(el => ({ el: describe(el), style: (el.getAttribute('style') || '').slice(0, 80) }));

// Check genuinely unstyled .panel usage (missing card border-radius/padding).
const unstyledPanels = [...document.querySelectorAll('.panel')].filter(el => {
  if (!isVis(el)) return false;
  const cs = getComputedStyle(el);
  return parseFloat(cs.borderTopLeftRadius || '0') < 6 || parseFloat(cs.paddingTop || '0') < 10;
}).map(describe);

return {
  label,
  viewport: { width: window.innerWidth, height: window.innerHeight },
  theme: document.documentElement.dataset.theme || 'system',
  overflowX,
  interactiveCount: interactive.length,
  tinyTargets,
  clippedControls,
  rawUnstyledButtons,
  touchingControls,
  overlappingControls,
  inlineStyleNodes,
  unstyledPanels,
};
"""


def set_viewport(ui, width: int, height: int) -> None:
    ui.post("/goog/cdp/execute", {
        "cmd": "Emulation.setDeviceMetricsOverride",
        "params": {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False},
    })
    time.sleep(0.12)


def capture(ui, out_dir: Path, slug: str, findings: list[dict], *, screenshot: bool = True) -> dict:
    start = time.monotonic()
    metrics = ui.read(GEOMETRY_JS, slug)
    metrics["auditMs"] = round((time.monotonic() - start) * 1000, 1)
    if screenshot:
        shot = ui.post("/goog/cdp/execute", {"cmd": "Page.captureScreenshot", "params": {"format": "png"}})
        png_path = out_dir / f"{slug}.png"
        png_path.write_bytes(base64.b64decode(shot["data"]))
        metrics["screenshot"] = png_path.name
    findings.append(metrics)
    return metrics


def set_theme(ui, theme_name: str) -> None:
    aria_map = {
        "Light": "Use light appearance",
        "Dark": "Use dark appearance",
        "System": "Follow system appearance",
    }
    ui.click('aside.app-sidebar button', aria_map[theme_name])
    time.sleep(0.1)


def run_audit(ui, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    findings: list[dict] = []
    timings: dict[str, float] = {}

    # 1. Default 1280x840 Light audit across all 11 pages + key tabs + disclosures.
    set_viewport(ui, 1280, 840)
    load_example(ui)
    set_theme(ui, "Light")
    pages = [
        "Overview", "Build & release", "Store Console", "Store listing",
        "Signing & accounts", "GitHub", "Build tools", "Project settings",
        "Build files", "Recover work", "Automation",
    ]
    for page in pages:
        t0 = time.monotonic()
        ui.page(page)
        timings[f"nav:{page}"] = round((time.monotonic() - t0) * 1000, 1)
        slug = "light-1280-" + page.lower().replace("&", "and").replace(" ", "-")
        capture(ui, out_dir, slug, findings, screenshot=True)

        # Exercise every tab on tabbed pages
        if page in PAGE_TABS:
            for tab in PAGE_TABS[page][1:]:
                ui.tab(tab)
                tab_slug = f"{slug}--{tab.lower().replace('&', 'and').replace(' ', '-')}"
                capture(ui, out_dir, tab_slug, findings, screenshot=(tab in {"Local Builds", "Workflows & CI", "Local Git & Branches", "Store text"}))

        # Exercise Store Console tabs including Direct Delivery (#79)
        if page == "Store Console":
            for sc_tab in ("App Store Connect", "Google Play", "Direct Delivery"):
                ui.tab(sc_tab, '[aria-label="Store console views"] ')
                sc_slug = f"{slug}--{sc_tab.lower().replace(' ', '-')}"
                capture(ui, out_dir, sc_slug, findings, screenshot=True)
            # Exercise Direct Delivery Google Play preflight + prepare + production confirmation
            ui.click('[role="tabpanel"] button', '1. Run preflight')
            time.sleep(0.15)
            ui.click('[role="tabpanel"] button', '2. Prepare plan & digest')
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--direct-delivery-play-prepared", findings, screenshot=True)
            # Switch to App Store Connect + IPA upload opt-in blocker state
            ui.click('[role="tabpanel"] button', 'App Store Connect')
            time.sleep(0.15)
            ui.click('[role="tabpanel"] button', '1. Run preflight')
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--direct-delivery-asc", findings, screenshot=True)

        # Exercise ProgressiveDisclosure expansion on Build tools
        if page == "Build tools":
            ui.read("""
                for (const d of document.querySelectorAll('main details')) {
                  d.open = true;
                }
            """)
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--disclosures-open", findings, screenshot=True)

    # 2. Quick Jump command palette + Help dialog modals
    ui.page("Overview")
    ui.click("button", "Quick jump")
    time.sleep(0.15)
    capture(ui, out_dir, "light-1280-modal-quick-jump", findings, screenshot=True)
    ui.key("Escape")
    time.sleep(0.1)

    # 3. Dark theme at default 1280x840 across representative screens
    set_theme(ui, "Dark")
    for page in ("Overview", "Store Console", "Build tools", "Project settings", "GitHub"):
        ui.page(page)
        slug = "dark-1280-" + page.lower().replace("&", "and").replace(" ", "-")
        capture(ui, out_dir, slug, findings, screenshot=True)
        if page == "Store Console":
            ui.tab("Direct Delivery", '[aria-label="Store console views"] ')
            capture(ui, out_dir, f"{slug}--direct-delivery", findings, screenshot=True)

    # 4. Compact minimum window size (920x640) & wide (1440x900) in Light theme
    set_theme(ui, "Light")
    for width, height, tag in ((920, 640, "compact-920"), (1440, 900, "wide-1440")):
        set_viewport(ui, width, height)
        for page in ("Overview", "Build & release", "Store Console", "Project settings", "Build tools"):
            ui.page(page)
            slug = f"light-{tag}-" + page.lower().replace("&", "and").replace(" ", "-")
            capture(ui, out_dir, slug, findings, screenshot=(tag == "compact-920" or page in {"Overview", "Project settings"}))

    # Summarize defects
    totals = {
        "overflowStates": sum(1 for f in findings if f["overflowX"] > 1),
        "touchingControlEvents": sum(len(f["touchingControls"]) for f in findings),
        "overlappingControlEvents": sum(len(f["overlappingControls"]) for f in findings),
        "tinyTargetEvents": sum(len(f["tinyTargets"]) for f in findings),
        "clippedControlEvents": sum(len(f["clippedControls"]) for f in findings),
        "rawUnstyledButtonEvents": sum(len(f["rawUnstyledButtons"]) for f in findings),
        "inlineStyleNodeEvents": sum(len(f["inlineStyleNodes"]) for f in findings),
        "unstyledPanelEvents": sum(len(f["unstyledPanels"]) for f in findings),
    }
    return {
        "schemaVersion": 1,
        "uiTestActionsRevision": UI_TEST_ACTION_REVISION,
        "statesAudited": len(findings),
        "totals": totals,
        "navigationMs": timings,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--action", required=True, type=Path)
    parser.add_argument("--driver", required=True, type=Path)
    parser.add_argument("--browser", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--strict", action="store_true", help="Exit nonzero if geometry/CSP defects are present")
    args = parser.parse_args()

    with preview_browser(args.action, args.driver, args.browser) as (ui, browser_version):
        report = run_audit(ui, args.out)
        report["browserVersion"] = browser_version

    report_path = args.out / "geometry-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"statesAudited": report["statesAudited"], "totals": report["totals"], "navigationMs": report["navigationMs"]}, indent=2))

    if args.strict:
        hard_defects = (
            report["totals"]["overflowStates"]
            + report["totals"]["overlappingControlEvents"]
            + report["totals"]["touchingControlEvents"]
            + report["totals"]["rawUnstyledButtonEvents"]
            + report["totals"]["unstyledPanelEvents"]
        )
        if hard_defects > 0:
            print(f"STRICT_GEOMETRY_AUDIT_FAILED: {hard_defects} defects", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
