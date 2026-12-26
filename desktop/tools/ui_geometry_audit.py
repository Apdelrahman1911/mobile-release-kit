"""Programmatic UI geometry, CSP, interactive-flow, and 100%-screen screenshot audit via ui-test-actions v5.9.0.

Drives the live Vite browser preview through ui-test-actions' loopback WebDriver transport
across ALL 11 workspace pages, ALL 33 tabs & sub-tabs (including all 7 App Store Connect
sub-tabs, all 6 Google Play sub-tabs, Direct Delivery Google Play & ASC), disclosures,
modals (Quick Jump, HelpDialog, ASC MutationDialog, Play Review Reply Approval), sidebar
collapse, 3 viewport sizes (1440x900, 1280x840, 920x640), and Light/Dark themes.
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import re
import sys
import time

from macos_release_ui import UI_TEST_ACTION_REVISION
from test_ui_with_ui_test_actions import ASC_TABS, PAGE_TABS, PLAY_SECTIONS, load_example, preview_browser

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


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower().replace("&", "and")).strip("-")


def set_viewport(ui, width: int, height: int) -> None:
    ui.post("/goog/cdp/execute", {
        "cmd": "Emulation.setDeviceMetricsOverride",
        "params": {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False},
    })
    time.sleep(0.12)


def capture(ui, out_dir: Path, slug: str, findings: list[dict], *, screenshot: bool = True, reset_scroll: bool = True) -> dict:
    if reset_scroll:
        ui.read("window.scrollTo(0, 0); const m = document.querySelector('main'); if (m) m.scrollTop = 0; return true;")
        time.sleep(0.05)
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


def wait_for_page_ready(ui, page: str) -> None:
    if page == "Project settings":
        end = time.monotonic() + 8.0
        while time.monotonic() < end:
            ready = ui.read("return Boolean(document.querySelector('nav[aria-label=\"Configuration groups\"]'))")
            if ready:
                break
            time.sleep(0.08)


def set_theme(ui, theme_name: str) -> None:
    aria_map = {
        "Light": "Use light appearance",
        "Dark": "Use dark appearance",
        "System": "Follow system appearance",
    }
    ui.click("aside.app-sidebar button", aria_map[theme_name])
    time.sleep(0.12)


def run_audit(ui, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    findings: list[dict] = []
    timings: dict[str, float] = {}

    # 1. Default 1280x840 Light audit across ALL 11 pages, ALL 33 tabs/sub-tabs, disclosures & modals.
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
        wait_for_page_ready(ui, page)
        timings[f"nav:{page}"] = round((time.monotonic() - t0) * 1000, 1)
        slug = "light-1280-" + slugify(page)
        capture(ui, out_dir, slug, findings, screenshot=True)

        # Exercise AND screenshot EVERY tab on tabbed pages (including default tab when GitHub auto-focuses Workflows & CI)
        if page in PAGE_TABS:
            tabs_to_visit = PAGE_TABS[page] if page == "GitHub" else PAGE_TABS[page][1:]
            for tab in tabs_to_visit:
                ui.tab(tab)
                time.sleep(0.1)
                capture(ui, out_dir, f"{slug}--{slugify(tab)}", findings, screenshot=True)

        # Exercise Store Console: Portfolio + all 7 ASC sub-tabs + ASC modal + all 6 Play sub-tabs + Play modal + Direct Delivery
        if page == "Store Console":
            # App Store Connect + all 7 sub-tabs + review MutationDialog
            ui.tab("App Store Connect", '[aria-label="Store console views"] ')
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--app-store-connect", findings, screenshot=True)
            for asc_tab in ASC_TABS:
                ui.tab(asc_tab, '[aria-label="Store console sections"] ')
                time.sleep(0.12)
                capture(ui, out_dir, f"{slug}--asc--{slugify(asc_tab)}", findings, screenshot=True)
                if asc_tab == "Ratings & Reviews":
                    # Open ASC compose form -> MutationDialog modal cleanly
                    opened_asc_modal = ui.read("""
                        const respond = [...document.querySelectorAll('.asc-dashboard button')].find(
                          b => b.checkVisibility() && !b.disabled && b.innerText.trim() === 'Respond'
                        );
                        if (!respond) return false;
                        respond.click();
                        return true;
                    """)
                    if opened_asc_modal:
                        time.sleep(0.15)
                        ui.enter(".asc-compose textarea", "Thank you for the helpful review.")
                        ui.click(".asc-dashboard button", "Review response")
                        time.sleep(0.2)
                        capture(ui, out_dir, f"{slug}--modal-asc-review-response", findings, screenshot=True)
                        ui.key("Escape")
                        time.sleep(0.12)

            # Google Play + all 6 sub-tabs + Play Review Reply Approval modal
            ui.tab("Google Play", '[aria-label="Store console views"] ')
            ui.read("if (document.activeElement instanceof HTMLElement) document.activeElement.blur(); return true;")
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--google-play", findings, screenshot=True)
            for play_tab in PLAY_SECTIONS:
                # Reviews tab label includes an unanswered count badge; match prefix safely
                ui.read("""
                    const target = arguments[0];
                    const tabs = [...document.querySelectorAll('[aria-label="Google Play sections"] [role="tab"]')];
                    const hit = tabs.find(t => t.innerText.trim().startsWith(target));
                    if (hit) { hit.click(); hit.blur(); }
                """, play_tab)
                time.sleep(0.12)
                capture(ui, out_dir, f"{slug}--play--{slugify(play_tab)}", findings, screenshot=True)
                if play_tab == "Reviews":
                    opened_play_modal = ui.read("""
                        const btn = [...document.querySelectorAll('.play-dashboard button')].find(
                          b => b.checkVisibility() && !b.disabled && /prepare a reply|prepare an updated reply/i.test(b.innerText)
                        );
                        if (btn) { btn.click(); return true; }
                        return false;
                    """)
                    if opened_play_modal:
                        time.sleep(0.2)
                        capture(ui, out_dir, f"{slug}--modal-play-review-reply", findings, screenshot=True)
                        ui.key("Escape")
                        time.sleep(0.12)

            # Direct Delivery (Google Play prepared + ASC preflight + ASC IPA blocked)
            ui.tab("Direct Delivery", '[aria-label="Store console views"] ')
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--direct-delivery", findings, screenshot=True)
            ui.click('[role="tabpanel"] button', "1. Run preflight")
            time.sleep(0.15)
            ui.click('[role="tabpanel"] button', "2. Prepare plan & digest")
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--direct-delivery-play-prepared", findings, screenshot=True)
            ui.click('[role="tabpanel"] button', "App Store Connect")
            time.sleep(0.15)
            ui.click('[role="tabpanel"] button', "1. Run preflight")
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--direct-delivery-asc", findings, screenshot=True)
            selected_ipa = ui.read("""
                const sel = [...document.querySelectorAll('[role="tabpanel"] select')]
                  .find(s => [...s.options].some(o => o.value === 'ipa-build-upload'));
                if (!sel) return false;
                const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
                setter.call(sel, 'ipa-build-upload');
                sel.dispatchEvent(new Event('change', { bubbles: true }));
                return sel.value === 'ipa-build-upload';
            """)
            if selected_ipa:
                time.sleep(0.15)
                ui.click('[role="tabpanel"] button', "1. Run preflight")
                time.sleep(0.15)
                capture(ui, out_dir, f"{slug}--direct-delivery-asc-ipa", findings, screenshot=True)

        # Exercise ProgressiveDisclosure expansion on Build tools & Project settings
        if page in ("Build tools", "Project settings"):
            ui.read("""
                for (const d of document.querySelectorAll('main details')) {
                  d.open = true;
                }
            """)
            time.sleep(0.15)
            capture(ui, out_dir, f"{slug}--disclosures-open", findings, screenshot=True)
            if page == "Project settings":
                # Open HelpDialog modal via first visible HelpButton (?)
                opened_help = ui.read("""
                    const btn = [...document.querySelectorAll('button.help-button')].find(b => b.checkVisibility());
                    if (btn) { btn.click(); return true; }
                    return false;
                """)
                if opened_help:
                    time.sleep(0.15)
                    capture(ui, out_dir, "light-1280-modal-help-dialog", findings, screenshot=True)
                    ui.key("Escape")
                    time.sleep(0.12)

    # 2. Quick Jump command palette modal + Collapsed sidebar state
    ui.page("Overview")
    ui.click("button", "Quick jump")
    time.sleep(0.15)
    capture(ui, out_dir, "light-1280-modal-quick-jump", findings, screenshot=True)
    ui.key("Escape")
    time.sleep(0.1)

    ui.click("button.shell-collapse-button", "Collapse sidebar")
    time.sleep(0.15)
    capture(ui, out_dir, "light-1280-sidebar-collapsed", findings, screenshot=True)
    ui.click("button.shell-collapse-button", "Expand sidebar")
    time.sleep(0.15)

    # 3. Dark theme at default 1280x840 across ALL 11 pages + Direct Delivery
    set_theme(ui, "Dark")
    for page in pages:
        ui.page(page)
        wait_for_page_ready(ui, page)
        slug = "dark-1280-" + slugify(page)
        capture(ui, out_dir, slug, findings, screenshot=True)
        if page == "Store Console":
            ui.tab("Direct Delivery", '[aria-label="Store console views"] ')
            time.sleep(0.12)
            capture(ui, out_dir, f"{slug}--direct-delivery", findings, screenshot=True)

    # 4. Compact minimum window size (920x640) & wide (1440x900) in Light theme
    set_theme(ui, "Light")
    for width, height, tag in ((920, 640, "compact-920"), (1440, 900, "wide-1440")):
        set_viewport(ui, width, height)
        for page in ("Overview", "Build & release", "Store Console", "Project settings", "Build tools", "GitHub"):
            ui.page(page)
            wait_for_page_ready(ui, page)
            slug = f"light-{tag}-" + slugify(page)
            capture(ui, out_dir, slug, findings, screenshot=True)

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
        "schemaVersion": 2,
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
            + report["totals"]["clippedControlEvents"]
            + report["totals"]["inlineStyleNodeEvents"]
            + report["totals"]["rawUnstyledButtonEvents"]
            + report["totals"]["unstyledPanelEvents"]
        )
        if hard_defects > 0:
            print(f"STRICT_GEOMETRY_AUDIT_FAILED: {hard_defects} defects", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
