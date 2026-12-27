"""Interact with the Vite browser preview via ui-test-actions' loopback WebDriver transport.

Run with --action /path/to/v5.9.2 --driver /path/to/chromedriver --browser /path/to/chrome.
The browser and ChromeDriver must match. Install desktop's locked npm dependencies first.
"""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from macos_release_ui import PAGE_HEADINGS, UI_TEST_ACTION_REVISION

DESKTOP = Path(__file__).resolve().parents[1]
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"
PAGE_TABS = {
    "Build & release": ["Version & Readiness", "Local Builds", "Store Release", "History"],
    "GitHub": ["Connection & Repo", "Local Git & Branches", "Workflows & CI", "Pull Requests & Activity"],
    "Signing & accounts": ["Vault & Storage", "Android", "Apple", "Providers"],
    "Store listing": ["Store text", "Screenshots & images", "Locale settings", "Requirements"],
}
ASC_TABS = ["Overview & Metadata", "Versions & Screenshots", "Builds & TestFlight", "Ratings & Reviews",
            "Monetization", "Analytics & Quality", "API Capabilities & Console Links"]
PLAY_SECTIONS = {"Release tracks & rollouts": "Release tracks & rollouts", "Listings & assets": "Listings & assets",
                 "Reviews": "Reviews", "Vitals": "Vitals", "Monetization": "Monetization",
                 "Capabilities": "Limitations and console links"}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def wait(check, message):
    end = time.monotonic() + 8
    while True:
        result = check()
        if result:
            return result
        if time.monotonic() >= end:
            raise AssertionError(message)
        time.sleep(0.075)


class Browser:
    def __init__(self, connection, session):
        self.connection = connection
        self.prefix = "/session/" + session
        self.generation = 0

    def ax_headings(self):
        # Read Chromium's accessibility tree independently of the DOM locators.
        from semantics import match_node
        self.generation += 1
        tree = self.post("/goog/cdp/execute", {"cmd": "Accessibility.getFullAXTree", "params": {}})
        nodes = []
        for item in tree["nodes"]:
            if item.get("ignored"):
                continue
            node = {"role": item["role"]["value"], "id": item["nodeId"],
                    "name": item.get("name", {}).get("value", ""), "parent_id": item.get("parentId")}
            if match_node(node, {"role": "heading"}):
                nodes.append(node)
        return {"nodes": nodes, "snapshot_id": str(self.generation)}

    def post(self, route, payload):
        return self.connection.request("POST", self.prefix + route, payload)

    def read(self, script, *args):
        return self.post("/execute/sync", {"script": script, "args": list(args)})

    def element(self, selector, name=None):
        def locate():
            rows = self.read("""
                return [...document.querySelectorAll(arguments[0])].filter(e => e.checkVisibility()
                    && (arguments[1] === null || (e.getAttribute('aria-label') || e.innerText).trim() === arguments[1]))
            """, selector, name)
            require(len(rows) <= 1, f"Ambiguous {selector} {name}")
            return rows[0] if rows else None
        return wait(locate, f"Missing visible {selector} {name}")

    def click(self, selector, name=None):
        self.click_element(self.element(selector, name))

    def click_element(self, element):
        # Center off-screen controls so the sticky toolbar cannot intercept WebDriver's click.
        self.read("arguments[0].scrollIntoView({block:'center',inline:'nearest',behavior:'instant'})", element)
        self.post("/element/" + element[ELEMENT] + "/click", {})

    def choose(self, selector, value):
        select = self.element(selector)
        option = self.read("return [...arguments[0].options].find(o=>o.value===arguments[1])", select, value)
        require(option, f"Missing option {value}")
        self.post("/element/" + option[ELEMENT] + "/click", {})
        require(self.read("return arguments[0].value", select) == value, f"Did not select {value}")

    def shortcut(self, modifier, letter):
        keys = {"Meta": "\ue03d", "Control": "\ue009"}
        self.post("/actions", {"actions": [{"type": "key", "id": "keyboard", "actions": [
            {"type": "keyDown", "value": keys[modifier]}, {"type": "keyDown", "value": letter},
            {"type": "keyUp", "value": letter}, {"type": "keyUp", "value": keys[modifier]},
        ]}]})

    def key(self, name):
        value = {"ArrowRight": "\ue014", "ArrowLeft": "\ue012", "Home": "\ue011",
                 "ArrowDown": "\ue015", "ArrowUp": "\ue013", "Enter": "\ue007", "End": "\ue010", "Escape": "\ue00c", "Tab": "\ue004"}[name]
        self.post("/actions", {"actions": [{"type": "key", "id": "keyboard", "actions": [
            {"type": "keyDown", "value": value}, {"type": "keyUp", "value": value},
        ]}]})

    def enter(self, selector, value):
        element = self.element(selector)
        self.post("/element/" + element[ELEMENT] + "/value", {"text": value})

    def page(self, name):
        nav = 'nav[aria-label="Workspace navigation"]'
        from snapshot_engine import diff_snapshots
        from semantics import match_node
        previous_page = self.read("return document.querySelector('nav [aria-current=page]')?.getAttribute('aria-label')")
        before = self.ax_headings()
        self.click(nav + " button", name)
        self.element(nav + ' [aria-current="page"]', name)
        heading = "Northstar Notes" if name == "Overview" else PAGE_HEADINGS[name]
        self.element("h1", heading)
        after = self.ax_headings()
        require(any(match_node(node, {"role": "heading", "label": heading}) for node in after["nodes"]),
                f"Missing accessibility heading {heading}")
        if previous_page != name:
            delta = diff_snapshots({"raw": before, "generation": self.generation - 1}, after,
                                   curr_generation=self.generation, full_recovery_ratio=1)
            require(delta.get("recovery_reason") == "edit_ratio_exceeded"
                    or any(delta.get(field) for field in ("added", "removed", "modified")), "No heading tree change")

    def tab(self, name, scope=""):
        selector = scope + '[role="tab"]'
        # The optional running, attention or count badge is separate from the tab title.
        matches = self.read("""
            return [...document.querySelectorAll(arguments[0])].filter(tab => tab.checkVisibility()
                && [...tab.childNodes].filter(n=>n.nodeType===Node.TEXT_NODE)
                .map(n=>n.textContent).join('').trim()===arguments[1])
        """, selector, name)
        require(len(matches) == 1, f"Expected one visible tab {name}, found {len(matches)}")
        selected = matches[0]
        self.click_element(selected)
        require(self.read("""
            const tab = arguments[0], panel = document.getElementById(tab.getAttribute('aria-controls'));
            return tab.getAttribute('aria-selected') === 'true' && panel?.checkVisibility() && panel.getAttribute('aria-labelledby') === tab.id
                && panel.getAttribute('role') === 'tabpanel' && panel.innerText.trim().length > 0;
        """, selected), f"Inactive or empty panel for {name}")


def sidebar(ui, *, narrow=False):
    def width():
        return ui.read("return document.querySelector('aside.app-sidebar').getBoundingClientRect().width")
    expanded = width()
    ui.click("button", "Collapse sidebar")
    ui.element("button", "Expand sidebar")
    wait(lambda: width() < expanded, "Sidebar width did not decrease")
    if narrow:
        no_overflow(ui)
    ui.click("button", "Expand sidebar")
    wait(lambda: width() == expanded, "Sidebar did not expand")
    for modifier in ("Meta", "Control"):
        for name in ("Expand sidebar", "Collapse sidebar"):
            ui.shortcut(modifier, "b")
            ui.element("button", name)


CURRENT_WORKSPACE_PAGE = 'nav[aria-label="Workspace navigation"] [aria-current=page]'
PALETTE_INPUT = 'dialog[open] input[role=combobox]'


def palette_search(ui, query, expected, group):
    ui.click("button", "Quick jump")
    ui.enter(PALETTE_INPUT, query)
    labels = ui.read("""
        return [...document.querySelectorAll('dialog[open] [role=option]')]
            .filter(o => o.checkVisibility())
            .map(o => [o.closest('[role=group]').ariaLabel, o.querySelector('span').textContent]);
    """)
    require(labels == [[group, expected]], f"Search {query!r} returned {labels}")


def palette_alias(ui, query, page):
    palette_search(ui, query, page, "Pages")
    ui.key("Enter")
    ui.element(CURRENT_WORKSPACE_PAGE, page)
    ui.element('h1', PAGE_HEADINGS[page])
    ui.element('.command-trigger[aria-expanded=false]')
    ui.element('#main-content:focus')


def palette_expand_sidebar(ui):
    ui.click("button", "Collapse sidebar")
    palette_search(ui, "Expand sidebar", "Expand sidebar", "Appearance & View")
    ui.key("Enter")
    ui.element("button", "Collapse sidebar")


def palette_keyboard(ui):
    ui.click("button", "Quick jump")
    ui.key("Escape")
    ui.element('.command-trigger:focus[aria-expanded=false]')
    # Navigation places focus on the new page's main region.
    ui.page("Overview")
    trigger = ui.element("main:focus")
    for modifier in ("Meta", "Control"):
        ui.shortcut(modifier, "k")
        ui.element(PALETTE_INPUT + ":focus")
        ui.key("Escape")
        ui.element('.command-trigger[aria-expanded=false]')
        require(ui.read("return document.activeElement === arguments[0]", trigger),
                f"{modifier}+K then Escape lost the original focus")


def palette_footer(ui):
    ui.click("button", "Quick jump")
    try:
        footer = ui.element("dialog[open] footer.command-hints")
        hints = ui.read("""
            return [...arguments[0].children].map(hint => {
                const key = hint.querySelector('kbd');
                const rect = hint.getBoundingClientRect();
                const visible = [rect.left + 1, rect.right - 1].every(x =>
                    hint.contains(document.elementFromPoint(x, rect.top + rect.height / 2)));
                return [key.querySelector('[aria-hidden=true]')?.textContent ?? key.textContent,
                        hint.lastChild.textContent.trim(), visible];
            });
        """, footer)
        sidebar_key = "⌘B" if ui.read("return /Mac|iPhone|iPad/.test(navigator.platform)") else "Ctrl+B"
        require(hints == [["↑↓", "Navigate", True], ["↵", "Select", True], ["Esc", "Close", True],
                          [sidebar_key, "Toggle sidebar after close", True]], f"Unexpected footer hints: {hints}")
    finally:
        ui.key("Escape")


def reduced_motion(ui):
    command = "Emulation.setEmulatedMedia"
    ui.post("/goog/cdp/execute", {"cmd": command, "params": {"features": [
        {"name": "prefers-reduced-motion", "value": "reduce"}]}})
    try:
        require(ui.read("return matchMedia('(prefers-reduced-motion: reduce)').matches"),
                "Reduced motion was not active")
        ui.page("Overview")
        palette_alias(ui, "vault", "Signing & accounts")
        ui.tab("Apple")
    finally:
        ui.post("/goog/cdp/execute", {"cmd": command, "params": {"features": []}})


def palette_arrows(ui):
    ui.click("button", "Quick jump")
    ui.enter(PALETTE_INPUT, "theme")
    for key, label in [("ArrowUp", "System theme"), ("ArrowDown", "Light theme")]:
        ui.key(key)
        active = ui.read("""
            const opt = document.getElementById(document.activeElement.getAttribute('aria-activedescendant'));
            return opt?.ariaSelected === 'true' && opt.innerText.trim();
        """)
        require(active == label, f"{key} expected {label}, got {active}")
    ui.key("Escape")
    ui.click("button", "Quick jump")
    ui.enter(PALETTE_INPUT, "build")
    ui.key("ArrowDown")
    ui.element('dialog [role=option][aria-selected=true]', "Build tools")
    ui.key("Enter")
    ui.element(CURRENT_WORKSPACE_PAGE, "Build tools")
    ui.element("h1", PAGE_HEADINGS["Build tools"])


def theme(ui):
    group = '[role="radiogroup"][aria-label="Appearance"]'
    ui.element(group)

    def verify_theme(value, label, *, require_focus=False):
        ui.element(group + ' button[role="radio"][aria-checked="true"]', label)
        actual = ui.read("""
            const radios = [...document.querySelectorAll(arguments[0] + ' button[role="radio"]')];
            const checked = radios.filter(r => r.getAttribute('aria-checked') === 'true');
            const rovingOk = radios.length === 3 && checked.length === 1 && checked[0].tabIndex === 0
                && radios.filter(r => r !== checked[0]).every(r => r.tabIndex === -1);
            return [document.documentElement.dataset.theme ?? 'system',
                getComputedStyle(document.documentElement).colorScheme,
                matchMedia('(prefers-color-scheme: dark)').matches,
                rovingOk,
                document.activeElement === checked[0]];
        """, group)
        expected = ("dark" if actual[2] else "light") if value == "system" else value
        require(actual[:2] == [value, expected], f"{label}: observed {actual}")
        require(actual[3], f"{label}: invalid roving tabindex state {actual}")
        if require_focus:
            require(actual[4], f"{label}: keyboard navigation did not focus the checked radio")

    for value, label in (("light", "Use light appearance"), ("dark", "Use dark appearance"),
                         ("system", "Follow system appearance")):
        ui.click(group + ' button[role="radio"]', label)
        verify_theme(value, label)

    ui.read("arguments[0].focus()",
            ui.element(group + ' button[role="radio"][aria-checked="true"]', "Follow system appearance"))
    for key, value, label in (("ArrowRight", "light", "Use light appearance"),
                              ("ArrowRight", "dark", "Use dark appearance"),
                              ("Home", "light", "Use light appearance"),
                              ("End", "system", "Follow system appearance")):
        ui.key(key)
        verify_theme(value, label, require_focus=True)


def settings(ui):
    ui.page("Project settings")
    groups = 'nav[aria-label="Configuration groups"] button'
    labels = ["App & platforms", "Version & build", "Project defaults", "Signing & Store"]
    for index, label in enumerate(labels, 1):
        button = ui.element(groups + f":nth-child({index})")
        require(ui.read("return arguments[0].innerText.includes(arguments[1])", button, label), label)
        ui.click_element(button)
        require(ui.read("""
            const b=arguments[0]; return b.getAttribute('aria-current') === 'step'
                && document.getElementById(b.getAttribute('aria-controls')).checkVisibility()
        """, button), f"Settings group {label}")
    search = 'input[placeholder="Find any setting…"]'
    ui.enter(search, "android.applicationId")
    wait(lambda: ui.read("return document.querySelector('.guided-config-search').innerText.includes('1 matching settings')"),
         "Search did not find the Android application ID across groups")
    ui.enter(search, "_not_a_setting")
    ui.element("h2,h3,h4", "No matching settings")


def portfolio(ui):
    ui.page("Store Console")
    ui.tab("Portfolio")
    rows = ".unified-table tbody tr"
    def providers():
        return ui.read("return [...document.querySelectorAll('.unified-app-cell .badge')].map(e=>e.innerText.trim()).sort()")
    expected = ["App Store", "Google Play"]
    wait(lambda: providers() == expected, "Missing both portfolio fixture rows")
    for key, label in (("apple", "App Store"), ("google", "Google Play"), ("all", "Both providers")):
        ui.choose('.unified-filters > label:nth-child(2) select', key)
        require(providers() == (expected if key == "all" else [label]), f"Provider filter {label}: {providers()}")
        count = 2 if key == 'all' else 1
        require(ui.read("return document.querySelector('.unified-result-line').innerText.startsWith(arguments[0])",
                        f"Showing {count} of 2 apps"), "Incorrect portfolio app count")
    ui.enter('.unified-filters input[type="search"]', "no_such_store_app")
    require(providers() == [], "Search did not hide both apps")
    ui.element(".unified-portfolio h3", "No apps match your current filters")
    require(ui.read("return document.querySelector('.unified-result-line').innerText.startsWith('Showing 0 of 2 apps')"),
            "Filtered-empty portfolio lost its unfiltered total")
    ui.click(".unified-portfolio .empty-state button", "Reset filters")
    require(providers() == expected, "Reset did not restore both apps")
    for provider, tab in (("App Store", "App Store Connect"), ("Google Play", "Google Play")):
        ui.choose('.unified-filters > label:nth-child(2) select', 'apple' if provider == 'App Store' else 'google')
        identity = ui.read("return document.querySelector('.unified-app-cell code').textContent")
        ui.click(rows + " button", "Details")
        ui.element('[role="tab"][aria-selected="true"]', tab)
        if provider == "App Store":
            selected = ui.element(".asc-portfolio select")
            actual = ui.read("return arguments[0].selectedOptions[0].textContent.split(' · ').pop()", selected)
        else:
            selected = ui.element(".play-package-select[aria-pressed=true] code")
            actual = ui.read("return arguments[0].textContent", selected)
        require(actual == identity, f"Details for {identity} selected {actual}")
        ui.tab("Portfolio")
    ui.click(".unified-filters button", "Reset filters")


def keyboard_tabs(ui, group, names, provider=None):
    ui.page("Store Console")
    if provider:
        ui.tab(provider)
    scope = f'[role=tablist][aria-label="{group}"] '
    # Enter this tablist using the document's actual focus order as well.
    def focus_list():
        ui.key("Tab")
        return ui.read("return document.activeElement.matches(arguments[0])", scope + '[role=tab]')
    wait(focus_list, f"Tab did not reach {group}")
    steps = [("Home", names[0]), ("End", names[-1]), ("Home", names[0])]
    steps += [("ArrowRight", name) for name in [*names[1:], names[0]]]
    steps += [("ArrowLeft", name) for name in reversed(names)]
    for key, name in steps:
        ui.key(key)
        actual = ui.read("""
            const list = document.querySelector(arguments[0]), tab = document.activeElement;
            const panel = document.getElementById(tab.getAttribute('aria-controls'));
            const selected = list.querySelectorAll('[aria-selected=true]');
            if (selected.length !== 1 || selected[0] !== tab || tab.tabIndex !== 0 ||
                !panel?.checkVisibility() || panel.getAttribute('aria-labelledby') !== tab.id ||
                !panel.innerText.trim()) return null;
            return [...tab.childNodes].filter(n => n.nodeType === Node.TEXT_NODE)
                .map(n => n.textContent).join('').trim();
        """, scope.strip())
        require(actual == name, f"{key} expected focused and selected {name}, got {actual}")


def disclosure(ui, page, selector, pattern, *tabs, section=None):
    ui.page(page)
    for tab in tabs:
        ui.tab(tab)
    if section:
        summary = ui.element("details > summary", section)
        require(ui.read("return !arguments[0].parentElement.open", summary), f"{section} started expanded")
        ui.click_element(summary)
        require(ui.read("return arguments[0].parentElement.open", summary), f"{section} stayed closed")
        wait(lambda: ui.read("return document.querySelectorAll(arguments[0]).length > 0", selector),
             f"{section} content did not mount")
    toggle = '.app-topbar .tech-toggle input[type=checkbox]'
    ui.element('.tech-toggle', 'Show technical details')
    for shown in (False, True, False):
        if ui.read("return arguments[0].checked", ui.element(toggle)) != shown:
            ui.click(toggle)
        items = ui.read("""
            return [...document.querySelectorAll(arguments[0])]
                .map(e => [e.textContent.trim(), e.checkVisibility()]);
        """, selector)
        require(items and all(re.fullmatch(pattern, value) and visible == shown for value, visible in items),
                f"Technical details checked={shown}, observed {items}")


def more_filters(ui):
    ui.page("Store Console")
    ui.tab("Portfolio")
    button = ui.element(".unified-filters button", "More filters")
    for step, expanded in enumerate((False, True, False)):
        if step:
            ui.click_element(button)
        dates = ui.read("""
            const b = arguments[0];
            const dates = document.getElementById(b.getAttribute('aria-controls')).querySelectorAll('input[type=date]');
            return [b.ariaExpanded, [...dates].map(e=>[e.labels[0].textContent.trim(), e.checkVisibility()])];
        """, button)
        require(dates == [str(expanded).lower(), [["Updated from", expanded], ["Updated to", expanded]]],
                f"More filters expanded={expanded}: {dates}")


def combined_filters(ui):
    ui.page("Store Console")
    ui.tab("Portfolio")
    filters = '.unified-filters'
    provider = filters + ' > label:nth-child(2) select'
    search = filters + ' input[type=search]'
    def count(n):
        count_text = ui.read("return document.querySelector('.unified-result-line').innerText")
        rows = ui.read("return document.querySelectorAll('.unified-app-cell').length")
        require(count_text.startswith(f"Showing {n} of 2 apps") and rows == n, f"{count_text}, {rows} rows")
    count(2)
    ui.choose(provider, "google")
    ui.enter(search, "Northstar")
    count(1)
    ui.element(".unified-app-cell .badge", "Google Play")
    ui.enter(search, "_absent")
    count(0)
    ui.click(filters + " button", "Reset filters")
    count(2)
    for field, expected in [(provider, "all"), (search, "")]:
        require(ui.read("return arguments[0].value", ui.element(field)) == expected, "Reset left a filter set")


def settings_draft(ui):
    ui.page("Project settings")
    groups = 'nav[aria-label="Configuration groups"] button'
    ui.click(groups + ':nth-child(1)')
    field = ui.read("""
        return [...document.querySelectorAll('.guided-config-field input[type=text]')]
            .find(e => e.checkVisibility() && e.value === 'com.example.northstar');
    """)
    require(field, "Missing example app identifier")
    field_id = ui.read("return arguments[0].id", field)
    selector = f'.guided-config-field input[id="{field_id}"]'
    ui.enter(selector, ".qa")
    def assert_draft():
        require(ui.read("return arguments[0].value", ui.element(selector)) == 'com.example.northstar.qa',
                "Edited identifier was lost")
    assert_draft()
    ui.click(groups + ':nth-child(2)')
    ui.element(groups + ':nth-child(2)[aria-current=step]')
    require(not ui.read("return arguments[0].checkVisibility()", field), "Group 1 field remained visible")
    ui.click(groups + ':nth-child(1)')
    assert_draft()
    ui.click(groups + ':nth-child(2)')
    label = ui.read("return arguments[0].labels[0].textContent", field)
    ui.enter('input[placeholder="Find any setting…"]', label)
    ui.element(".guided-config-field label", label)
    assert_draft()


def narrow_screen(ui, page):
    ui.page(page)
    tabs = PAGE_TABS.get(page, [])
    if page == 'Store Console':
        tabs = ['Portfolio', 'App Store Connect', 'Google Play', 'Direct Delivery']
    for tab in tabs:
        ui.tab(tab)
        no_overflow(ui)
    no_overflow(ui)
    sidebar(ui, narrow=True)
    no_overflow(ui)


def no_overflow(ui):
    sizes = ui.read("""
        return [innerWidth, innerHeight, ...[document.documentElement, document.querySelector('.shell-main')]
            .map(e=>[e.scrollWidth, e.clientWidth])];
    """)
    require(sizes[:2] == [1024, 700] and all(w <= c for w, c in sizes[2:]), f"Viewport and content sizes: {sizes}")


def reviews(ui, apple, *, prepare, escape=False):
    ui.page("Store Console")
    ui.tab("App Store Connect" if apple else "Google Play")
    ui.tab("Ratings & Reviews" if apple else "Reviews")
    scope = ".asc-dashboard " if apple else ".play-dashboard "
    search = scope + 'input[type="search"]'
    cards = ".asc-review" if apple else ".play-review"
    before = ui.read("return [...document.querySelectorAll(arguments[0])].map(e=>e.innerText)", cards)
    require(len(before) == 2, "Expected two preview reviews")
    ui.enter(search, "FieldWriter" if apple else "Alex M.")
    def only_review_contains(text):
        return ui.read("""
            const rows = document.querySelectorAll(arguments[0]);
            return rows.length === 1 && rows[0].innerText.includes(arguments[1])
        """, cards, text)

    require(only_review_contains("FieldWriter" if apple else "Alex M."), "Search did not isolate the expected author")
    ui.click(scope + "button", "Clear filters")
    rating = ".asc-review-controls .asc-field:nth-child(2) select" if apple else ".play-review-filters label:first-child select"
    ui.choose(rating, "4")
    require(only_review_contains("DeskUser" if apple else "Sora K."), "Rating did not isolate the four-star review")
    ui.click(scope + "button", "Clear filters")
    reply_state = ".asc-review-controls .asc-field:nth-child(3) select" if apple else ".play-review-filters label:nth-child(2) select"
    ui.choose(reply_state, "unanswered")
    require(only_review_contains("FieldWriter" if apple else "Alex M."), "Response-state filter")
    ui.click(scope + "button", "Clear filters")
    require(ui.read("return [...document.querySelectorAll(arguments[0])].map(e=>e.innerText)", cards) == before,
            "Clearing review filters did not restore the original reviews")
    if not prepare:
        return
    review_approval(ui, apple, scope, cards, before, "QA preview only", escape)


def play_reply_whitespace(ui):
    ui.page("Store Console")
    ui.tab("Google Play")
    ui.tab("Reviews")
    cards = ".play-review"
    before = ui.read("return [...document.querySelectorAll(arguments[0])].map(e=>e.innerText)", cards)
    require(len(before) == 2, "Expected two preview reviews")
    review_approval(ui, False, ".play-dashboard ", cards, before,
                    "  QA  first line\n\n    second  line  ", False)


def review_approval(ui, apple, scope, cards, before, draft, escape):
    action = "Respond" if apple else "Prepare a reply"
    button = ui.element(scope + "button", action)
    require(ui.read("return !arguments[0].disabled", button),
            ui.read("return document.getElementById(arguments[0].getAttribute('aria-describedby'))?.innerText", button))
    ui.click(scope + "button", action)
    editor = ".asc-compose textarea" if apple else '[role="dialog"] textarea'
    ui.enter(editor, draft)
    require(ui.read("return arguments[0].value", ui.element(editor)) == draft, "Editor altered the draft")
    ui.click(scope + "button", "Review response" if apple else "Prepare reply")
    error = ui.read("return [...document.querySelectorAll('[role=alert]')].filter(e=>e.checkVisibility()).map(e=>e.innerText)")
    require(not error, str(error))
    ui.element('[role="dialog"]')
    submit = "Approve publish" if apple else "Submit approved reply"
    ui.element('[role="dialog"] button:disabled', submit)
    review = ("Works reliably on flights without losing edits." if apple
              else "Zero lag and completely usable offline on the train.")
    ui.element('[role="dialog"] p', review)
    if apple:
        ui.element(".asc-dialog__body", draft)
    else:
        require(ui.read("return arguments[0].value", ui.element(".play-modal textarea:disabled")) == draft.strip(),
                "Exact prepared draft missing")
    ui.click('[role="dialog"] input[type=checkbox]')
    ui.element('[role="dialog"] button:enabled', submit)
    ui.click('[role="dialog"] input[type=checkbox]')
    ui.element('[role="dialog"] button:disabled', submit)
    if escape:
        focused = ui.element('[role=dialog] input[type=checkbox]:focus')
        for modifier in ("Meta", "Control"):
            ui.shortcut(modifier, "k")
            require(ui.read("""return document.activeElement === arguments[0]
                && arguments[0].closest('[role=dialog]').checkVisibility()
                && !document.querySelector('dialog.command-palette[open]')
                && document.querySelector('.command-trigger').ariaExpanded === 'false'""", focused),
                    f"{modifier}+K interrupted the approval dialog")
        ui.key("Escape")
    else:
        ui.click('[role="dialog"] button', "Cancel")
    require(ui.read("return !document.querySelector('[role=dialog]')"), "Dialog remained open")
    require(ui.read("return [...document.querySelectorAll(arguments[0])].map(e=>e.innerText)", cards) == before,
            "Dismissing approval changed the displayed reviews")
    require(ui.read("return document.activeElement === arguments[0]", ui.element(scope + "button", action)),
            f"Expected focus on {action} after dismissal")


def load_example(ui):
    try:
        wait(lambda: ui.read("return document.title") == "Overview · Mobile Release Kit · Browser preview", "Preview identity")
    except AssertionError as exc:
        raise AssertionError((ui.read("return [location.href, document.title, document.body.innerText.slice(0,500)]"),
                              ui.post("/log", {"type": "browser"}))) from exc
    ui.element("h1", PAGE_HEADINGS["Overview"])
    ui.click(".shell-switcher-add", "Load example project")
    ui.element("h1", "Northstar Notes")


def run(ui):
    outcomes = {}
    def check(name, test):
        try:
            test()
            outcomes[name] = "Passed"
        except Exception as exc:
            outcomes[name] = f"Failed: {exc}"
        print(name, outcomes[name], file=sys.stderr, flush=True)

    load_example(ui)
    for name in PAGE_HEADINGS:
        check("Navigate / " + name, lambda: ui.page(name))
    check("Sidebar buttons and shortcuts", lambda: sidebar(ui))
    check("Light, dark and system computed theme", lambda: theme(ui))
    for name, tabs in PAGE_TABS.items():
        for tab in tabs:
            def visit_tab():
                ui.page(name)
                ui.tab(tab)
            check(name + " / " + tab, visit_tab)
    for group, labels in [("Pages", PAGE_HEADINGS), ("Appearance & View", [
            "Light theme", "Dark theme", "System theme", "Collapse sidebar", "Toggle technical details"])]:
        for label in labels:
            def search_label():
                palette_search(ui, label, label, group)
                ui.key("Escape")
            check("Quick jump search / " + label, search_label)
    check("Quick jump search / Expand sidebar", lambda: palette_expand_sidebar(ui))
    for alias, page in [("testflight", "Store Console"), ("vault", "Signing & accounts"), ("aab", "Build files")]:
        check("Quick jump alias / " + alias, lambda: palette_alias(ui, alias, page))
    check("Quick jump shortcuts, Escape and focus", lambda: palette_keyboard(ui))
    check("Quick jump keyboard hints footer", lambda: palette_footer(ui))
    check("Quick jump arrows and Enter", lambda: palette_arrows(ui))
    check("Settings groups and search", lambda: settings(ui))
    check("Portfolio filters, reset and both Details links", lambda: portfolio(ui))
    ui.page("Store Console")
    for tab in ("Portfolio", "Google Play", "Direct Delivery", "App Store Connect"):
        check("Console / " + tab, lambda: ui.tab(tab))
    for tab in ASC_TABS:
        check("Apple / " + tab, lambda: ui.tab(tab))
    check("Apple review filters", lambda: reviews(ui, True, prepare=False))
    check("Apple reply preparation and cancel", lambda: reviews(ui, True, prepare=True))
    ui.post("/refresh", {})  # Independent fixture after an Apple review failure.
    load_example(ui)
    ui.page("Store Console")
    ui.tab("Google Play")
    for tab, heading in PLAY_SECTIONS.items():
        def visit_section():
            ui.tab(tab, ".play-dashboard ")
            ui.element(".play-dashboard [role=tabpanel]:not([hidden]) h2", heading)
        check("Play section / " + heading, visit_section)
    def play_navigation():
        tabs = ".play-dashboard [role=tab]"
        require(ui.read("return document.querySelectorAll(arguments[0]).length", tabs) == 6, "Expected six Play tabs")
        ui.element(tabs + '[data-value=reviews] .tab-count', "1 unanswered")
        ui.tab("Capabilities", ".play-dashboard ")
        for name, heading in PLAY_SECTIONS.items():
            ui.post("/actions", {"actions": [{"type": "key", "id": "keyboard", "actions": [
                {"type": "keyDown", "value": "\ue014"}, {"type": "keyUp", "value": "\ue014"},
            ]}]})
            require(ui.read("return document.activeElement.matches(arguments[0])"
                            " && document.activeElement.innerText.startsWith(arguments[1])",
                            tabs + '[aria-selected=true]', name), f"ArrowRight did not select {name}")
            ui.element(".play-dashboard [role=tabpanel]:not([hidden]) h2", heading)
    check("Play sub-tab navigation", play_navigation)
    check("Play review filters", lambda: reviews(ui, False, prepare=False))
    check("Play reply preparation and cancel", lambda: reviews(ui, False, prepare=True))
    check("Play prepared whitespace, Cancel and return focus", lambda: play_reply_whitespace(ui))
    console = ["Portfolio", "App Store Connect", "Google Play", "Direct Delivery"]
    for group, names, provider in [("Store console views", console, None),
                                   ("Store console sections", ASC_TABS, console[1]),
                                   ("Google Play sections", list(PLAY_SECTIONS), console[2])]:
        check("Keyboard / " + group, lambda: keyboard_tabs(ui, group, names, provider))
    for page, selector, pattern, *tabs in [
        ("Overview", ".rp-overview .rp-kpi:first-child > p", r"Example workspace.*"),
        ("Store Console", ".unified-app-cell code", r"com\.example\.northstar", "Portfolio"),
    ]:
        check("Technical details / " + page, lambda: disclosure(ui, page, selector, pattern, *tabs))
    check("Technical details / GitHub", lambda: disclosure(ui, "GitHub", ".rp-workflow-card th:last-child",
          "SHA256", "Workflows & CI", section="Workflow file preview status"))
    check("Technical details / Play artifact hashes", lambda: disclosure(ui, "Store Console",
          ".play-artifacts tbody td:last-child code", r"[0-9a-f]{64}", "Google Play", "Release tracks & rollouts"))
    check("Portfolio date disclosure", lambda: more_filters(ui))
    check("Portfolio provider plus search and reset", lambda: combined_filters(ui))
    check("Settings draft across groups and search", lambda: settings_draft(ui))
    for apple in (True, False):
        ui.post("/refresh", {})
        load_example(ui)
        check(("Apple" if apple else "Play") + " approval Escape and return focus",
              lambda: reviews(ui, apple, prepare=True, escape=True))

    ui.post("/refresh", {})
    load_example(ui)
    ui.post("/window/rect", {"width": 1024, "height": 700})
    # Window decorations consume some of the outer rectangle. Test CSS pixels.
    ui.post("/goog/cdp/execute", {"cmd": "Emulation.setDeviceMetricsOverride", "params": {
        "width": 1024, "height": 700, "deviceScaleFactor": 1, "mobile": False}})
    for page in ["Overview", "Store Console", "GitHub", "Project settings", "Build & release"]:
        check("1024 × 700 / " + page, lambda: narrow_screen(ui, page))
    check("Reduced motion navigation and tab interaction", lambda: reduced_motion(ui))
    audit(ui, check)
    return outcomes


# Wrap the preview API exports in the temporary Vite build. Log operation names
# before dispatch so a rejected (or silently swallowed) mutation still fails QA.
AUDITED_BUILD = """
import {build} from 'vite';
const trace = `function record(api, op) { console.info('MRK_QA_CALL ' + api + '.' + op); }`;
const observer = {
    name: 'preview-call-observer', enforce: 'pre',
    load(id) {
        if (id.endsWith('/src/preview.ts')) return `
            import {previewApi as original} from ${JSON.stringify(id + '?qa-original')};
            ${trace}
            export const previewApi = new Proxy(original, {
                get(target, key) {
                    const value = target[key];
                    if (typeof value !== 'function') return value;
                    return (...args) => { record('desktop', key); return value.apply(target, args); };
                }
            });`;
        if (id.endsWith('/src/storeConsole/previewFixtures.ts')) return `
            import * as original from ${JSON.stringify(id + '?qa-original')};
            ${trace}
            function observe(factory, api, field) {
                return (...args) => {
                    const invoke = factory(...args);
                    return (command, payload) => {
                        record(api, payload.request[field]);
                        return invoke(command, payload);
                    };
                };
            }
            export const createPreviewAscInvoker = observe(original.createPreviewAscInvoker, 'apple', 'operation');
            export const createPreviewPlayInvoke = observe(original.createPreviewPlayInvoke, 'play', 'action');`;
    }
};
await build({plugins:[observer], build:{outDir:process.argv[1]}});
"""


def audit(ui, check):
    logs = ui.post("/log", {"type": "browser"})
    errors = [entry["message"] for entry in logs if entry["level"] == "SEVERE"]
    check("Zero console and page errors", lambda: require(not errors, errors))
    calls = {m[1] for entry in logs if (m := re.search(r'MRK_QA_CALL ([\w.]+)', entry["message"]))}
    # Explicit allowlist of read/prepare operations exercised by these journeys.
    allowed = {
        "desktop": "appInfo chooseProject snapshot catalog environmentRequirements",
        "apple": ("apps versions localizations appInfos availability pricing screenshots previews builds betaGroups "
                  "testers reviews purchases subscriptionGroups subscriptions metrics diagnostics sales analyticsRequests "
                  "analyticsReports analyticsInstances analyticsSegments capabilities prepareResponse"),
        "play": "snapshot prepareReply",
    }
    allowed_calls = {f"{api}.{op}" for api, ops in allowed.items() for op in ops.split()}
    required = {"desktop.chooseProject", "apple.prepareResponse", "play.prepareReply"}
    def api_calls():
        require(required <= calls, f"Missing observer controls: {sorted(required - calls)}")
        require(calls <= allowed_calls, f"Unexpected API calls: {sorted(calls - allowed_calls)}")
    check("Zero unexpected desktop or provider API calls", api_calls)
    requests = [json.loads(entry["message"])["message"] for entry in ui.post("/log", {"type": "performance"})]
    methods = {msg["params"]["request"]["method"] for msg in requests if msg["method"] == "Network.requestWillBeSent"}
    check("Zero HTTP write requests", lambda: require("GET" in methods and methods <= {"GET", "HEAD", "OPTIONS"}, methods))


def launch(stack, argv, pattern, **kwargs):
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True, **kwargs)
    def stop():
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        child.stdout.close()
    stack.callback(stop)
    deadline = time.monotonic() + 30
    output = ""
    with selectors.DefaultSelector() as events:
        events.register(child.stdout, selectors.EVENT_READ)
        while events.select(max(0, deadline - time.monotonic())):
            chunk = os.read(child.stdout.fileno(), 4096)
            if not chunk:
                break
            output += chunk.decode(errors="replace")
            match = re.search(pattern + r"(?=\D)", output)
            if match:
                return int(match[1])
            if time.monotonic() >= deadline:
                break
    raise RuntimeError(f"{argv[0]} did not report a listening port within 30 seconds")


@contextmanager
def preview_browser(action, driver, browser):
    revision = subprocess.check_output(["git", "-C", action, "rev-parse", "HEAD"], text=True).strip()
    require(revision == UI_TEST_ACTION_REVISION, "Expected pinned ui-test-actions v5.9.2")
    subprocess.run(["git", "-C", action, "diff", "--quiet", "HEAD", "--",
                    "webdriver_driver.py", "semantics.py", "snapshot_engine.py"], check=True)
    sys.path.insert(0, str(action.resolve()))
    from webdriver_driver import WebDriverConnection

    with TemporaryDirectory(prefix="mrk-ui-") as temp, ExitStack() as cleanup:
        out = Path(temp) / "dist"
        subprocess.run(["node", "--input-type=module", "-e", AUDITED_BUILD, str(out)],
                       cwd=DESKTOP, env={**os.environ, "VITE_MRK_BROWSER_PREVIEW": "1"}, check=True,
                       stdout=sys.stderr)
        preview_port = launch(cleanup, [
            "node", "--input-type=module", "-e",
            """import {preview} from 'vite';
            const server = await preview({build:{outDir:process.argv[1]}, preview:{host:'127.0.0.1',port:0}});
            console.log('preview-port=' + server.httpServer.address().port);""", str(out)
        ], r"preview-port=(\d+)", cwd=DESKTOP)
        port = launch(cleanup, [driver, "--port=0"], r"started successfully on port (\d+)")
        client = WebDriverConnection(f"http://127.0.0.1:{port}")
        session = client.request("POST", "/session", {"capabilities": {"alwaysMatch": {
            "browserName": "chrome", "goog:loggingPrefs": {"browser": "ALL", "performance": "ALL"}, "goog:chromeOptions": {"binary": str(browser.resolve()), "args": [
                "--headless", "--window-size=1440,1000", "--password-store=basic", "--use-mock-keychain",
                "--disable-background-networking", "--no-first-run", "--disable-sync",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1", "--no-proxy-server",
                "--user-data-dir=" + str(Path(temp) / "profile"),
            ]}}}})
        ui = Browser(client, session["sessionId"])
        cleanup.callback(client.request, "DELETE", ui.prefix)
        ui.post("/goog/cdp/execute", {"cmd": "Page.addScriptToEvaluateOnNewDocument", "params": {"source": """
            addEventListener('unhandledrejection', e => console.error('Unhandled rejection', e.reason));
            addEventListener('error', e => { if (e.message) console.error('Page error', e.message); });
        """}})
        ui.post("/url", {"url": f"http://127.0.0.1:{preview_port}/"})
        yield ui, session["capabilities"]["browserVersion"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("action", "driver", "browser"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    with preview_browser(args.action, args.driver, args.browser) as (ui, version):
        results = run(ui)
        print(json.dumps({"actionRevision": UI_TEST_ACTION_REVISION, "browserVersion": version, "flows": results}, indent=2))
        passed = sum(result == "Passed" for result in results.values())
        print(f"ui-test-actions: {passed}/{len(results)} checks passed", file=sys.stderr)
        sys.exit(passed != len(results))
