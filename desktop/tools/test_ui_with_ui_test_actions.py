"""Interact with the Vite browser preview via ui-test-actions' loopback WebDriver transport.

Run with --action /path/to/v4.4.2 --driver /path/to/chromedriver --browser /path/to/chrome.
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


def sidebar(ui):
    def width():
        return ui.read("return document.querySelector('aside.app-sidebar').getBoundingClientRect().width")
    expanded = width()
    ui.click("button", "Collapse sidebar")
    ui.element("button", "Expand sidebar")
    wait(lambda: width() < expanded, "Sidebar width did not decrease")
    ui.click("button", "Expand sidebar")
    wait(lambda: width() == expanded, "Sidebar did not expand")
    for modifier in ("\ue03d", "\ue009"):  # Meta, Control
        for name in ("Expand sidebar", "Collapse sidebar"):
            ui.post("/actions", {"actions": [{"type": "key", "id": "keyboard", "actions": [
                {"type": "keyDown", "value": modifier}, {"type": "keyDown", "value": "b"},
                {"type": "keyUp", "value": "b"}, {"type": "keyUp", "value": modifier},
            ]}]})
            ui.element("button", name)


def theme(ui):
    for value, label in (("light", "Use light appearance"), ("dark", "Use dark appearance"),
                         ("system", "Follow system appearance")):
        ui.click("button", label)
        ui.element('button[aria-pressed="true"]', label)
        actual = ui.read("""
            return [document.documentElement.dataset.theme ?? 'system',
                getComputedStyle(document.documentElement).colorScheme,
                matchMedia('(prefers-color-scheme: dark)').matches];
        """)
        expected = ("dark" if actual[2] else "light") if value == "system" else value
        require(actual[:2] == [value, expected], f"{label}: observed {actual}")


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
        ui.click(rows + " button", "Details")
        ui.element('[role="tab"][aria-selected="true"]', tab)
        ui.tab("Portfolio")
    ui.click(".unified-filters button", "Reset filters")


def reviews(ui, apple, *, prepare):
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
    action = "Respond" if apple else "Prepare a reply"
    button = ui.element(scope + "button", action)
    require(ui.read("return !arguments[0].disabled", button),
            ui.read("return document.getElementById(arguments[0].getAttribute('aria-describedby'))?.innerText", button))
    ui.click(scope + "button", action)
    draft = "QA preview only"
    ui.enter(".asc-compose textarea" if apple else '[role="dialog"] textarea', draft)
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
        require(ui.read("return arguments[0].value", ui.element(".play-modal textarea:disabled")) == draft,
                "Exact prepared draft missing")
    ui.click('[role="dialog"] input[type=checkbox]')
    ui.element('[role="dialog"] button:enabled', submit)
    ui.click('[role="dialog"] input[type=checkbox]')
    ui.element('[role="dialog"] button:disabled', submit)
    ui.click('[role="dialog"] button', "Cancel")
    require(ui.read("return !document.querySelector('[role=dialog]')"), "Dialog remained open")
    require(ui.read("return [...document.querySelectorAll(arguments[0])].map(e=>e.innerText)", cards) == before,
            "Cancel changed the displayed reviews")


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
    check("Settings groups and search", lambda: settings(ui))
    check("Portfolio filters, reset and both Details links", lambda: portfolio(ui))
    ui.page("Store Console")
    for tab in ("Portfolio", "Google Play", "App Store Connect"):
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
    return outcomes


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
    require(revision == UI_TEST_ACTION_REVISION, "Expected pinned ui-test-actions v4.4.2")
    subprocess.run(["git", "-C", action, "diff", "--quiet", "HEAD", "--",
                    "webdriver_driver.py", "semantics.py", "snapshot_engine.py"], check=True)
    sys.path.insert(0, str(action.resolve()))
    from webdriver_driver import WebDriverConnection

    with TemporaryDirectory(prefix="mrk-ui-") as temp, ExitStack() as cleanup:
        out = Path(temp) / "dist"
        subprocess.run(["node", "node_modules/vite/bin/vite.js", "build", "--outDir", str(out)],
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
            "browserName": "chrome", "goog:loggingPrefs": {"browser": "ALL"}, "goog:chromeOptions": {"binary": str(browser.resolve()), "args": [
                "--headless", "--window-size=1440,1000", "--password-store=basic", "--use-mock-keychain",
                "--disable-background-networking", "--no-first-run", "--disable-sync",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1", "--no-proxy-server",
                "--user-data-dir=" + str(Path(temp) / "profile"),
            ]}}}})
        ui = Browser(client, session["sessionId"])
        cleanup.callback(client.request, "DELETE", ui.prefix)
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
