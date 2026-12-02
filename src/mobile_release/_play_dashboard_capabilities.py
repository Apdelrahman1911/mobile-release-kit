"""Honest Google Play API capability matrix and safe Console links.

Google Play does not expose an account-wide Publisher app list, Policy Center,
declarations, pre-launch reports, billing/payouts or bulk reports without a
customer-owned Cloud Storage export.  This module documents those boundaries
instead of scraping the Console or inventing data.
"""
from __future__ import annotations

PUBLISHER_BASE = "https://androidpublisher.googleapis.com/androidpublisher/v3"
REPORTING_BASE = "https://playdeveloperreporting.googleapis.com/v1beta1"
PUBLISHER_SCOPE = "https://www.googleapis.com/auth/androidpublisher"
REPORTING_SCOPE = "https://www.googleapis.com/auth/playdeveloperreporting"
CONSOLE_BASE = "https://play.google.com/console/developers"
CONSOLE_ROOT = "https://play.google.com/console"
GCS_BUCKET_EXAMPLES = ("pubsite_prod_rev_*", "pubsite_prod_*")

# This is declarative capability DATA, not a probe result.  "supported" means
# the dashboard has an official endpoint/verb for the capability; it does not
# imply that a particular account has the role/data.
PLAY_CAPABILITY_MATRIX = (
    {
        "id": "account.apps.publisher",
        "area": "account",
        "capability": "List every app in the developer account through Publisher",
        "supported": False,
        "api": "Android Publisher API v3",
        "reason": "Publisher endpoints require an already-known package name; there is no account-wide app list.",
        "workaround": "Configure package names explicitly and/or use Reporting apps:search for accessible apps.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "account.apps.search",
        "area": "account",
        "capability": "Enumerate apps accessible to the signed-in account through Reporting",
        "supported": True,
        "api": "Play Developer Reporting API v1beta1",
        "httpMethod": "GET",
        "endpoint": REPORTING_BASE + "/apps:search",
        "scope": REPORTING_SCOPE,
        "reason": "Reporting apps:search is the only official account enumeration surface; it may omit apps with no reporting access.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "publisher.edits.read",
        "area": "publisher",
        "capability": "Read details, tracks, artifacts, listings, images, countries and testers",
        "supported": True,
        "api": "Android Publisher API v3 edits",
        "httpMethod": "POST/GET/DELETE",
        "endpoint": PUBLISHER_BASE + "/applications/{packageName}/edits",
        "scope": PUBLISHER_SCOPE,
        "reason": "A temporary edit is opened for reads and always deleted in finally; it is never committed.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "publisher.reviews",
        "area": "reviews",
        "capability": "List reviews and reply with an explicit approval",
        "supported": True,
        "api": "Android Publisher API v3 reviews",
        "httpMethod": "GET/POST",
        "endpoint": PUBLISHER_BASE + "/applications/{packageName}/reviews",
        "scope": PUBLISHER_SCOPE,
        "reason": "Review replies require a separate prepare + exact boolean confirmation step.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "monetization.products",
        "area": "monetization",
        "capability": "In-app products",
        "supported": True,
        "api": "Android Publisher API v3 inappproducts",
        "httpMethod": "GET",
        "endpoint": PUBLISHER_BASE + "/applications/{packageName}/inappproducts",
        "scope": PUBLISHER_SCOPE,
        "reason": "Read-only product listing; subscriptions are read through the monetization API.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "monetization.subscriptions",
        "area": "monetization",
        "capability": "Subscriptions, base plans and offers",
        "supported": True,
        "api": "Android Publisher API v3 monetization subscriptions",
        "httpMethod": "GET",
        "endpoint": PUBLISHER_BASE + "/applications/{packageName}/subscriptions",
        "scope": PUBLISHER_SCOPE,
        "reason": "Base plans are returned by subscriptions.list; each base plan's offers are listed separately.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "quality.vitals",
        "area": "quality",
        "capability": "Crash, ANR, slow start, slow rendering, LMK, excessive wakeups and stuck wakelocks",
        "supported": True,
        "api": "Play Developer Reporting API v1beta1 vitals",
        "httpMethod": "POST",
        "endpoint": REPORTING_BASE + "/apps/{packageName}/{metricSet}:query",
        "scope": REPORTING_SCOPE,
        "reason": "Each metric set is queried independently so partial API/reporting availability is explicit.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "quality.anomalies",
        "area": "quality",
        "capability": "Quality anomalies",
        "supported": True,
        "api": "Play Developer Reporting API v1beta1",
        "httpMethod": "GET",
        "endpoint": REPORTING_BASE + "/apps/{packageName}/anomalies",
        "scope": REPORTING_SCOPE,
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "quality.errorIssues",
        "area": "quality",
        "capability": "Top error issues (crashes, ANRs and non-fatal errors)",
        "supported": True,
        "api": "Play Developer Reporting API v1beta1",
        "httpMethod": "GET",
        "endpoint": REPORTING_BASE + "/apps/{packageName}/errorIssues:search",
        "scope": REPORTING_SCOPE,
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "reports.bulk.gcs",
        "area": "reports",
        "capability": "Bulk acquisition, install, financial and earnings reports",
        "supported": False,
        "conditional": True,
        "requiresGcsBucket": True,
        "bucketExamples": list(GCS_BUCKET_EXAMPLES),
        "api": "Cloud Storage export (customer-owned)",
        "reason": "No official Play API exposes bulk reports; a configured Cloud Storage export bucket is required.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "declarations.appContent",
        "area": "compliance",
        "capability": "App content, Data safety and declarations",
        "supported": False,
        "api": "Play Console only",
        "reason": "No public read API for Data safety/App content declarations; the Console remains authoritative.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "policy.center",
        "area": "compliance",
        "capability": "Policy Center violations and appeals",
        "supported": False,
        "api": "Play Console only",
        "reason": "Policy Center status is not exposed through a public Play API.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "prelaunch.reports",
        "area": "quality",
        "capability": "Pre-launch test reports",
        "supported": False,
        "api": "Play Console only",
        "reason": "Pre-launch reports are not exposed through the Publisher or Reporting APIs.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "billing.payouts",
        "area": "finance",
        "capability": "Billing, payments and payouts",
        "supported": False,
        "api": "Play Console only",
        "reason": "Payout and billing configuration is not exposed through a public Play API.",
        "consoleUrl": CONSOLE_BASE,
    },
    {
        "id": "console.links",
        "area": "console",
        "capability": "Safe links to Console-only workflows",
        "supported": True,
        "api": "External browser link",
        "reason": "The dashboard links to the Console root and never scrapes authenticated Console pages.",
        "consoleUrl": CONSOLE_BASE,
    },
)


def console_links(package_name: str | None = None) -> dict:
    """Return only the fixed public Console root; never invent app/account ids."""
    del package_name  # A package alone cannot safely identify a Console app/account URL.
    return {
        "base": CONSOLE_BASE,
        "root": CONSOLE_ROOT,
        "developers": CONSOLE_BASE,
        "policy": CONSOLE_BASE,
        "appContent": CONSOLE_BASE,
        "prelaunch": CONSOLE_BASE,
        "payouts": CONSOLE_BASE,
        "bulkReports": CONSOLE_BASE,
        "note": "Console-only pages require an interactive developer session; no scraping or fabricated deep ids.",
    }


def bulk_reports_status(bucket: str | None = None) -> dict:
    configured = type(bucket) is str and 0 < len(bucket.strip()) <= 255
    return {
        "available": False,
        "conditional": True,
        "configured": configured,
        "requiresGcsBucket": True,
        "bucket": bucket.strip() if configured else None,
        "bucketExamples": list(GCS_BUCKET_EXAMPLES),
        "reason": ("A customer-owned Cloud Storage export bucket is required; this dashboard does not read "
                   "or list bucket contents."
                   if not configured else
                   "A bucket name was supplied, but this read-only dashboard does not access Cloud Storage; "
                   "bulk report acquisition remains a separate configured workflow."),
        "consoleUrl": CONSOLE_BASE,
    }


def _copy(value):
    if type(value) is dict:
        return {key: _copy(item) for key, item in value.items()}
    if type(value) is list:
        return [_copy(item) for item in value]
    return value


def capability_matrix(package_name: str | None = None, *, runtime: dict | None = None) -> dict:
    entries = [_copy(entry) for entry in PLAY_CAPABILITY_MATRIX]
    publisher_known = type(package_name) is str and bool(package_name)
    return {
        "entries": entries,
        "accountEnumeration": {
            "publisher": {
                "supported": False,
                "reason": "Publisher requires known package names; no account-wide app list exists.",
                "knownPackages": [package_name] if publisher_known else [],
            },
            "reportingAppsSearch": {
                "supported": True,
                "httpMethod": "GET",
                "endpoint": REPORTING_BASE + "/apps:search",
                "scope": REPORTING_SCOPE,
            },
        },
        "bulkReports": bulk_reports_status(),
        "declarations": {
            "supported": False,
            "areas": ["app content", "data safety", "declarations", "policy center", "pre-launch reports",
                      "billing", "payouts"],
        },
        "consoleLinks": console_links(package_name),
        "scopes": {"publisher": PUBLISHER_SCOPE, "reporting": REPORTING_SCOPE},
        "endpoints": {"publisher": PUBLISHER_BASE, "reporting": REPORTING_BASE},
        "editSafety": {
            "readsRequireTemporaryEdit": True,
            "commitUsed": False,
            "cleanup": "delete-in-finally",
        },
        "runtime": _copy(runtime or {}),
    }
