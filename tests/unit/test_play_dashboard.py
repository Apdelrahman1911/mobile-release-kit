"""Synthetic Google Play API DATA. No live account, credential or network."""
from __future__ import annotations

import json
import re
import sys
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

from mobile_release import play_dashboard as dashboard
from mobile_release._play_dashboard_http import (
    MAX_RESPONSE_BYTES, HttpResponse, PlayHttpTransport, PlayTransportError)

PACKAGE = "com.example.dashboard"
PUBLISHER = "/androidpublisher/v3/applications/" + PACKAGE
REPORTING = "/v1beta1/apps/" + PACKAGE
EDIT = "synthetic-edit-1"


def _review(review_id, author, rating, text, language, version, seconds, *, reply=None,
            original=None, device="Pixel 8", thumbs_up=0, thumbs_down=0):
    user = {
        "starRating": rating,
        "text": text,
        "reviewerLanguage": language,
        "device": device,
        "androidOsVersion": 34,
        "appVersionCode": version,
        "appVersionName": "1.2.0",
        "thumbsUpCount": thumbs_up,
        "thumbsDownCount": thumbs_down,
        "lastModified": {"seconds": str(seconds), "nanos": 0},
    }
    if original is not None:
        user["originalText"] = original
    comments = [{"userComment": user}]
    if reply is not None:
        comments.append({"developerComment": {"text": reply,
                                              "lastModified": {"seconds": str(seconds + 60), "nanos": 0}}})
    return {"reviewId": review_id, "authorName": author, "comments": comments}


class FixtureTransport:
    """A deterministic fake transport; records exact method, URL, headers and body."""

    def __init__(self) -> None:
        self.requests = []
        self.fail = {}
        self.delete_failure = None
        self.reviews = [
            _review("review-1", "Alice", 5, "Great app", "en-US", 120, 1_700_000_300,
                    reply="Thanks Alice", thumbs_up=3),
            _review("review-2", "Bob", 2, "Crash on start", "de-DE", 119, 1_700_000_200,
                    original="Absturz beim Start"),
            _review("review-3", "Carol", 4, "Good release", "en-GB", 120, 1_700_000_100,
                    reply="Thanks Carol", thumbs_up=1, thumbs_down=1),
            _review("review-4", "Diego", 1, "", "es-ES", 118, 1_600_000_000),
        ]
        self.products = [
            {"sku": "coins_100", "packageName": PACKAGE, "status": "active",
             "purchaseType": "managedUser", "defaultLanguage": "en-US",
             "defaultPrice": {"priceMicros": "990000", "currency": "USD"},
             "prices": {"US": {"priceMicros": "990000", "currency": "USD"}},
             "listings": {"en-US": {"title": "100 coins", "description": "A coin pack",
                                    "benefits": []}}},
            {"sku": "remove_ads", "packageName": PACKAGE, "status": "active",
             "purchaseType": "managedUser", "defaultPrice": {"priceMicros": "1990000", "currency": "USD"},
             "listings": {"en-US": {"title": "Remove ads", "description": "No ads"}}},
        ]
        self.subscriptions = [
            {"productId": "premium", "packageName": PACKAGE,
             "listings": [{"languageCode": "en-US", "title": "Premium",
                           "description": "Premium plan", "benefits": ["No ads", "More"]}],
             "basePlans": [{"basePlanId": "monthly", "state": "ACTIVE",
                            "regionalConfigs": [{"regionCode": "US", "newSubscriberAvailability": True}]},
                           {"basePlanId": "annual", "state": "DRAFT",
                            "regionalConfigs": [{"regionCode": "US", "newSubscriberAvailability": False}]}]},
            {"productId": "plus", "packageName": PACKAGE,
             "listings": [], "basePlans": [{"basePlanId": "yearly", "state": "INACTIVE"}]},
        ]
        self.offers = {
            "monthly": [{"offerId": "intro", "productId": "premium", "basePlanId": "monthly",
                         "state": "ACTIVE", "startTime": "2026-01-01T00:00:00Z",
                         "offerTags": [{"tag": "intro"}],
                         "regionalConfigs": [{"regionCode": "US", "newSubscriberAvailability": True}],
                         "phases": [{"duration": "P1W", "recurrenceCount": 1,
                                     "regionalConfigs": [{"regionCode": "US",
                                                          "newSubscriberAvailability": True}]}]}],
            "annual": [],
            "yearly": [],
        }

    def _die(self, name):
        status, kind, message = self.fail[name]
        raise dashboard.PlayApiError(kind, message, status=status,
                                     reason={"forbidden": "forbidden", "unauthorized": "authError",
                                             "not-found": "notFound", "rate-limited": "rateLimitExceeded"}
                                     .get(kind), retry_after=30 if kind == "rate-limited" else None)

    def request_json(self, method, url, headers, body, *, timeout=None):
        parsed = urlsplit(url)
        path, query, raw_body = parsed.path, parse_qs(parsed.query), body
        self.requests.append(SimpleNamespace(method=method, url=url, path=path, query=query,
                                             headers=headers, body=raw_body, timeout=timeout))
        if not headers.get("Authorization", "").startswith("Bearer "):
            raise AssertionError("missing bearer header")
        if path == PUBLISHER + "/edits" and method == "POST":
            return {"id": EDIT, "expiryTimeSeconds": "9999999999"}
        if path == PUBLISHER + "/edits/" + EDIT and method == "DELETE":
            if self.delete_failure is not None:
                raise self.delete_failure
            return None
        if path == PUBLISHER + "/edits/" + EDIT + "/details":
            if "details" in self.fail:
                self._die("details")
            return {"defaultLanguage": "en-US", "contactEmail": "support@example.com",
                    "contactPhone": "+1-555-0100", "contactWebsite": "https://example.com"}
        if path == PUBLISHER + "/edits/" + EDIT + "/tracks":
            if "tracks" in self.fail:
                self._die("tracks")
            return {"tracks": [
                {"track": "internal", "releases": [
                    {"name": "1.2.0-internal", "versionCodes": ["120"], "status": "completed",
                     "inAppUpdatePriority": 2,
                     "releaseNotes": [{"language": "en-US", "text": "Internal build"}],
                     "countryTargeting": {"countries": ["US"], "includeRestOfWorld": False}}]},
                {"track": "production", "releases": [
                    {"name": "1.2.0", "versionCodes": ["120", "119"], "status": "inProgress",
                     "userFraction": 0.25,
                     "releaseNotes": [{"language": "en-US", "text": "Staged"},
                                      {"language": "de-DE", "text": "Gestaffelt"}],
                     "countryTargeting": {"countries": ["US", "DE"], "includeRestOfWorld": True}}]}]}
        if path == PUBLISHER + "/edits/" + EDIT + "/bundles":
            if "bundles" in self.fail:
                self._die("bundles")
            return {"bundles": [{"versionCode": 120, "sha1": "a" * 40, "sha256": "b" * 64},
                                {"versionCode": 119, "sha1": "c" * 40, "sha256": "d" * 64}]}
        if path == PUBLISHER + "/edits/" + EDIT + "/apks":
            if "apks" in self.fail:
                self._die("apks")
            return {"apks": [{"versionCode": 118,
                              "binary": {"sha1": "e" * 40, "sha256": "f" * 64}}]}
        if path == PUBLISHER + "/edits/" + EDIT + "/listings":
            if "listings" in self.fail:
                self._die("listings")
            return {"listings": [
                {"language": "en-US", "title": "Example", "shortDescription": "Short",
                 "fullDescription": "Full listing", "video": "https://youtu.be/example"},
                {"language": "de-DE", "title": "Beispiel", "shortDescription": "Kurz",
                 "fullDescription": "Volle Beschreibung"}]}
        image = re.fullmatch(re.escape(PUBLISHER + "/edits/" + EDIT) + r"/listings/([^/]+)/([^/]+)", path)
        if image and method == "GET":
            language, image_type = image.groups()
            if "images" in self.fail:
                self._die("images")
            return {"images": [{"id": f"{language}-{image_type}-1",
                                "url": f"https://play.google.com/image/{language}/{image_type}",
                                "sha1": "1" * 40, "sha256": "2" * 64}]}
        country = re.fullmatch(re.escape(PUBLISHER + "/edits/" + EDIT) + r"/countryAvailability/([^/]+)", path)
        if country:
            if "countries" in self.fail:
                self._die("countries")
            track = country.group(1)
            return {"countries": [{"countryCode": "US"}, {"countryCode": "DE"}],
                    "restOfWorld": track == "production", "syncWithProduction": track != "production"}
        testers = re.fullmatch(re.escape(PUBLISHER + "/edits/" + EDIT) + r"/testers/([^/]+)", path)
        if testers:
            track = testers.group(1)
            if "testers" in self.fail:
                self._die("testers")
            if track == "production":
                raise dashboard.PlayApiError("not-found", "no production testers", status=404)
            return {"googleGroups": ["testers@example.com"]}
        if path == PUBLISHER + "/reviews" and method == "GET":
            if "reviews" in self.fail:
                self._die("reviews")
            token = (query.get("token") or [None])[0]
            if token is None:
                return {"reviews": self.reviews[:3],
                        "tokenPagination": {"nextPageToken": "reviews-page-2"},
                        "pageInfo": {"startIndex": 0, "resultPerPage": 3, "totalResults": 4}}
            return {"reviews": self.reviews[3:], "tokenPagination": {},
                    "pageInfo": {"startIndex": 3, "resultPerPage": 1, "totalResults": 4}}
        if path == PUBLISHER + "/inappproducts":
            if "products" in self.fail:
                self._die("products")
            token = (query.get("token") or [None])[0]
            if token is None:
                return {"inappproduct": self.products[:1],
                        "tokenPagination": {"nextPageToken": "products-page-2"}}
            return {"inappproduct": self.products[1:], "tokenPagination": {}}
        if path == PUBLISHER + "/subscriptions":
            if "subscriptions" in self.fail:
                self._die("subscriptions")
            return {"subscriptions": self.subscriptions, "nextPageToken": None}
        offer = re.fullmatch(re.escape(PUBLISHER) + r"/subscriptions/([^/]+)/basePlans/([^/]+)/offers", path)
        if offer:
            plan = offer.group(2)
            if "offers" in self.fail:
                self._die("offers")
            return {"subscriptionOffers": self.offers.get(plan, []), "nextPageToken": None}
        if path == PUBLISHER + "/reviews/review-1:reply" and method == "POST":
            if "reply" in self.fail:
                self._die("reply")
            return {"result": {"replyText": "Thanks from the fake provider",
                               "lastEdited": {"seconds": "1700001000", "nanos": 0}}}
        if path.startswith("/v1beta1/apps:search"):
            if "apps" in self.fail:
                self._die("apps")
            return {"apps": [{"packageName": PACKAGE, "displayName": "Example Dashboard",
                              "name": "apps/" + PACKAGE},
                             {"packageName": "com.example.other", "displayName": "Other",
                              "name": "apps/com.example.other"}]}
        metric = re.fullmatch(re.escape(REPORTING) + r"/([^/:]+):query", path)
        if metric and method == "POST":
            resource = metric.group(1)
            key = {definition["resource"]: name
                   for name, definition in dashboard.REPORTING_METRIC_SETS.items()}[resource]
            if key in self.fail:
                self._die(key)
            body = json.loads(raw_body.decode("utf-8"))
            metric_names = body["metrics"]
            return {"rows": [{
                "startTime": {"year": 2026, "month": 12, "day": 1, "timeZone": {"id": "UTC"}},
                "aggregationPeriod": "DAILY",
                "dimensions": [{"dimension": "countryCode", "stringValue": "US",
                                "valueLabel": "United States"}],
                "metrics": [{"metric": metric_names[0], "decimalValue": {"value": "0.0123"}},
                            {"metric": "distinctUsers", "decimalValue": {"value": "12345"}}],
            }], "nextPageToken": None}
        if path == REPORTING + "/anomalies":
            if "anomalies" in self.fail:
                self._die("anomalies")
            return {"anomalies": [
                {"name": "apps/" + PACKAGE + "/anomalies/anomaly-1",
                 "metricSet": "apps/" + PACKAGE + "/crashRateMetricSet",
                 "metric": {"metric": "crashRate", "decimalValue": {"value": "0.2123"}},
                 "timelineSpec": {"aggregationPeriod": "DAILY",
                                  "startTime": {"year": 2026, "month": 11, "day": 30},
                                  "endTime": {"year": 2026, "month": 12, "day": 1}},
                 "dimensions": [{"dimension": "countryCode", "stringValue": "US"}]},
                {"name": "apps/" + PACKAGE + "/anomalies/anomaly-2",
                 "metricSet": "apps/" + PACKAGE + "/anrRateMetricSet",
                 "metric": {"metric": "anrRate", "decimalValue": {"value": "0.1"}},
                 "timelineSpec": {"aggregationPeriod": "DAILY"},
                 "dimensions": []}], "nextPageToken": None}
        if path == REPORTING + "/errorIssues:search":
            if "errorIssues" in self.fail:
                self._die("errorIssues")
            return {"errorIssues": [
                {"name": "apps/" + PACKAGE + "/issues/issue-2", "type": "CRASH",
                 "cause": "java.lang.IllegalStateException", "location": "Main.kt:10",
                 "errorReportCount": "200", "distinctUsers": "150",
                 "distinctUsersPercent": {"value": "0.15"},
                 "firstAppVersion": {"versionCode": "119"}, "lastAppVersion": {"versionCode": "120"},
                 "firstOsVersion": {"apiLevel": "33"}, "lastOsVersion": {"apiLevel": "34"},
                 "lastErrorReportTime": "2026-12-01T10:00:00Z",
                 "issueUri": "https://play.google.com/console/developers",
                 "sampleErrorReports": ["apps/" + PACKAGE + "/reports/report-1"],
                 "annotations": [{"title": "Likely fix", "body": "Check state", "category": "Insight"}]},
                {"name": "apps/" + PACKAGE + "/issues/issue-1", "type": "APPLICATION_NOT_RESPONDING",
                 "cause": "Input dispatching timed out", "location": "MainActivity",
                 "errorReportCount": "400", "distinctUsers": "300",
                 "distinctUsersPercent": {"value": "0.3"}, "lastErrorReportTime": "2026-12-02T09:00:00Z"}],
                "nextPageToken": None}
        raise AssertionError("unexpected fake request: " + method + " " + url)


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.fixture = FixtureTransport()
        self.scopes = []

        def token_provider(scopes):
            self.scopes.append(scopes)
            return "SECRET-TOKEN"

        self.client = dashboard.PlayDashboardClient(token_provider, transport=self.fixture,
                                                    timeout=5)

    def snapshot(self, **changes):
        options = {"now": date(2026, 12, 2), "edit_consent": True}
        options.update(changes)
        return self.client.snapshot(PACKAGE, **options)

    def test_snapshot_has_exact_contract_keys_and_normalized_publisher_data(self):
        value = self.snapshot()
        self.assertEqual(set(value), {
            "packageName", "details", "tracks", "bundles", "apks", "listings", "images",
            "countries", "testers", "reviews", "reviewSummary", "products", "subscriptions",
            "vitals", "anomalies", "errorIssues", "warnings", "capabilities"})
        self.assertEqual(value["packageName"], PACKAGE)
        self.assertTrue(value["details"]["available"])
        self.assertEqual(value["details"]["contactEmail"], "support@example.com")
        self.assertEqual([track["track"] for track in value["tracks"]], ["internal", "production"])
        production = value["tracks"][1]
        self.assertEqual(production["releases"][0]["versionCodes"], [120, 119])
        self.assertEqual(production["releases"][0]["status"], "inProgress")
        self.assertEqual(production["releases"][0]["userFraction"], 0.25)
        self.assertEqual(production["releases"][0]["releaseNotes"][1]["text"], "Gestaffelt")
        self.assertEqual([bundle["versionCode"] for bundle in value["bundles"]], [120, 119])
        self.assertEqual(value["bundles"][0]["sha256"], "b" * 64)
        self.assertEqual(value["apks"][0]["versionCode"], 118)
        self.assertEqual(value["apks"][0]["sha1"], "e" * 40)
        self.assertEqual([listing["language"] for listing in value["listings"]], ["en-US", "de-DE"])
        self.assertEqual(value["listings"][0]["video"], "https://youtu.be/example")
        self.assertEqual(len(value["images"]), 2 * len(dashboard.IMAGE_TYPES))
        self.assertEqual({image["language"] for image in value["images"]}, {"en-US", "de-DE"})
        self.assertEqual({image["imageType"] for image in value["images"]}, set(dashboard.IMAGE_TYPES))
        self.assertEqual(value["countries"], ["DE", "US"])
        self.assertTrue(value["tracks"][1]["countryAvailability"]["restOfWorld"])
        self.assertEqual(value["tracks"][1]["countryAvailability"]["countries"], ["US", "DE"])
        self.assertEqual(value["testers"], [{"track": "internal", "googleGroups": ["testers@example.com"]}])
        self.assertEqual(value["reviewSummary"]["total"], 4)
        self.assertEqual(value["reviewSummary"]["averageRating"], 3.0)
        self.assertEqual(value["reviewSummary"]["starDistribution"]["5"], 1)
        self.assertEqual(value["reviewSummary"]["replied"], 2)
        self.assertEqual(len(value["reviews"]), 4)
        self.assertEqual(value["reviews"][0]["reviewId"], "review-1")
        self.assertTrue(value["reviews"][0]["replied"])
        self.assertEqual(value["reviews"][0]["developerComment"]["text"], "Thanks Alice")
        self.assertEqual(value["reviews"][1]["originalText"], "Absturz beim Start")
        self.assertEqual(value["products"][0]["sku"], "coins_100")
        self.assertEqual(value["products"][0]["defaultPrice"]["currency"], "USD")
        self.assertIn("premium", [subscription["productId"] for subscription in value["subscriptions"]])
        premium = next(item for item in value["subscriptions"] if item["productId"] == "premium")
        self.assertEqual([plan["basePlanId"] for plan in premium["basePlans"]], ["monthly", "annual"])
        self.assertEqual(premium["basePlans"][0]["offers"][0]["offerId"], "intro")
        self.assertEqual(premium["basePlans"][0]["offers"][0]["offerTags"], ["intro"])
        self.assertTrue(premium["basePlans"][0]["offersAvailable"])
        self.assertEqual(set(value["vitals"]), set(dashboard.METRIC_SET_NAMES))
        self.assertTrue(all(entry["available"] for entry in value["vitals"].values()))
        self.assertEqual(value["anomalies"][0]["metric"]["value"], "0.2123")
        self.assertEqual(value["errorIssues"][0]["name"], "apps/" + PACKAGE + "/issues/issue-1")
        self.assertEqual(value["errorIssues"][0]["errorReportCount"], 400)
        self.assertEqual(value["errorIssues"][0]["type"], "APPLICATION_NOT_RESPONDING")
        self.assertIsInstance(value["warnings"], list)
        self.assertEqual(value["capabilities"]["accountEnumeration"]["publisher"]["supported"], False)
        self.assertEqual(value["capabilities"]["accountEnumeration"]["reportingAppsSearch"]["supported"], True)
        self.assertEqual(value["capabilities"]["runtime"]["reporting"]["unavailableMetrics"], [])

    def test_publisher_edit_is_always_deleted_and_never_committed(self):
        value = self.snapshot()
        self.assertTrue(value["capabilities"]["runtime"]["publisher"]["temporaryEdit"]["created"])
        self.assertTrue(value["capabilities"]["runtime"]["publisher"]["temporaryEdit"]["deleted"])
        edit_requests = [request for request in self.fixture.requests if "/edits" in request.path]
        self.assertEqual(edit_requests[0].method, "POST")
        self.assertTrue(edit_requests[0].path.endswith("/edits"))
        self.assertEqual(edit_requests[-1].method, "DELETE")
        self.assertTrue(edit_requests[-1].path.endswith("/edits/" + EDIT))
        publisher_requests = [request for request in self.fixture.requests
                              if request.path.startswith("/androidpublisher/")]
        self.assertEqual([(request.method, request.path) for request in publisher_requests
                          if request.method != "GET"],
                         [("POST", PUBLISHER + "/edits"), ("DELETE", PUBLISHER + "/edits/" + EDIT)])

    def test_missing_edit_id_refuses_the_snapshot(self):
        with patch.object(self.fixture, "request_json", return_value={}) as send:
            with self.assertRaises(dashboard.PlayApiError) as caught:
                self.snapshot()
            self.assertEqual(caught.exception.kind, "invalid-response")
            self.assertEqual(send.call_count, 1)

    def test_unexpected_reader_failure_still_deletes_the_edit(self):
        with patch.object(self.client, "_tracks", side_effect=RuntimeError("reader stopped")):
            with self.assertRaises(RuntimeError):
                self.snapshot()
        deletes = [r.path for r in self.fixture.requests if r.method == "DELETE"]
        self.assertEqual(deletes, [PUBLISHER + "/edits/" + EDIT])

    def test_zero_app_budget_skips_the_request(self):
        self.assertEqual(self.client.accessible_apps(max_results=0), [])
        self.assertEqual(self.fixture.requests, [])

    def test_image_budget_stops_new_reads(self):
        with patch.object(dashboard, "_MAX_IMAGES", 1), patch.object(
                self.client, "_edit_read", return_value={"images": [{"id": "image"}]}) as read:
            images = self.client._images(PACKAGE, EDIT, [{"language": "en-US"}])
        self.assertEqual([image["id"] for image in images], ["image"])
        self.assertEqual(read.call_count, 1)

    def test_collection_readers_refuse_cyclic_page_tokens(self):
        for read, args, nested in ((self.client._reviews, (PACKAGE,), True),
                                   (self.client._products, (PACKAGE,), True),
                                   (self.client._subscriptions, (PACKAGE,), False),
                                   (self.client.accessible_apps, (), False)):
            pages = [{"nextPageToken": token} for token in ("A", "B", "A")]
            if nested:
                pages = [{"tokenPagination": page} for page in pages]
            with self.subTest(reader=read.__name__), patch.object(
                    self.fixture, "request_json", side_effect=pages) as send:
                with self.assertRaises(dashboard.PlayApiError) as caught:
                    read(*args)
                self.assertEqual(caught.exception.kind, "invalid-response")
                self.assertEqual(send.call_count, 3)

    def test_products_refuse_malformed_continuations(self):
        for token in ([], 1, "A\0B", "\ud800"):
            with self.subTest(token=token), patch.object(self.fixture, "request_json",
                    return_value={"tokenPagination": {"nextPageToken": token}}) as send:
                with self.assertRaises(dashboard.PlayApiError) as caught:
                    self.client._products(PACKAGE)
                self.assertEqual(caught.exception.kind, "invalid-response")
                self.assertEqual(send.call_count, 1)

    def test_out_of_range_optional_numbers_leave_other_data_available(self):
        with patch.object(self.client, "_edit_read", return_value={"tracks": [
                {"track": "internal", "releases": [{"userFraction": 10 ** 400}]}]}):
            tracks = self.client._tracks(PACKAGE, EDIT)
        self.assertIsNone(tracks[0]["releases"][0]["userFraction"])
        with patch.object(self.client, "_request", return_value={"rows": [
                {"startTime": {"year": 10 ** 100, "month": 1, "day": 1},
                 "metrics": [{"metric": "rate", "decimalValue": {"value": "1e400"}}]}]}):
            vitals = self.client._vitals(PACKAGE, date(2026, 12, 2))
        for entry in vitals.values():
            self.assertIsNone(entry["rows"][0]["startTime"])
            self.assertIsNone(entry["value"])

    def test_edit_is_deleted_even_when_a_read_fails(self):
        self.fixture.fail["details"] = (403, "forbidden", "The caller lacks Play Console access")
        value = self.snapshot()
        self.assertFalse(value["details"]["available"])
        self.assertTrue(any("details" in warning for warning in value["warnings"]))
        methods = [request.method for request in self.fixture.requests if "/edits" in request.path]
        self.assertEqual(methods[-1], "DELETE")
        self.assertEqual(methods.count("DELETE"), 1)
        self.assertEqual(methods.count("POST"), 1)

    def test_missing_edit_consent_never_opens_a_temporary_edit(self):
        value = self.snapshot(edit_consent=False)
        self.assertFalse(any("/edits" in request.path for request in self.fixture.requests))
        self.assertFalse(value["capabilities"]["runtime"]["publisher"]["temporaryEdit"]["created"])
        self.assertEqual(value["tracks"], [])
        self.assertTrue(any("consent" in warning for warning in value["warnings"]))
        self.assertEqual(len(value["reviews"]), 4)
        self.assertEqual(value["vitals"]["crashRate"]["available"], True)

    def test_cleanup_failure_is_visible_and_returns_partial_data(self):
        self.fixture.delete_failure = dashboard.PlayApiError(
            "server-error", "temporary edit cleanup failed", status=500)
        value = self.snapshot()
        temporary = value["capabilities"]["runtime"]["publisher"]["temporaryEdit"]
        self.assertFalse(temporary["deleted"])
        self.assertEqual(temporary["cleanupError"]["kind"], "server-error")
        self.assertTrue(any("cleanup failed" in warning for warning in value["warnings"]))
        self.assertEqual(value["bundles"][0]["versionCode"], 120)

    def test_partial_availability_is_explicit_and_other_sections_survive(self):
        for name, failure in {
            "reviews": (403, "forbidden", "Reviews are not permitted"),
            "products": (403, "forbidden", "Products are not permitted"),
            "lmkRate": (403, "forbidden", "Reporting LMK is not enabled"),
            "anomalies": (404, "not-found", "No anomalies resource"),
            "errorIssues": (403, "forbidden", "Error issues not permitted"),
        }.items():
            self.fixture.fail[name] = failure
        value = self.snapshot()
        self.assertEqual(value["reviews"], [])
        self.assertFalse(value["reviewSummary"]["available"])
        self.assertEqual(value["reviewSummary"]["error"]["kind"], "forbidden")
        self.assertEqual(value["products"], [])
        self.assertFalse(value["vitals"]["lmkRate"]["available"])
        self.assertTrue(value["vitals"]["crashRate"]["available"])
        self.assertEqual(value["anomalies"], [])
        self.assertEqual(value["errorIssues"], [])
        for name in ("reviews", "products", "lmkRate", "anomalies", "errorIssues"):
            self.assertTrue(any(name in warning for warning in value["warnings"]), name)

    def test_http_errors_are_sanitized_and_rate_limit_is_reported(self):
        self.fixture.fail["reviews"] = (429, "rate-limited", "Quota exceeded for SECRET-TOKEN")
        with self.assertRaises(dashboard.PlayApiError) as raised:
            self.client.list_reviews(PACKAGE, max_results=10)
        error = raised.exception
        self.assertEqual(error.kind, "rate-limited")
        self.assertEqual(error.status, 429)
        self.assertEqual(error.retry_after, 30)
        self.assertEqual(error.reason, "rateLimitExceeded")
        self.assertNotIn("SECRET-TOKEN", str(error))
        self.assertNotIn("Authorization", str(error))

    def test_token_provider_scopes_and_no_token_in_snapshot(self):
        value = self.snapshot()
        self.assertIn((dashboard.PUBLISHER_SCOPE,), self.scopes)
        self.assertIn((dashboard.REPORTING_SCOPE,), self.scopes)
        self.assertTrue(all(scopes in {(dashboard.PUBLISHER_SCOPE,), (dashboard.REPORTING_SCOPE,)}
                            for scopes in self.scopes))
        self.assertNotIn("SECRET-TOKEN", json.dumps(value))
        self.assertTrue(all(request.headers["Authorization"] == "Bearer SECRET-TOKEN"
                            for request in self.fixture.requests))

    def test_token_provider_failure_is_not_echoed(self):
        def broken(scopes):
            raise RuntimeError("private credential detail")
        client = dashboard.PlayDashboardClient(broken, transport=self.fixture)
        with self.assertRaises(dashboard.PlayApiError) as raised:
            client.snapshot(PACKAGE, edit_consent=True)
        self.assertEqual(raised.exception.kind, "auth-unavailable")
        self.assertNotIn("private credential detail", str(raised.exception))
        self.assertEqual(self.fixture.requests, [])

    def test_invalid_package_and_list_parameters_fail_before_network(self):
        with self.assertRaises(dashboard.PlayDashboardError):
            self.client.snapshot("not-a-package")
        self.assertEqual(self.fixture.requests, [])
        with self.assertRaises(dashboard.PlayDashboardError):
            self.client.list_reviews(PACKAGE, max_results=0)
        with self.assertRaises(dashboard.PlayDashboardError):
            self.client.list_reviews(PACKAGE, max_results=1, token="bad\ntoken")
        with self.assertRaises(dashboard.PlayDashboardError):
            self.client.list_reviews(PACKAGE, token="bad\ud800")

    def test_review_reply_prepare_and_exact_boolean_approval(self):
        with self.assertRaises(dashboard.PlayDashboardError):
            self.client.prepare_review_reply(PACKAGE, "review-1", "text\ud800")
        prepared = self.client.prepare_review_reply(PACKAGE, "review-1", "  Thanks for the report  ")
        self.assertEqual(prepared, {"packageName": PACKAGE, "reviewId": "review-1",
                                    "text": "  Thanks for the report  "})
        before = len(self.fixture.requests)
        for refused in (False, None, 1, "true"):
            with self.assertRaises(dashboard.PlayDashboardError) as raised:
                self.client.submit_review_reply(prepared, confirmed=refused)
            self.assertEqual(raised.exception.kind, "approval-required")
        self.assertEqual(len(self.fixture.requests), before)
        with self.assertRaises(dashboard.PlayDashboardError):
            self.client.submit_review_reply({**prepared, "extra": "x"}, confirmed=True)
        with self.assertRaises(dashboard.PlayDashboardError):
            self.client.prepare_review_reply(PACKAGE, "review-1", "x" * (dashboard.REPLY_MAX_CHARS + 1))
        result = self.client.submit_review_reply(prepared, confirmed=True)
        self.assertEqual(result["packageName"], PACKAGE)
        self.assertEqual(result["reviewId"], "review-1")
        self.assertEqual(result["replyText"], "Thanks from the fake provider")
        self.assertEqual(result["lastEdited"], "2023-11-14T22:30:00Z")
        self.assertEqual(result["endpoint"],
                         "applications/" + PACKAGE + "/reviews/review-1:reply")
        sent = self.fixture.requests[-1]
        self.assertEqual(sent.method, "POST")
        self.assertEqual(sent.path, PUBLISHER + "/reviews/review-1:reply")
        self.assertEqual(json.loads(sent.body), {"replyText": "  Thanks for the report  "})

    def test_reviews_filters_sort_stats_and_pagination(self):
        reviews = dashboard.normalize_reviews(self.fixture.reviews)
        self.assertEqual(len(reviews), 4)
        self.assertEqual([review["reviewId"] for review in dashboard.filter_reviews(reviews, search="crash")],
                         ["review-2"])
        self.assertEqual(len(dashboard.filter_reviews(reviews, min_rating=4)), 2)
        self.assertEqual(len(dashboard.filter_reviews(reviews, max_rating=2)), 2)
        self.assertEqual(len(dashboard.filter_reviews(reviews, language="en")), 2)
        self.assertEqual(len(dashboard.filter_reviews(reviews, version_code=120)), 2)
        self.assertEqual(len(dashboard.filter_reviews(reviews, version_code="120")), 2)
        self.assertEqual(len(dashboard.filter_reviews(reviews, device="pixel")), 4)
        self.assertEqual(len(dashboard.filter_reviews(reviews, replied=True)), 2)
        self.assertEqual(len(dashboard.filter_reviews(reviews, has_text=True)), 3)
        self.assertEqual(dashboard.filter_reviews(reviews, replied=False)[0]["reviewId"], "review-2")
        self.assertEqual(dashboard.sort_reviews(reviews, "rating-high")[0]["starRating"], 5)
        self.assertEqual(dashboard.sort_reviews(reviews, "rating-low")[0]["starRating"], 1)
        self.assertEqual(dashboard.sort_reviews(reviews, "helpful")[0]["reviewId"], "review-1")
        self.assertEqual(dashboard.sort_reviews(reviews, "newest")[0]["reviewId"], "review-1")
        summary = dashboard.review_summary(reviews)
        self.assertEqual((summary["total"], summary["rated"], summary["replied"], summary["unreplied"]),
                         (4, 4, 2, 2))
        self.assertEqual(summary["averageRating"], 3.0)
        self.assertEqual(summary["starDistribution"], {"1": 1, "2": 1, "3": 0, "4": 1, "5": 1})
        self.assertEqual(summary["replyRate"], 0.5)
        page = dashboard.review_page(reviews, page=2, page_size=2, sort="newest")
        self.assertEqual(page["totalItems"], 4)
        self.assertEqual(page["totalPages"], 2)
        self.assertEqual(len(page["items"]), 2)
        self.assertFalse(page["hasNextPage"])
        self.assertTrue(page["hasPreviousPage"])
        filtered_page = dashboard.review_page(reviews, page=1, page_size=10, min_rating=4,
                                              sort="rating-low")
        self.assertEqual([item["starRating"] for item in filtered_page["items"]], [4, 5])
        with self.assertRaises(ValueError):
            dashboard.review_page(reviews, sort="not-a-sort")

    def test_snapshot_review_filter_is_applied_to_summary(self):
        value = self.snapshot(review_filters={"min_rating": 4}, review_sort="rating-high")
        self.assertEqual([review["starRating"] for review in value["reviews"]], [5, 4])
        self.assertEqual(value["reviewSummary"]["total"], 2)
        self.assertEqual(value["reviewSummary"]["averageRating"], 4.5)

    def test_monetization_uses_official_subscription_and_offer_reads(self):
        value = self.snapshot()
        offer_requests = [request for request in self.fixture.requests
                          if request.path.endswith("/offers")]
        self.assertEqual(len(offer_requests), 3)
        self.assertTrue(all(request.method == "GET" for request in offer_requests))
        self.assertTrue(any(request.path.endswith("/subscriptions/premium/basePlans/monthly/offers")
                            for request in offer_requests))
        plans = {plan["basePlanId"]: plan for item in value["subscriptions"] for plan in item["basePlans"]}
        self.assertEqual(plans["annual"]["offers"], [])
        self.assertEqual(plans["yearly"]["offers"], [])
        self.assertEqual(plans["monthly"]["offers"][0]["phases"][0]["duration"], "P1W")

    def test_accessible_apps_uses_reporting_apps_search(self):
        apps = self.client.accessible_apps()
        self.assertEqual([app["packageName"] for app in apps],
                         ["com.example.dashboard", "com.example.other"])
        request = self.fixture.requests[-1]
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.path, "/v1beta1/apps:search")
        self.assertIn(dashboard.REPORTING_SCOPE, self.scopes[-1])

    def test_vitals_all_quality_sets_use_correct_reporting_contract(self):
        value = self.snapshot()
        self.assertEqual(set(value["vitals"]), {
            "crashRate", "anrRate", "slowStartRate", "slowRenderingRate", "lmkRate",
            "excessiveWakeupRate", "stuckBackgroundWakelockRate"})
        for name, entry in value["vitals"].items():
            self.assertTrue(entry["available"], name)
            self.assertEqual(entry["rows"][0]["metrics"][0]["value"], "0.0123")
            self.assertEqual(entry["rows"][0]["dimensions"][0]["value"], "US")
        vitals_requests = [request for request in self.fixture.requests
                           if request.path.startswith("/v1beta1/") and request.path.endswith(":query")]
        self.assertEqual(len(vitals_requests), 7)
        for request in vitals_requests:
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.headers["Content-Type"], "application/json")
            body = json.loads(request.body)
            self.assertEqual(body["timelineSpec"]["aggregationPeriod"], "DAILY")
            self.assertEqual(body["timelineSpec"]["startTime"]["year"], 2026)
            self.assertEqual(body["timelineSpec"]["endTime"]["day"], 2)
            self.assertNotIn("timeZone", body["timelineSpec"]["startTime"])
            self.assertNotIn("timeZone", body["timelineSpec"]["endTime"])
            self.assertEqual(body["dimensions"], [])
        stuck = next(request for request in vitals_requests
                     if "stuckBackgroundWakelockRateMetricSet" in request.path)
        self.assertIn("stuckBgWakelockRate", json.loads(stuck.body)["metrics"])
        slow = next(request for request in vitals_requests
                    if "slowRenderingRateMetricSet" in request.path)
        self.assertIn("slowRenderingRate20Fps", json.loads(slow.body)["metrics"])

    def test_anomalies_and_top_error_issues_are_normalized_and_sorted(self):
        value = self.snapshot()
        self.assertEqual(len(value["anomalies"]), 2)
        self.assertEqual(value["anomalies"][0]["metricSet"], "apps/" + PACKAGE + "/crashRateMetricSet")
        self.assertEqual(value["anomalies"][0]["timelineSpec"]["aggregationPeriod"], "DAILY")
        self.assertEqual([issue["errorReportCount"] for issue in value["errorIssues"]], [400, 200])
        issue = value["errorIssues"][1]
        self.assertEqual(issue["type"], "CRASH")
        self.assertEqual(issue["cause"], "java.lang.IllegalStateException")
        self.assertEqual(issue["distinctUsers"], 150)
        self.assertEqual(issue["firstAppVersion"], {"versionCode": 119})
        self.assertEqual(issue["lastOsVersion"], {"apiLevel": 34})
        self.assertEqual(issue["sampleErrorReports"], ["apps/" + PACKAGE + "/reports/report-1"])
        self.assertEqual(issue["annotations"][0]["title"], "Likely fix")
        issue_request = next(request for request in self.fixture.requests
                             if request.path.endswith("/errorIssues:search"))
        self.assertEqual(issue_request.query["orderBy"], ["errorReportCount desc"])
        self.assertEqual(issue_request.query["sampleErrorReportLimit"], ["1"])

    def test_capability_matrix_is_honest_and_console_links_are_safe(self):
        matrix = dashboard.capability_matrix(PACKAGE)
        by_id = {entry["id"]: entry for entry in matrix["entries"]}
        self.assertFalse(by_id["account.apps.publisher"]["supported"])
        self.assertIn("known package", by_id["account.apps.publisher"]["reason"])
        self.assertTrue(by_id["account.apps.search"]["supported"])
        self.assertIn("apps:search", by_id["account.apps.search"]["endpoint"])
        self.assertFalse(by_id["reports.bulk.gcs"]["supported"])
        self.assertTrue(by_id["reports.bulk.gcs"]["requiresGcsBucket"])
        self.assertIn("pubsite_prod_rev_*", by_id["reports.bulk.gcs"]["bucketExamples"])
        self.assertFalse(by_id["declarations.appContent"]["supported"])
        self.assertFalse(by_id["policy.center"]["supported"])
        self.assertFalse(by_id["prelaunch.reports"]["supported"])
        self.assertFalse(by_id["billing.payouts"]["supported"])
        self.assertEqual(matrix["accountEnumeration"]["publisher"]["knownPackages"], [PACKAGE])
        status = dashboard.bulk_reports_status("pubsite_prod_rev_123")
        self.assertTrue(status["configured"])
        self.assertFalse(status["available"])
        self.assertEqual(dashboard.console_links(PACKAGE)["base"],
                         "https://play.google.com/console/developers")
        self.assertTrue(all(url.startswith("https://play.google.com/console")
                            for key, url in dashboard.console_links(PACKAGE).items()
                            if key != "note"))

    def test_snapshot_capabilities_record_runtime_without_fabricating_availability(self):
        self.fixture.fail["lmkRate"] = (403, "forbidden", "not enabled")
        value = self.snapshot()
        runtime = value["capabilities"]["runtime"]
        self.assertIn("crashRate", runtime["reporting"]["availableMetrics"])
        self.assertIn("lmkRate", runtime["reporting"]["unavailableMetrics"])
        self.assertTrue(runtime["partial"])
        self.assertEqual(value["capabilities"]["editSafety"]["commitUsed"], False)
        self.assertEqual(value["capabilities"]["editSafety"]["cleanup"], "delete-in-finally")


class DeadlineTests(unittest.TestCase):
    def test_work_deadline_stops_new_reads_but_reserves_edit_cleanup(self):
        now = [0.0]
        calls = []

        class Transport:
            def request_json(self, method, url, headers, body, *, timeout=None):
                calls.append((method, urlsplit(url).path, timeout))
                now[0] += 4
                path = urlsplit(url).path
                if path.endswith("/reviews"):
                    return HttpResponse(200, {}, b'{"reviews":[]}')
                if path.endswith("/edits") and method == "POST":
                    return HttpResponse(200, {}, b'{"id":"deadline-edit"}')
                if path.endswith("/edits/deadline-edit") and method == "DELETE":
                    return HttpResponse(204, {}, b"")
                if path.endswith("/details"):
                    return HttpResponse(200, {}, b'{}')
                if path.endswith("/tracks"):
                    return HttpResponse(200, {}, b'{"tracks":[]}')
                if path.endswith("/bundles"):
                    return HttpResponse(200, {}, b'{"bundles":[]}')
                if path.endswith("/apks"):
                    return HttpResponse(200, {}, b'{"apks":[]}')
                if path.endswith("/listings"):
                    return HttpResponse(200, {}, b'{"listings":[]}')
                if path.endswith("/inappproducts"):
                    return HttpResponse(200, {}, b'{"inappproduct":[]}')
                if path.endswith("/subscriptions"):
                    return HttpResponse(200, {}, b'{"subscriptions":[]}')
                if path.endswith(":query"):
                    return HttpResponse(200, {}, b'{"rows":[]}')
                if path.endswith("/anomalies"):
                    return HttpResponse(200, {}, b'{"anomalies":[]}')
                if path.endswith("/errorIssues:search"):
                    return HttpResponse(200, {}, b'{"errorIssues":[]}')
                if path.endswith("/reviews"):
                    return HttpResponse(200, {}, b'{"reviews":[]}')
                raise AssertionError("unexpected request: " + method + " " + path)

        client = dashboard.PlayDashboardClient(
            lambda scopes: "INERT-TOKEN", transport=Transport(), deadline=10,
            cleanup_reserve=20, monotonic=lambda: now[0])
        value = client.snapshot(PACKAGE, now=date(2026, 12, 2), edit_consent=True)
        self.assertTrue(value["capabilities"]["runtime"]["publisher"]["temporaryEdit"]["created"])
        self.assertTrue(value["capabilities"]["runtime"]["publisher"]["temporaryEdit"]["deleted"])
        self.assertEqual(calls[-1][:2], ("DELETE", PUBLISHER + "/edits/deadline-edit"))
        self.assertTrue(any("deadline-exceeded" in warning for warning in value["warnings"]))
        self.assertFalse(any(path.endswith(":commit") for _, path, _ in calls))

    def test_expired_deadline_refuses_before_network_and_cleanup_stays_bounded(self):
        calls = []
        client = dashboard.PlayDashboardClient(
            lambda scopes: "INERT-TOKEN",
            transport=lambda *args: calls.append(args),
            deadline=5, cleanup_reserve=10, monotonic=lambda: 5.0)
        with self.assertRaises(dashboard.PlayApiError) as raised:
            client.snapshot(PACKAGE, edit_consent=True)
        self.assertEqual(raised.exception.kind, "deadline-exceeded")
        self.assertEqual(calls, [])


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.transport = PlayHttpTransport(timeout=5)

    def test_default_and_explicit_https_ports_use_443(self):
        with (patch("mobile_release._play_dashboard_http._tls_context") as context,
              patch("mobile_release._play_dashboard_http.http.client.HTTPSConnection") as connect):
            for authority in ("androidpublisher.googleapis.com", "androidpublisher.googleapis.com:443"):
                with self.subTest(authority=authority):
                    self.transport.send("GET", f"https://{authority}/path", {}, b"")
                    connect.assert_called_with("androidpublisher.googleapis.com", 443, timeout=5,
                                               context=context.return_value)

    def test_invalid_ports_are_refused_before_connecting(self):
        with patch("mobile_release._play_dashboard_http.http.client.HTTPSConnection") as connect:
            for origin in (dashboard.PUBLISHER_ORIGIN, dashboard.REPORTING_ORIGIN):
                for port in ("8443", "0", "65536", "opaque", "", "4\t43"):
                    with self.subTest(origin=origin, port=port):
                        with self.assertRaisesRegex(PlayTransportError, "^The Google Play request was refused$"):
                            self.transport.request_json("GET", f"{origin}:{port}/path", {}, b"")
            connect.assert_not_called()

    def test_empty_trust_store_is_refused_before_connecting(self):
        class EmptyContext:
            def get_ca_certs(self):
                return []

        with patch("mobile_release._play_dashboard_http.ssl.create_default_context",
                   return_value=EmptyContext()):
            with self.assertRaises(PlayTransportError) as raised:
                self.transport.send("GET", dashboard.PUBLISHER_ORIGIN
                                    + "/androidpublisher/v3/applications/" + PACKAGE + "/reviews",
                                    {"Accept": "application/json"}, b"")
        self.assertIn("trust store", str(raised.exception))
        self.assertNotIn("SECRET", str(raised.exception))

    def test_error_response_redacts_bearer_and_exposes_only_safe_fields(self):
        body = json.dumps({"error": {
            "code": 403,
            "message": "Permission denied for Bearer SECRET-TOKEN ya29.secret-token-value",
            "errors": [{"reason": "forbidden"}]}}).encode()
        with patch.object(self.transport, "send",
                          return_value=HttpResponse(403, {"Retry-After": "30"}, body)):
            with self.assertRaises(dashboard.PlayApiError) as raised:
                self.transport.request_json("GET", "https://example.invalid/path?token=SECRET",
                                            {}, None)
        error = raised.exception
        self.assertEqual((error.kind, error.status, error.reason, error.retry_after),
                         ("forbidden", 403, "forbidden", 30))
        self.assertEqual(error.endpoint, "/path")
        self.assertNotIn("SECRET-TOKEN", str(error))
        self.assertNotIn("ya29.secret-token-value", str(error))
        self.assertNotIn("Authorization", str(error))
        self.assertNotIn("token=SECRET", str(error))

    def test_response_repr_omits_private_headers_and_body(self):
        response = HttpResponse(200, {"X-Request": "private-header"}, b"private-body")
        self.assertNotIn("private-header", repr(response))
        self.assertNotIn("private-body", repr(response))

    def test_oversized_response_is_refused(self):
        with patch.object(self.transport, "send",
                          return_value=HttpResponse(200, {}, b"x" * (MAX_RESPONSE_BYTES + 1))):
            with self.assertRaises(dashboard.PlayApiError) as raised:
                self.transport.request_json("GET", "https://example.invalid/path", {}, None)
        self.assertEqual(raised.exception.kind, "response-too-large")

    def test_nonfinite_and_malformed_wire_values_are_refused(self):
        for body in (b'{"n":1e400}', b'{"n":1,"n":2}', br'{"s":"\ud800"}', b'{"n":"\xff"}', b'{"n":"a\0b"}'):
            with self.subTest(body=body), patch.object(self.transport, "send",
                    return_value=HttpResponse(200, {}, body)):
                with self.assertRaises(dashboard.PlayApiError) as caught:
                    self.transport.request_json("GET", "https://example.invalid/", {}, b"")
                self.assertEqual(caught.exception.kind, "invalid-response")

    def test_invalid_json_is_refused_without_reflection(self):
        with patch.object(self.transport, "send",
                          return_value=HttpResponse(200, {}, b'{"private": SECRET}')):
            with self.assertRaises(dashboard.PlayApiError) as raised:
                self.transport.request_json("GET", "https://example.invalid/path", {}, None)
        self.assertEqual(raised.exception.kind, "invalid-response")
        self.assertNotIn("SECRET", str(raised.exception))

    def test_injected_callable_transport_returns_json_and_rejects_invalid_json(self):
        responses = [HttpResponse(200, {}, b'{"ok": true}'),
                     HttpResponse(200, {}, b'{"private": SECRET}')]

        def transport(method, url, headers, body, timeout):
            return responses.pop(0)

        client = dashboard.PlayDashboardClient(lambda scopes: "token", transport=transport)
        scopes = (dashboard.PUBLISHER_SCOPE,)
        self.assertEqual(client._request("GET", "https://example.invalid/", scopes=scopes),
                         {"ok": True})
        with self.assertRaises(dashboard.PlayApiError) as raised:
            client._request("GET", "https://example.invalid/", scopes=scopes)
        self.assertEqual(raised.exception.kind, "invalid-response")
        self.assertNotIn("SECRET", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
