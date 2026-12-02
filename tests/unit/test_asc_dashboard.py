"""Synthetic dashboard tests; no credentials, network, subprocesses or live accounts."""
from __future__ import annotations

import copy
import gzip
import importlib.util
import sys
import types
import typing
import unittest
from pathlib import Path
from unittest.mock import patch

# Keep the documented direct unittest invocation runnable without an editable
# install. An installed package is unaffected.
_SOURCE = Path(__file__).resolve().parents[2] / "src"
if str(_SOURCE) not in sys.path:
    sys.path.insert(0, str(_SOURCE))

# The transport is owned by a separate worker. Keep this unit suite runnable
# before that file is merged without weakening the production import.
if importlib.util.find_spec("mobile_release.asc_transport") is None:
    _transport = types.ModuleType("mobile_release.asc_transport")

    class AscTransport:  # pragma: no cover - import placeholder only
        pass

    class AscTransportError(Exception):  # pragma: no cover - import placeholder only
        pass

    _transport.AscTransport = AscTransport
    _transport.AscTransportError = AscTransportError
    sys.modules["mobile_release.asc_transport"] = _transport

from mobile_release import asc_dashboard as dashboard
from mobile_release.asc_dashboard import AscDashboard, AscDashboardError
from mobile_release.asc_transport import AscTransportError


def resource(resource_type, resource_id, attributes=None, relationships=None):
    value = {"type": resource_type, "id": resource_id}
    if attributes is not None:
        value["attributes"] = attributes
    if relationships is not None:
        value["relationships"] = relationships
    return value


def one(kind, resource_id):
    return {"data": {"type": kind, "id": resource_id}}


def many(kind, *resource_ids):
    return {"data": [{"type": kind, "id": resource_id} for resource_id in resource_ids]}


def page(data=(), included=(), has_more=False):
    return {"data": list(data), "included": list(included), "hasMore": has_more}


def response(data=None, included=(), has_more=False):
    value = {"data": data, "included": list(included), "hasMore": has_more}
    return value


class FakeDashboard(AscDashboard):
    """No inherited constructor because the real transport may need credentials."""

    def __init__(self):
        self.page_calls = []
        self.request_calls = []
        self.pages_by_path = {}
        self.requests = {}

    def pages(self, path, params=None, *, max_pages=1):
        self.page_calls.append({"path": path, "params": dict(params or {}), "maxPages": max_pages})
        if path in self.pages_by_path:
            route = self.pages_by_path[path]
        else:
            route = page()
        if callable(route):
            route = route(params or {}, max_pages)
        elif type(route) is list:
            route = route.pop(0)
        return route

    def request(self, method, path, params=None, body=None, *, raw=False):
        self.request_calls.append({"method": method, "path": path, "params": dict(params or {}),
                                   "body": body, "raw": raw})
        key = (method, path)
        if key in self.requests:
            route = self.requests[key]
        elif path in self.requests:
            route = self.requests[path]
        else:
            raise AssertionError(f"No synthetic response for {method} {path}")
        if callable(route):
            route = route(params or {}, body, raw)
        elif type(route) is list:
            route = route.pop(0)
        return route


class AppsAndVersionsTests(unittest.TestCase):
    def test_apps_use_one_bounded_include_page_for_build_version_and_icon(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/apps"] = page([
            resource("apps", "1234567890", {
                "name": "Reader", "bundleId": "com.example.reader",
                "sku": "READER", "primaryLocale": "en-US",
            }, {
                "appStoreIcon": one("buildIcons", "icon-1"),
                "builds": many("builds", "build-1"),
                "appStoreVersions": many("appStoreVersions", "version-1"),
            }),
        ], [
            resource("buildIcons", "icon-1", {
                "iconAsset": {"templateUrl": "https://is1.example/app-icon/{w}x{h}bb.{f}"}}),
            resource("builds", "build-1", {
                "version": "42", "processingState": "VALID", "uploadedDate": "2026-11-30T10:00:00Z",
            }, {"preReleaseVersion": one("preReleaseVersions", "train-1")}),
            resource("preReleaseVersions", "train-1", {"version": "2.0.0", "platform": "IOS"}),
            resource("appStoreVersions", "version-1", {
                "versionString": "2.0.0", "platform": "IOS", "appStoreState": "READY_FOR_SALE",
                "appVersionState": "READY_FOR_DISTRIBUTION", "createdDate": "2026-11-01T10:00:00Z",
            }),
        ])
        result = client.dispatch("apps", {"maxPages": 2})
        item = result["items"][0]
        self.assertEqual(result["hasMore"], False)
        self.assertEqual(item["name"], "Reader")
        self.assertEqual(item["iconUrl"], "https://is1.example/app-icon/128x128bb.png")
        self.assertEqual(item["latestBuildId"], "build-1")
        self.assertEqual(item["latestBuildVersion"], "42")
        self.assertEqual(item["latestBuild"]["preReleaseVersionString"], "2.0.0")
        self.assertEqual(item["liveVersionId"], "version-1")
        self.assertEqual(item["liveVersionString"], "2.0.0")
        self.assertEqual(item["status"], "READY_FOR_DISTRIBUTION")
        self.assertEqual(item["portfolioDetail"], "full")
        self.assertEqual([call["path"] for call in client.page_calls], ["/v1/apps"])
        params = client.page_calls[0]["params"]
        self.assertEqual(client.page_calls[0]["maxPages"], 2)
        self.assertEqual(params["include"], "appStoreIcon,builds,appStoreVersions")
        self.assertIn("appStoreIcon", params["fields[apps]"].split(","))
        self.assertIn("builds", params["fields[apps]"].split(","))
        self.assertIn("appStoreVersions", params["fields[apps]"].split(","))
        self.assertIn("preReleaseVersion", params["fields[builds]"].split(","))
        self.assertIn("build", params["fields[appStoreVersions]"].split(","))
        self.assertEqual(params["limit[builds]"], "1")
        self.assertEqual(params["limit[appStoreVersions]"], "5")

    def test_portfolio_ignores_malformed_state_and_date_fields(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/apps"] = page([
            resource("apps", "app", {}, {"appStoreVersions": many("appStoreVersions", "a", "b", "c"),
                                         "builds": many("builds", "old", "new")})
        ], [
            resource("appStoreVersions", "a", {"appStoreState": []}),
            resource("appStoreVersions", "b", {"appStoreState": "READY_FOR_SALE", "createdDate": 1}),
            resource("appStoreVersions", "c", {"appStoreState": "READY_FOR_SALE", "createdDate": "2026-01-01"}),
            resource("builds", "old", {"uploadedDate": 1}),
            resource("builds", "new", {"uploadedDate": "2026-01-01"}),
        ])
        app, = client.dispatch("apps")["items"]
        self.assertEqual((app["latestBuildId"], app["liveVersionId"]), ("new", "c"))

    def test_portfolio_pages_cover_more_than_twenty_five_apps_and_report_has_more(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/apps"] = page(
            [resource("apps", f"app-{index}", {"name": f"App {index}"}) for index in range(30)],
            has_more=True)
        result = client.dispatch("apps", {"maxPages": 2})
        self.assertEqual(len(result["items"]), 30)
        self.assertTrue(result["hasMore"])
        self.assertEqual(client.page_calls[0]["maxPages"], 2)
        self.assertEqual(client.page_calls[0]["params"]["limit"], "200")

    def test_lower_role_portfolio_degrades_to_app_summaries_instead_of_failing(self):
        class LowerRoleDashboard(FakeDashboard):
            def pages(self, path, params=None, *, max_pages=1):
                if "include" in (params or {}):
                    raise AscTransportError("not permitted", status=403)
                return super().pages(path, params, max_pages=max_pages)

        client = LowerRoleDashboard()
        client.pages_by_path["/v1/apps"] = page([
            resource("apps", "123", {"name": "Reader", "bundleId": "com.example.reader"}),
        ])
        result = client.dispatch("apps", {})
        self.assertEqual(len(result["items"]), 1)
        self.assertEqual(result["items"][0]["name"], "Reader")
        self.assertEqual(result["items"][0]["portfolioDetail"], "summary")
        self.assertEqual(result["items"][0]["status"], "NOT_VISIBLE")
        self.assertIsNone(result["items"][0]["latestBuild"])
        self.assertEqual([call["path"] for call in client.page_calls], ["/v1/apps"])

    def test_versions_single_and_localization_lists(self):
        client = FakeDashboard()
        client.requests[("GET", "/v1/appStoreVersions/version-1")] = response(
            resource("appStoreVersions", "version-1", {"versionString": "3.1.0", "appStoreState": "IN_REVIEW"}))
        result = client.dispatch("versions", {"versionId": "version-1"})
        self.assertEqual(result["items"][0]["versionString"], "3.1.0")
        params = client.request_calls[0]["params"]
        self.assertEqual(params["include"], "build,appStoreVersionLocalizations")
        self.assertIn("build", params["fields[appStoreVersions]"].split(","))
        self.assertIn("appStoreVersionLocalizations", params["fields[appStoreVersions]"].split(","))

        client = FakeDashboard()
        client.pages_by_path["/v1/appStoreVersions/version-1/appStoreVersionLocalizations"] = page([
            resource("appStoreVersionLocalizations", "loc-1", {"locale": "en-US", "description": "Text"}),
        ], has_more=True)
        result = client.dispatch("localizations", {"versionId": "version-1", "maxPages": 3})
        self.assertEqual(result["items"][0]["locale"], "en-US")
        self.assertEqual(result["hasMore"], True)
        self.assertEqual(client.page_calls[0]["maxPages"], 3)

    def test_app_infos_availability_pricing_and_media(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/apps/123/appInfos"] = page([
            resource("appInfos", "info-1", {"appStoreState": "READY_FOR_SALE"},
                     {"appInfoLocalizations": many("appInfoLocalizations", "info-loc-1")}),
        ], [resource("appInfoLocalizations", "info-loc-1", {"locale": "en-US", "name": "Reader"})])
        client.requests[("GET", "/v1/apps/123/appAvailabilityV2")] = response(
            resource("appAvailabilities", "availability-1", {"availableInNewTerritories": True}))
        client.pages_by_path["/v2/appAvailabilities/availability-1/territoryAvailabilities"] = page([
            resource("territoryAvailabilities", "ta-1", {"available": True},
                     {"territory": one("territories", "USA")}),
            resource("territoryAvailabilities", "ta-2", {"available": False},
                     {"territory": one("territories", "GBR")}),
        ], [resource("territories", "USA", {"currency": "USD"}),
            resource("territories", "GBR", {"currency": "GBP"})])
        client.requests[("GET", "/v1/apps/123/appPriceSchedule")] = response(
            resource("appPriceSchedules", "schedule-1", {},
                     {"baseTerritory": one("territories", "USA"),
                      "manualPrices": many("appPrices", "price-1"),
                      "automaticPrices": many("appPrices", "price-2")}),
            [resource("territories", "USA", {"currency": "USD"}),
             resource("appPrices", "price-1", {"startDate": "2026-01-01"},
                      {"appPricePoint": one("appPricePoints", "point-1"),
                       "territory": one("territories", "USA")}),
             resource("appPrices", "price-2", {"startDate": "2026-02-01"},
                      {"appPricePoint": one("appPricePoints", "point-2"),
                       "territory": one("territories", "USA")})])
        client.pages_by_path["/v1/appStoreVersionLocalizations/loc-1/appScreenshotSets"] = page([
            resource("appScreenshotSets", "set-1", {"screenshotDisplayType": "APP_IPHONE_67"},
                     {"appScreenshots": many("appScreenshots", "shot-1")}),
        ], [resource("appScreenshots", "shot-1", {
            "fileName": "home.png", "assetToken": "token-1",
            "imageAsset": {"templateUrl": "https://example.invalid/home/{w}x{h}.png"}})])
        client.pages_by_path["/v1/appStoreVersionLocalizations/loc-1/appPreviewSets"] = page([
            resource("appPreviewSets", "set-2", {"previewType": "APP_IPHONE_67"},
                     {"appPreviews": many("appPreviews", "preview-1")}),
        ], [resource("appPreviews", "preview-1", {"fileName": "demo.mov", "videoUrl": "https://example.invalid/demo.mov"})])

        infos = client.dispatch("appInfos", {"appId": "123"})
        self.assertEqual(infos["items"][0]["appInfoLocalizations"][0]["name"], "Reader")
        availability = client.dispatch("availability", {"appId": "123"})
        self.assertTrue(availability["items"][0]["availableInNewTerritories"])
        self.assertEqual(len(availability["items"][0]["territoryAvailabilities"]), 2)
        self.assertEqual(availability["items"][0]["availableTerritories"], ["USA"])
        self.assertEqual(availability["items"][0]["territories"], "USA")
        self.assertEqual(availability["items"][0]["territoryCount"], 2)
        territory_call = client.page_calls[-1]
        self.assertEqual(territory_call["path"],
                         "/v2/appAvailabilities/availability-1/territoryAvailabilities")
        self.assertIn("territory", territory_call["params"]["fields[territoryAvailabilities]"].split(","))
        self.assertEqual(territory_call["params"]["include"], "territory")
        pricing = client.dispatch("pricing", {"appId": "123"})
        self.assertEqual(pricing["items"][0]["baseTerritoryId"], "USA")
        self.assertEqual(pricing["items"][0]["baseTerritoryCode"], "USA")
        self.assertEqual(pricing["items"][0]["priceCount"], 2)
        self.assertEqual(pricing["items"][0]["pricePointIds"], ["point-1", "point-2"])
        self.assertIsNone(pricing["items"][0]["customerPrice"])
        price_fields = client.request_calls[-1]["params"]["fields[appPrices]"].split(",")
        self.assertIn("appPricePoint", price_fields)
        self.assertIn("territory", price_fields)
        self.assertNotIn("customerPrice", price_fields)
        screenshots = client.dispatch("screenshots", {"localizationId": "loc-1"})
        self.assertEqual(screenshots["items"][0]["screenshotCount"], 1)
        self.assertEqual(screenshots["items"][0]["screenshots"][0]["fileName"], "home.png")
        previews = client.dispatch("previews", {"localizationId": "loc-1"})
        self.assertEqual(previews["items"][0]["previews"][0]["fileName"], "demo.mov")
        self.assertEqual(previews["items"][0]["assetToken"], None)
        preview_fields = client.page_calls[-1]["params"]["fields[appPreviews]"].split(",")
        self.assertNotIn("assetToken", preview_fields)


class MediaResolutionTests(unittest.TestCase):
    def test_screenshots_resolve_from_version_and_app_when_no_localization_is_given(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/appStoreVersions/version-1/appStoreVersionLocalizations"] = page([
            resource("appStoreVersionLocalizations", "loc-1", {"locale": "en-US"})])
        client.pages_by_path["/v1/appStoreVersionLocalizations/loc-1/appScreenshotSets"] = page([
            resource("appScreenshotSets", "set-1", {"screenshotDisplayType": "APP_IPHONE_67"})])
        by_version = client.dispatch("screenshots", {"versionId": "version-1"})
        self.assertEqual(by_version["items"][0]["localizationId"], "loc-1")
        self.assertEqual(by_version["items"][0]["screenshotCount"], 0)

        client = FakeDashboard()
        client.pages_by_path["/v1/apps/123/appStoreVersions"] = page([
            resource("appStoreVersions", "version-1", {"versionString": "2.0"},
                     {"appStoreVersionLocalizations": many("appStoreVersionLocalizations", "loc-1")})],
            [resource("appStoreVersionLocalizations", "loc-1", {"locale": "en-US"})])
        client.pages_by_path["/v1/appStoreVersionLocalizations/loc-1/appPreviewSets"] = page([
            resource("appPreviewSets", "set-2", {"previewType": "APP_IPHONE_67"})])
        by_app = client.dispatch("previews", {"appId": "123"})
        self.assertEqual(by_app["items"][0]["localizationId"], "loc-1")
        self.assertEqual(by_app["items"][0]["previewCount"], 0)

    def test_diagnostics_with_app_id_uses_the_latest_visible_build(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/builds"] = page([
            resource("builds", "build-1", {"version": "42", "processingState": "VALID"})])
        client.pages_by_path["/v1/builds/build-1/diagnosticSignatures"] = page([
            resource("diagnosticSignatures", "signature-1", {"diagnosticType": "HANGS"})])
        result = client.dispatch("diagnostics", {"appId": "123"})
        self.assertEqual(result["items"][0]["diagnosticType"], "HANGS")
        self.assertEqual(client.page_calls[0]["params"]["filter[app]"], "123")


class DispatchContractTests(unittest.TestCase):
    def test_dispatch_returns_only_the_flat_items_and_has_more_object(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/apps"] = page([
            resource("apps", "1", {"name": "Reader"}),
        ])
        result = client.dispatch("apps", {})
        self.assertEqual(set(result), {"items", "hasMore"})
        self.assertNotIn("ok", result)
        self.assertNotIn("data", result)
        with self.assertRaises(AscDashboardError):
            client.dispatch("list_apps", {"limit": 200})


class TypedModelTests(unittest.TestCase):
    def test_public_models_are_typed_dicts_for_common_dashboard_rows(self):
        models = (
            "DashboardPage", "ResourceItem", "AppItem", "VersionItem", "BuildItem",
            "ReviewItem", "DeveloperResponseItem", "ReviewResponsePreview",
            "ReviewResponsePreviewItem", "ReviewStats", "ReviewStatsItem",
            "TesterItem", "TesterSummary", "CapabilityItem", "ConsoleLink",
            "DeleteResponseItem", "SalesItem", "MetricItem", "BuildWarning",
        )
        for name in models:
            with self.subTest(model=name):
                self.assertTrue(typing.is_typeddict(getattr(dashboard, name)))
        self.assertEqual(set(dashboard.DashboardPage.__required_keys__), {"items", "hasMore"})
        self.assertTrue({"id", "type"} <= dashboard.AppItem.__required_keys__)
        for field in ("name", "latestBuild", "liveVersion", "status", "portfolioDetail"):
            self.assertIn(field, dashboard.AppItem.__optional_keys__)
        for field in ("version", "uploadedDate", "processingState", "warnings", "betaDetail"):
            self.assertIn(field, dashboard.BuildItem.__optional_keys__)
        for field in ("rating", "territory", "response", "hasResponse", "responseState"):
            self.assertIn(field, dashboard.ReviewItem.__optional_keys__)
        self.assertEqual(dashboard.ReviewSummary.__required_keys__, frozenset({"id"}))
        for field in ("review", "method", "path", "body", "preview"):
            self.assertIn(field, dashboard.ReviewResponsePreview.__required_keys__)
        self.assertTrue({"total", "byRating", "byTerritory", "hasMore"}
                        <= dashboard.ReviewStats.__required_keys__)
        supported = set(dashboard._OPERATIONS) | set(dashboard._ALIAS_OPERATIONS)
        self.assertEqual(set(typing.get_args(dashboard.DashboardOperation)), supported)
        for name in dashboard.__all__:
            with self.subTest(public=name):
                self.assertTrue(hasattr(dashboard, name))


class BuildsAndReviewTests(unittest.TestCase):
    def test_builds_include_warnings_beta_detail_review_notes_and_prerelease(self):
        client = FakeDashboard()
        build = resource("builds", "build-1", {
            "version": "42", "processingState": "INVALID", "expired": True,
            "iconAssetToken": {"templateUrl": "https://example.invalid/icon/{w}x{h}bb.{f}"}},
            {"preReleaseVersion": one("preReleaseVersions", "train-1"),
             "buildBetaDetail": one("buildBetaDetails", "detail-1"),
             "betaAppReviewSubmission": one("betaAppReviewSubmissions", "review-1"),
             "betaBuildLocalizations": many("betaBuildLocalizations", "notes-1")})
        client.pages_by_path["/v1/builds"] = page([build], [
            resource("preReleaseVersions", "train-1", {"version": "2.0.0", "platform": "IOS"}),
            resource("buildBetaDetails", "detail-1", {"internalBuildState": "IN_BETA_TESTING",
                                                      "externalBuildState": "READY_FOR_BETA_SUBMISSION"}),
            resource("betaAppReviewSubmissions", "review-1", {"betaReviewState": "IN_REVIEW"}),
            resource("betaBuildLocalizations", "notes-1", {"locale": "en-US", "whatsNew": "Try offline mode."}),
        ])
        result = client.dispatch("builds", {"appId": "123", "maxPages": 2})
        item = result["items"][0]
        self.assertEqual(item["preReleaseVersionString"], "2.0.0")
        self.assertEqual(item["betaDetail"]["internalBuildState"], "IN_BETA_TESTING")
        self.assertEqual(item["review"]["betaReviewState"], "IN_REVIEW")
        self.assertEqual(item["notes"][0]["whatsNew"], "Try offline mode.")
        self.assertEqual(item["whatsNew"], "Try offline mode.")
        self.assertEqual({warning["code"] for warning in item["warnings"]},
                         {"processingState", "expired"})
        self.assertEqual(item["iconUrl"], "https://example.invalid/icon/128x128bb.png")
        params = client.page_calls[0]["params"]
        self.assertEqual(params["include"],
                         "preReleaseVersion,buildBetaDetail,betaAppReviewSubmission,"
                         "betaBuildLocalizations,icons,buildBundles,buildUpload")
        build_fields = params["fields[builds]"].split(",")
        for relationship in params["include"].split(","):
            self.assertIn(relationship, build_fields)

    def test_single_build_uses_build_endpoint(self):
        client = FakeDashboard()
        client.requests[("GET", "/v1/builds/build-1")] = response(
            resource("builds", "build-1", {"version": "7", "processingState": "VALID"}))
        result = client.dispatch("builds", {"buildId": "build-1"})
        self.assertEqual(result["items"][0]["version"], "7")
        self.assertEqual(client.request_calls[0]["method"], "GET")
        self.assertEqual(client.request_calls[0]["path"], "/v1/builds/build-1")

    def test_reviews_include_response_and_stats_are_bounded(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/apps/123/customerReviews"] = page([
            resource("customerReviews", "review-1", {"rating": 5, "title": "Great", "territory": "USA"},
                     {"response": one("customerReviewResponses", "response-1")}),
            resource("customerReviews", "review-2", {"rating": 3, "title": "Okay", "territory": "GBR"}),
        ], [resource("customerReviewResponses", "response-1", {
            "responseBody": "Thank you", "state": "PUBLISHED"})], has_more=True)
        result = client.dispatch("reviews", {"appId": "123", "maxPages": 3})
        self.assertEqual(result["items"][0]["responseId"], "response-1")
        self.assertEqual(result["items"][0]["responseState"], "PUBLISHED")
        self.assertTrue(result["items"][0]["hasResponse"])
        self.assertFalse(result["items"][1]["hasResponse"])
        review_fields = client.page_calls[0]["params"]["fields[customerReviews]"].split(",")
        self.assertIn("response", review_fields)

        client = FakeDashboard()
        client.pages_by_path["/v1/apps/123/customerReviews"] = page([
            resource("customerReviews", "review-1", {"rating": 5, "territory": "USA"},
                     {"response": one("customerReviewResponses", "response-1")}),
            resource("customerReviews", "review-2", {"rating": 3, "territory": "GBR"}),
        ], [resource("customerReviewResponses", "response-1", {"state": "PENDING_PUBLISH"})])
        stats = client.review_stats("123")
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["averageRating"], 4.0)
        self.assertEqual(stats["byRating"]["5"], 1)
        self.assertEqual(stats["byTerritory"], {"USA": 1, "GBR": 1})
        self.assertEqual(stats["byTerritoryRating"], {"USA": {"5": 1}, "GBR": {"3": 1}})
        self.assertEqual(stats["territoryCount"], 2)
        self.assertEqual(stats["responded"], 1)
        self.assertEqual(stats["unanswered"], 1)
        self.assertEqual(stats["responseStates"], {"PENDING_PUBLISH": 1})
        self.assertFalse(stats["hasMore"])
        dispatched = client.dispatch("reviewStats", {"appId": "123"})
        self.assertEqual(dispatched["items"][0]["id"], "123")
        self.assertEqual(dispatched["items"][0]["total"], 2)
        self.assertEqual(dispatched["items"][0]["byTerritory"], {"USA": 1, "GBR": 1})


class MutationApprovalTests(unittest.TestCase):
    def test_prepare_response_never_writes(self):
        client = FakeDashboard()
        result = client.dispatch("prepareResponse", {"reviewId": "review-1", "body": "Thanks!"})
        self.assertEqual(result["items"][0]["preview"], True)
        self.assertEqual(result["items"][0]["method"], "POST")
        self.assertEqual(result["items"][0]["path"], "/v1/customerReviewResponses")
        self.assertEqual(result["items"][0]["body"]["data"]["relationships"]["review"]["data"],
                         {"type": "customerReviews", "id": "review-1"})
        self.assertEqual(result["items"][0]["review"], {"id": "review-1"})
        alias = client.dispatch("prepare_review_response", {"reviewId": "review-1", "body": "Thanks!"})
        self.assertEqual(alias["items"][0]["reviewId"], "review-1")
        self.assertEqual(client.request_calls, [])

    def test_prepare_response_accepts_a_fetched_review_without_http(self):
        client = FakeDashboard()
        long_body = "x" * (dashboard.MAX_STRING_CHARS + 32)
        record = {
            "id": "review-1", "type": "customerReviews", "rating": 5,
            "title": "Great", "body": long_body, "reviewerNickname": "Ada",
            "createdDate": "2026-11-30T10:00:00Z", "territory": "USA",
            "response": {"id": "response-1", "type": "customerReviewResponses",
                         "responseBody": "Thank you", "state": "PUBLISHED"},
        }
        original = copy.deepcopy(record)
        preview = client.prepare_review_response(record, "  Thanks!  ")
        self.assertEqual(preview["reviewId"], "review-1")
        self.assertEqual(preview["method"], "POST")
        self.assertEqual(preview["path"], "/v1/customerReviewResponses")
        self.assertTrue(preview["preview"])
        self.assertTrue(preview["requiresConfirmation"])
        self.assertEqual(preview["body"]["data"]["attributes"], {"responseBody": "Thanks!"})
        self.assertEqual(preview["body"]["data"]["relationships"]["review"]["data"],
                         {"type": "customerReviews", "id": "review-1"})
        summary = preview["review"]
        self.assertEqual(summary["id"], "review-1")
        self.assertEqual(summary["type"], "customerReviews")
        self.assertEqual(summary["rating"], 5)
        self.assertEqual(summary["territory"], "USA")
        self.assertTrue(summary["hasResponse"])
        self.assertEqual(summary["responseId"], "response-1")
        self.assertEqual(summary["responseState"], "PUBLISHED")
        self.assertEqual(len(summary["body"]), dashboard.MAX_STRING_CHARS)
        self.assertEqual(record, original)
        self.assertEqual(client.request_calls, [])
        self.assertEqual(client.page_calls, [])

        string_preview = client.prepare_review_response("review-2", "Thanks!")
        self.assertEqual(string_preview["reviewId"], "review-2")
        self.assertEqual(string_preview["review"], {"id": "review-2"})
        self.assertEqual(client.request_calls, [])

        for value in ({}, {"id": "bad id"}, {"id": 7}):
            with self.subTest(record=value):
                with self.assertRaises(AscDashboardError):
                    client.prepare_review_response(value, "Thanks!")
        self.assertEqual(client.request_calls, [])
        self.assertEqual(client.page_calls, [])

    def test_submit_and_delete_require_literal_true_confirmation(self):
        for confirmed in (None, False, 1, "true"):
            with self.subTest(confirmed=confirmed):
                client = FakeDashboard()
                with self.assertRaises(AscDashboardError):
                    client.dispatch("submitResponse", {"reviewId": "review-1", "body": "Thanks!",
                                                       "confirmed": confirmed})
                with self.assertRaises(AscDashboardError):
                    client.dispatch("deleteResponse", {"responseId": "response-1",
                                                       "confirmed": confirmed})
                self.assertEqual(client.request_calls, [])

        client = FakeDashboard()
        client.requests[("POST", "/v1/customerReviewResponses")] = response(
            resource("customerReviewResponses", "response-1", {
                "responseBody": "Thanks!", "state": "PENDING_PUBLISH",
                "lastModifiedDate": "2026-12-01T10:00:00Z"},
                {"review": one("customerReviews", "review-1")}))
        submit = client.dispatch("submitResponse", {
            "reviewId": "review-1", "body": "Thanks!", "confirmed": True})
        self.assertEqual(submit["items"][0]["id"], "response-1")
        self.assertEqual(submit["items"][0]["reviewId"], "review-1")
        self.assertEqual(submit["items"][0]["responseBody"], "Thanks!")
        self.assertEqual(submit["items"][0]["state"], "PENDING_PUBLISH")
        self.assertTrue(submit["items"][0]["submitted"])
        call = client.request_calls[0]
        self.assertEqual((call["method"], call["path"]), ("POST", "/v1/customerReviewResponses"))
        self.assertEqual(set(call["body"]), {"data"})
        data = call["body"]["data"]
        self.assertEqual(set(data), {"type", "attributes", "relationships"})
        self.assertEqual(data["type"], "customerReviewResponses")
        self.assertEqual(data["attributes"], {"responseBody": "Thanks!"})
        self.assertEqual(data["relationships"]["review"]["data"],
                         {"type": "customerReviews", "id": "review-1"})

        client = FakeDashboard()
        client.requests[("DELETE", "/v1/customerReviewResponses/response-1")] = None
        delete = client.dispatch("deleteResponse", {"responseId": "response-1", "confirmed": True})
        self.assertEqual(delete["items"], [{"id": "response-1", "responseId": "response-1",
                                            "deleted": True}])
        self.assertIs(client.delete_review_response("response-1", confirmed=True), True)
        self.assertEqual(client.request_calls[0]["method"], "DELETE")

    def test_response_body_is_bounded_and_control_characters_are_rejected(self):
        client = FakeDashboard()
        with self.assertRaises(AscDashboardError):
            client.prepare_review_response("review-1", "")
        with self.assertRaises(AscDashboardError):
            client.prepare_review_response("review-1", "bad\x00text")
        with self.assertRaises(AscDashboardError):
            client.prepare_review_response("review-1", "x" * (dashboard.MAX_REVIEW_RESPONSE_CHARS + 1))
        with self.assertRaises(AscDashboardError):
            client.prepare_review_response("review-1", "text\ud800")
        preview = client.prepare_review_response("review-1", {"responseBody": "  Thanks  "})
        self.assertEqual(preview["body"]["data"]["attributes"]["responseBody"], "Thanks")


class SalesTests(unittest.TestCase):
    def test_sales_gzip_tsv_is_flattened_and_bounded(self):
        client = FakeDashboard()
        client.requests[("GET", "/v1/salesReports")] = gzip.compress(
            b"Provider\tProvider Country\tSKU\tUnits\tDeveloper Proceeds\n"
            b"APPLE\tUS\tcom.example.reader\t10\t7.00\n"
            b"APPLE\tGB\tcom.example.reader\t4\t2.80\n")
        result = client.dispatch("sales", {"vendorNumber": "12345678"})
        self.assertEqual(result["hasMore"], False)
        self.assertEqual(len(result["items"]), 2)
        self.assertEqual(result["items"][0]["id"], "sales-1")
        self.assertEqual(result["items"][0]["provider"], "APPLE")
        self.assertEqual(result["items"][0]["providerCountry"], "US")
        self.assertEqual(result["items"][0]["units"], "10")
        call = client.request_calls[0]
        self.assertEqual((call["method"], call["path"], call["raw"]), ("GET", "/v1/salesReports", True))
        self.assertEqual(call["params"]["filter[reportType]"], "SALES")
        self.assertEqual(call["params"]["filter[reportSubType]"], "SUMMARY")
        self.assertEqual(call["params"]["filter[version]"], "1_0")
        self.assertRegex(call["params"]["filter[reportDate]"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

    def test_sales_accepts_subscription_options_and_rejects_plain_text(self):
        client = FakeDashboard()
        client.requests[("GET", "/v1/salesReports")] = gzip.compress(b"SKU\tUnits\ncom.example\t1\n")
        result = client.dispatch("sales", {"vendorNumber": "12345678", "body": {
            "reportType": "SUBSCRIPTION", "reportSubType": "SUMMARY",
            "frequency": "DAILY", "reportDate": "2026-11-01"}})
        self.assertEqual(result["items"][0]["reportType"], "SUBSCRIPTION")
        params = client.request_calls[0]["params"]
        self.assertEqual(params["filter[reportType]"], "SUBSCRIPTION")
        self.assertEqual(params["filter[reportSubType]"], "SUMMARY")
        self.assertEqual(params["filter[frequency]"], "DAILY")
        self.assertEqual(params["filter[reportDate]"], "2026-11-01")
        self.assertEqual(params["filter[version]"], "1_3")

        client = FakeDashboard()
        client.requests[("GET", "/v1/salesReports")] = gzip.compress(b"SKU\tUnits\ncom.example\t1\n")
        for option in ({"version": "1_2"}, {"frequency": "MONTHLY"}, {"reportSubType": "DETAILED"}):
            with self.subTest(option=option), self.assertRaises(AscDashboardError):
                client.dispatch("sales", {"vendorNumber": "12345678", "body": {
                    "reportType": "SUBSCRIPTION", **option}})
        self.assertEqual(client.request_calls, [])

        client = FakeDashboard()
        client.requests[("GET", "/v1/salesReports")] = b"SKU\tUnits\ncom.example\t1\n"
        with self.assertRaises(AscDashboardError):
            client.dispatch("sales", {"vendorNumber": "12345678"})
        client.requests[("GET", "/v1/salesReports")] = gzip.compress(
            b"SKU\tUnits\ncom.example\t1\ncom.example\t2\n")
        with patch.object(dashboard, "MAX_SALES_ROWS", 1):
            bounded = client.dispatch("sales", {"vendorNumber": "12345678"})
        self.assertEqual(bounded["hasMore"], True)
        self.assertEqual(len(bounded["items"]), 1)
        with patch.object(dashboard, "MAX_SALES_UNCOMPRESSED_BYTES", 8):
            with self.assertRaises(AscDashboardError):
                client.dispatch("sales", {"vendorNumber": "12345678"})

    def test_sales_byte_limit_counts_all_gzip_members(self):
        client = FakeDashboard()
        header, row = b"SKU\n", "café\n".encode()
        client.requests[("GET", "/v1/salesReports")] = gzip.compress(header) + gzip.compress(row)
        args = {"vendorNumber": "12345678"}
        with patch.object(dashboard, "MAX_SALES_UNCOMPRESSED_BYTES", len(header + row)):
            self.assertEqual(client.dispatch("sales", args)["items"][0]["sku"], "café")
        with patch.object(dashboard, "MAX_SALES_UNCOMPRESSED_BYTES", len(header + row) - 1):
            with self.assertRaisesRegex(AscDashboardError, "too large"):
                client.dispatch("sales", args)

    def test_sales_decoder_errors_use_dashboard_diagnostics(self):
        import zlib
        client = FakeDashboard()
        client.requests[("GET", "/v1/salesReports")] = gzip.compress(b"SKU\n")
        with patch.object(gzip.GzipFile, "read", side_effect=zlib.error("invalid stream")):
            with self.assertRaisesRegex(AscDashboardError, "gzip"):
                client.dispatch("sales", {"vendorNumber": "12345678"})

    def test_sales_headers_preserve_dashboard_identity(self):
        client = FakeDashboard()
        client.requests[("GET", "/v1/salesReports")] = gzip.compress(
            b"ID\tRow Number\tReport Type\na\tb\tc\n")
        row, = client.dispatch("sales", {"vendorNumber": "12345678"})["items"]
        self.assertEqual((row["id"], row["rowNumber"], row["reportType"]), ("sales-1", 1, "SALES"))
        self.assertEqual((row["id2"], row["rowNumber2"], row["reportType2"]), ("a", "b", "c"))

    def test_sales_parameters_are_strict(self):
        client = FakeDashboard()
        for body in ({"reportType": "FINANCE"}, {"reportSubType": "FULL"},
                     {"frequency": "HOURLY"}, {"reportDate": "2026-1-1"},
                     {"version": "1.3"}, {"unknown": True}):
            with self.subTest(body=body):
                with self.assertRaises(AscDashboardError):
                    client.dispatch("sales", {"vendorNumber": "12345678", "body": body})
        with self.assertRaises(AscDashboardError):
            client.dispatch("sales", {"vendorNumber": "bad value"})
        self.assertEqual(client.request_calls, [])


class PortfolioAndCapabilityTests(unittest.TestCase):
    def test_purchases_subscriptions_testers_and_beta_groups(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/apps/123/inAppPurchasesV2"] = page([
            resource("inAppPurchases", "iap-1", {"name": "Pro", "productId": "com.example.pro",
                                                 "state": "APPROVED"})], has_more=True)
        purchases = client.dispatch("purchases", {"appId": "123"})
        self.assertEqual(purchases["items"][0]["productId"], "com.example.pro")
        self.assertEqual(purchases["hasMore"], True)

        client.pages_by_path["/v1/apps/123/subscriptionGroups"] = page([
            resource("subscriptionGroups", "group-1", {"referenceName": "Reader"},
                     {"subscriptions": many("subscriptions", "sub-1")})],
            [resource("subscriptions", "sub-1", {"name": "Monthly", "productId": "com.example.monthly"})])
        groups = client.dispatch("subscriptionGroups", {"appId": "123"})
        self.assertEqual(groups["items"][0]["subscriptionCount"], 1)
        subscriptions = client.dispatch("subscriptions", {"appId": "123"})
        self.assertEqual(subscriptions["items"][0]["groupId"], "group-1")
        self.assertEqual(subscriptions["items"][0]["groupName"], "Reader")

        client.pages_by_path["/v1/apps/123/betaGroups"] = page([
            resource("betaGroups", "group-1", {"name": "External"})])
        client.dispatch("betaGroups", {"appId": "123"})
        group_params = client.page_calls[-1]["params"]
        self.assertNotIn("include", group_params)
        self.assertEqual(set(group_params), {"limit", "fields[betaGroups]"})

        client.pages_by_path["/v1/betaGroups/group-1/betaTesters"] = page([
            resource("betaTesters", "tester-1", {
                "firstName": "Ada", "lastName": "Lovelace",
                "email": "ada@example.invalid", "state": "INSTALLED"})])
        testers = client.dispatch("testers", {"groupId": "group-1"})
        tester = testers["items"][0]
        self.assertEqual(tester["displayName"], "Ada Lovelace")
        self.assertEqual(tester["groupIds"], ["group-1"])
        self.assertEqual(tester["summary"], {"state": "INSTALLED", "inviteType": None,
                                             "groups": 1, "apps": 0, "builds": 0})
        self.assertEqual(client.page_calls[-1]["path"], "/v1/betaGroups/group-1/betaTesters")
        tester_params = client.page_calls[-1]["params"]
        self.assertEqual(set(tester_params), {"limit", "fields[betaTesters]"})
        self.assertNotIn("filter[betaGroups]", tester_params)

        client.pages_by_path["/v1/betaTesters"] = page([
            resource("betaTesters", "tester-2", {
                "firstName": "Grace", "lastName": "Hopper", "state": "INSTALLED"},
                {"betaGroups": many("betaGroups", "group-1"),
                 "apps": many("apps", "123"),
                 "builds": many("builds", "build-1")})],
            [resource("betaGroups", "group-1", {"name": "External"}),
             resource("apps", "123", {"name": "Reader"}),
             resource("builds", "build-1", {"version": "42"})])
        app_testers = client.dispatch("testers", {"appId": "123"})
        app_tester = app_testers["items"][0]
        self.assertEqual(app_tester["groupIds"], ["group-1"])
        self.assertEqual(app_tester["summary"], {"state": "INSTALLED", "inviteType": None,
                                                 "groups": 1, "apps": 1, "builds": 1})
        app_params = client.page_calls[-1]["params"]
        self.assertEqual(app_params["include"], "apps,betaGroups,builds")
        tester_fields = app_params["fields[betaTesters]"].split(",")
        for relationship in app_params["include"].split(","):
            self.assertIn(relationship, tester_fields)

    def test_analytics_metrics_and_diagnostics(self):
        client = FakeDashboard()
        client.pages_by_path["/v1/apps/123/analyticsReportRequests"] = page([
            resource("analyticsReportRequests", "request-1", {"accessType": "ONGOING"})])
        client.pages_by_path["/v1/analyticsReportRequests/request-1/reports"] = page([
            resource("analyticsReports", "report-1", {"name": "App Store Discovery", "category": "APP_STORE_ENGAGEMENT"})])
        client.pages_by_path["/v1/analyticsReports/report-1/instances"] = page([
            resource("analyticsReportInstances", "instance-1", {"granularity": "DAILY",
                                                                 "processingDate": "2026-11-30"})])
        client.pages_by_path["/v1/analyticsReportInstances/instance-1/segments"] = page([
            resource("analyticsReportSegments", "segment-1", {"checksum": "abc", "sizeInBytes": 12,
                                                              "url": "https://example.invalid/segment.gz"})])
        self.assertEqual(client.dispatch("analyticsRequests", {"appId": "123"})["items"][0]["accessType"],
                         "ONGOING")
        self.assertEqual(client.dispatch("analyticsReports", {"requestId": "request-1"})["items"][0]["name"],
                         "App Store Discovery")
        self.assertEqual(client.dispatch("analyticsInstances", {"reportId": "report-1"})["items"][0]["granularity"],
                         "DAILY")
        self.assertTrue(client.dispatch("analyticsSegments", {"instanceId": "instance-1"})["items"][0]["url"])

        client.requests[("GET", "/v1/apps/123/perfPowerMetrics")] = {
            "version": "1",
            "insights": {"trendingUp": [{"metric": "launchTime", "direction": "UP"}]},
            "productData": [{"platform": "IOS", "metricCategories": [
                {"identifier": "LAUNCH", "metrics": [{
                    "identifier": "launchTime",
                    "unit": {"identifier": "milliseconds", "displayName": "Milliseconds"},
                    "datasets": [{
                        "filterCriteria": {"percentile": "50", "device": "iPhone"},
                        "points": [{"version": "2.0.0", "value": 420}],
                    }],
                }]},
            ]}]}
        metrics = client.dispatch("metrics", {"appId": "123", "body": {"metricType": "LAUNCH",
                                                                      "platform": "IOS"}})
        metric = metrics["items"][0]
        self.assertEqual(metric["metricCategory"], "LAUNCH")
        self.assertEqual(metric["version"], "1")
        self.assertEqual(metric["metrics"][0]["identifier"], "launchTime")
        self.assertEqual(metric["metrics"][0]["datasets"][0]["points"][0]["value"], 420)
        self.assertEqual(metric["insights"]["trendingUp"][0]["metric"], "launchTime")
        self.assertEqual(client.request_calls[-1]["params"]["filter[metricType]"], "LAUNCH")

        client.pages_by_path["/v1/builds/build-1/diagnosticSignatures"] = page([
            resource("diagnosticSignatures", "signature-1", {"diagnosticType": "LAUNCHES",
                                                             "weight": 0.85})])
        diagnostics = client.dispatch("diagnostics", {"buildId": "build-1"})
        self.assertEqual(diagnostics["items"][0]["diagnosticType"], "LAUNCHES")

    def test_capabilities_are_static_honest_and_cover_every_operation(self):
        client = FakeDashboard()
        result = client.dispatch("capabilities", {"appId": "123"})
        self.assertEqual(client.page_calls, [])
        self.assertEqual(client.request_calls, [])
        operations = {item["operation"] for item in result["items"] if item["supported"]}
        self.assertEqual(len(dashboard._OPERATIONS), 26)
        self.assertEqual(operations, set(dashboard._OPERATIONS))
        self.assertEqual(len(result["items"]), len(dashboard.ASC_CAPABILITY_MATRIX))
        self.assertEqual(len([item for item in result["items"] if item["kind"] == "console"]), 4)
        for item in result["items"]:
            self.assertTrue(item["id"])
            self.assertTrue(item["roles"])
            self.assertIn("not a per-endpoint guarantee", item["roleSource"])
            self.assertTrue(item["limitations"])
            self.assertTrue(item["consoleLinks"])
            self.assertTrue(item["consoleUrl"].startswith("https://appstoreconnect.apple.com"))
        submit = next(item for item in result["items"] if item["operation"] == "submitResponse")
        delete = next(item for item in result["items"] if item["operation"] == "deleteResponse")
        self.assertTrue(submit["requiresConfirmation"])
        self.assertTrue(delete["requiresConfirmation"])
        sales = next(item for item in result["items"] if item["operation"] == "sales")
        self.assertIn("Sales and Reports", sales["roles"])
        versions = next(item for item in result["items"] if item["operation"] == "versions")
        self.assertIn("/apps/123/", versions["consoleUrl"])


class StrictInputTests(unittest.TestCase):
    def test_strict_ids_limits_and_unknown_operations_do_not_reach_transport(self):
        client = FakeDashboard()
        for operation, args in (
            ("unknown", {}),
            ("apps", {"maxPages": 0}),
            ("apps", {"maxPages": True}),
            ("apps", {"maxPages": dashboard.MAX_PAGES + 1}),
            ("apps", {"path": "/v1/users"}),
            ("versions", {"appId": "../other"}),
            ("versions", {"appId": "123/../other"}),
            ("builds", {"appId": "123", "buildId": "bad id"}),
            ("testers", {}),
            ("analyticsReports", {}),
            ("sales", {"vendorNumber": ""}),
        ):
            with self.subTest(operation=operation, args=args):
                with self.assertRaises(AscDashboardError):
                    client.dispatch(operation, args)
        with self.assertRaises(AscDashboardError):
            client.dispatch("apps", [])
        with self.assertRaises(AscDashboardError):
            client.dispatch(1, {})
        self.assertEqual(client.page_calls, [])
        self.assertEqual(client.request_calls, [])

    def test_malformed_transport_pages_fail_closed(self):
        client = FakeDashboard()
        for value in (None, {}, {"data": {}, "included": [], "hasMore": False},
                      {"data": [], "included": [], "hasMore": "no"},
                      {"data": [{"type": "apps", "id": "../bad"}], "included": [], "hasMore": False}):
            client.pages_by_path["/v1/apps/123/inAppPurchasesV2"] = value
            with self.subTest(value=value):
                with self.assertRaises(AscDashboardError):
                    client.dispatch("purchases", {"appId": "123"})


if __name__ == "__main__":
    unittest.main()
