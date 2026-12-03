"""Bounded App Store Connect dashboard reads and the two review-response writes.

This module owns no credential, socket, TLS, signing or pagination code. The
existing :class:`AscTransport` is the only network owner. Every request is a
fixed Apple endpoint built from a validated identifier; caller input never
becomes a URL, method or arbitrary query. List and report reads are bounded by
``maxPages`` and the limits below. Only a review response can be written, and
only when the caller supplies the literal ``confirmed=True``.

Capabilities describe what this dashboard can attempt on a properly authorized
API key. They are not a claim that a particular account, role, agreement or
resource will be permitted by Apple, and they are not a release receipt.
"""
from __future__ import annotations

import gzip
import io
import re
import zlib
from datetime import datetime, timedelta, timezone
from typing import (Any, Callable, Generic, Literal, TypedDict, TypeVar,
                    cast, overload)

from .asc_transport import AscTransport, AscTransportError

Json = dict[str, Any]


class BuildWarning(TypedDict):
    """One bounded warning derived from visible build state."""

    code: str
    message: object


class ResourceItem(TypedDict):
    """Identity shared by every flattened Apple resource."""

    id: str
    type: str


class DeveloperResponseItem(ResourceItem, total=False):
    """A flattened customerReviewResponses resource."""

    responseBody: str
    lastModifiedDate: str
    state: str
    reviewId: str
    submitted: bool


ReviewResponseItem = DeveloperResponseItem


class ReviewItem(ResourceItem, total=False):
    """A flattened customerReviews resource and its included response."""

    rating: int
    title: str
    body: str
    reviewerNickname: str
    createdDate: str
    territory: str
    response: DeveloperResponseItem
    responseId: str | None
    hasResponse: bool
    responseBody: str | None
    responseState: str | None


class _ReviewSummaryIdentity(TypedDict):
    id: str


class ReviewSummary(_ReviewSummaryIdentity, total=False):
    """Bounded, read-only review fields shown before a response write."""

    type: str
    rating: int | None
    title: str | None
    body: str | None
    reviewerNickname: str | None
    createdDate: str | None
    territory: str | None
    hasResponse: bool
    responseId: str | None
    responseBody: str | None
    responseState: str | None


class BuildItem(ResourceItem, total=False):
    """A flattened builds resource plus dashboard warnings and beta summary."""

    version: str
    uploadedDate: str
    expirationDate: str
    expired: bool
    minOsVersion: str
    lsMinimumSystemVersion: str
    computedMinMacOsVersion: str
    computedMinVisionOsVersion: str
    iconAssetToken: Json
    processingState: str
    buildAudienceType: str
    usesNonExemptEncryption: bool
    preReleaseVersion: Json
    preReleaseVersionId: str
    preReleaseVersionString: str | None
    buildBetaDetail: Json
    betaDetail: Json | None
    betaAppReviewSubmission: Json
    review: Json | None
    betaBuildLocalizations: list[Json]
    notes: list[Json]
    icons: list[Json]
    buildBundles: list[Json]
    buildUpload: Json
    warnings: list[BuildWarning]
    iconUrl: str | None
    whatsNew: str
    notesLocales: list[str | None]


class VersionItem(ResourceItem, total=False):
    """A flattened appStoreVersions resource with its build and localizations."""

    platform: str
    versionString: str
    appStoreState: str
    appVersionState: str
    copyright: str
    reviewType: str
    releaseType: str
    earliestReleaseDate: str
    downloadable: bool
    createdDate: str
    build: BuildItem
    buildId: str
    appStoreVersionLocalizations: list[Json]
    appStoreVersionLocalizationsIds: list[str]
    appStoreVersionLocalizationsCount: int


class AppItem(ResourceItem, total=False):
    """A flattened apps resource with bounded portfolio summary fields."""

    name: str
    bundleId: str
    sku: str
    primaryLocale: str
    contentRightsDeclaration: str
    isOrEverWasMadeForKids: bool
    appStoreIcon: Json
    appStoreIconId: str
    builds: list[BuildItem]
    buildsIds: list[str]
    buildsCount: int
    appStoreVersions: list[VersionItem]
    appStoreVersionsIds: list[str]
    appStoreVersionsCount: int
    latestBuild: BuildItem | None
    latestBuildId: str | None
    latestBuildVersion: str | None
    latestBuildState: str | None
    liveVersion: VersionItem | None
    liveVersionId: str | None
    liveVersionString: str | None
    liveVersionState: str | None
    status: str
    versionString: str | None
    appStoreState: str | None
    platform: str | None
    iconUrl: str | None
    icon: str | None
    portfolioDetail: Literal["full", "icon", "summary"]


class TesterSummary(TypedDict):
    """The bounded tester counts shown by the dashboard."""

    state: str | None
    inviteType: str | None
    groups: int
    apps: int
    builds: int


class TesterItem(ResourceItem, total=False):
    """A flattened betaTesters resource plus its dashboard summary."""

    firstName: str
    lastName: str
    email: str
    inviteType: str
    state: str
    apps: list[AppItem]
    betaGroups: list[Json]
    builds: list[BuildItem]
    appsIds: list[str]
    appsCount: int
    betaGroupsIds: list[str]
    betaGroupsCount: int
    buildsIds: list[str]
    buildsCount: int
    displayName: str | None
    groupIds: list[str]
    appIds: list[str]
    groupCount: int
    appCount: int
    buildCount: int
    summary: TesterSummary


class ReviewStats(TypedDict):
    """Aggregate statistics for the bounded review page that was fetched."""

    total: int
    averageRating: float | None
    byRating: dict[str, int]
    byTerritory: dict[str, int]
    byTerritoryRating: dict[str, dict[str, int]]
    territoryCount: int
    responded: int
    unanswered: int
    responseStates: dict[str, int]
    hasMore: bool


class ReviewStatsItem(ReviewStats):
    """One dashboard row containing review statistics for an app."""

    id: str
    appId: str


class ConsoleLink(TypedDict):
    """A fixed App Store Connect console link."""

    label: str
    url: str


class CapabilityItem(TypedDict):
    """A static dashboard capability row; not a live permission receipt."""

    id: str
    name: str
    operation: str | None
    label: str
    description: str
    kind: Literal["read", "preview", "mutation", "console"]
    roles: list[str]
    roleSource: str
    consoleLinks: list[ConsoleLink]
    limitations: list[str]
    requiresConfirmation: bool
    supported: bool
    endpoints: list[str]
    consoleUrl: str


class ReviewResponsePreview(TypedDict):
    """The exact dry-run request plus a bounded review summary."""

    reviewId: str
    method: Literal["POST"]
    path: Literal["/v1/customerReviewResponses"]
    body: Json
    preview: Literal[True]
    requiresConfirmation: Literal[True]
    review: ReviewSummary


class ReviewResponsePreviewItem(ReviewResponsePreview):
    """The flattened dashboard row for a prepared review response."""

    id: str


class DeleteResponseItem(TypedDict):
    """The dashboard row returned after a confirmed response deletion."""

    id: str
    responseId: str
    deleted: Literal[True]


class SalesItem(TypedDict):
    """One bounded Sales and Trends row; dynamic report columns remain JSON."""

    id: str
    rowNumber: int
    reportType: str


class MetricItem(TypedDict, total=False):
    """One bounded power/performance metric row."""

    id: str
    platform: str
    metricCategory: str
    version: str
    metrics: object
    insights: object


ItemT = TypeVar("ItemT")


class DashboardPage(TypedDict, Generic[ItemT]):
    """The only dashboard result envelope: ``items`` plus ``hasMore``."""

    items: list[ItemT]
    hasMore: bool


DashboardOperation = Literal[
    "apps", "versions", "localizations", "appInfos", "availability", "pricing",
    "screenshots", "previews", "builds", "betaGroups", "testers", "reviews",
    "reviewStats", "review_stats", "prepareResponse", "prepare_review_response",
    "submitResponse", "submit_review_response", "deleteResponse", "delete_review_response",
    "purchases", "subscriptionGroups", "subscriptions", "sales",
    "analyticsRequests", "analyticsReports", "analyticsInstances", "analyticsSegments",
    "metrics", "diagnostics", "capabilities",
]

# Bounded reads. A transport is allowed to return less; it may never make this
# module unbounded (Apple caps ordinary collections at 200 rows per page).
MAX_PAGES = 10
MAX_ITEMS = 2000
MAX_INCLUDED = 5000
MAX_METRIC_ITEMS = 500
MAX_SALES_ROWS = 2000
MAX_SALES_COMPRESSED_BYTES = 8 * 1024 * 1024
MAX_SALES_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_REVIEW_RESPONSE_CHARS = 5970
MAX_STRING_CHARS = 16_384
MAX_COLLECTION_ITEMS = 200
MAX_OBJECT_KEYS = 200

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z", re.ASCII)
_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}\Z", re.ASCII)
_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,127}\Z", re.ASCII)
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z", re.ASCII)
_VENDOR = re.compile(r"[A-Za-z0-9-]{1,32}\Z", re.ASCII)
_PLATFORM = re.compile(r"[A-Za-z0-9_,.-]{1,128}\Z", re.ASCII)

# Sparse fieldsets name every relationship we ask Apple to include, because a
# relationship omitted from the sparse fieldset is not returned as linkage.
_APP_FIELDS = ("name,bundleId,sku,primaryLocale,contentRightsDeclaration,isOrEverWasMadeForKids,"
               "appStoreIcon,builds,appStoreVersions")
_BUILD_FIELDS = ("version,uploadedDate,expirationDate,expired,minOsVersion,lsMinimumSystemVersion,"
                 "computedMinMacOsVersion,computedMinVisionOsVersion,iconAssetToken,processingState,"
                 "buildAudienceType,usesNonExemptEncryption,preReleaseVersion,buildBetaDetail,"
                 "betaAppReviewSubmission,betaBuildLocalizations,icons,buildBundles,buildUpload")
_VERSION_FIELDS = ("platform,versionString,appStoreState,appVersionState,copyright,reviewType,releaseType,"
                   "earliestReleaseDate,downloadable,createdDate,build,appStoreVersionLocalizations")
_LOCALIZATION_FIELDS = ("locale,description,keywords,marketingUrl,promotionalText,supportUrl,whatsNew,"
                        "appScreenshotSets,appPreviewSets")
_APP_INFO_FIELDS = ("appStoreState,state,appStoreAgeRating,australiaAgeRating,brazilAgeRating,"
                    "brazilAgeRatingV2,franceAgeRating,koreaAgeRating,appInfoLocalizations,"
                    "primaryCategory,primarySubcategoryOne,primarySubcategoryTwo,secondaryCategory,"
                    "secondarySubcategoryOne,secondarySubcategoryTwo")
_APP_INFO_LOCALIZATION_FIELDS = "locale,name,subtitle,privacyPolicyUrl,privacyPolicyText,privacyChoicesUrl"
_TERRITORY_AVAILABILITY_FIELDS = ("available,releaseDate,preOrderEnabled,preOrderPublishDate,"
                                  "contentStatuses,territory")
_APP_PRICE_FIELDS = "manual,startDate,endDate,appPricePoint,territory"
_SCREENSHOT_SET_FIELDS = "screenshotDisplayType,appScreenshots"
_SCREENSHOT_FIELDS = "fileName,fileSize,imageAsset,assetToken,assetType,sourceFileChecksum"
_PREVIEW_SET_FIELDS = "previewType,appPreviews"
_PREVIEW_FIELDS = ("fileName,fileSize,previewFrameTimeCode,mimeType,videoUrl,"
                   "sourceFileChecksum")
_BETA_GROUP_FIELDS = ("name,createdDate,isInternalGroup,hasAccessToAllBuilds,publicLinkEnabled,"
                      "publicLinkId,publicLinkLimitEnabled,publicLinkLimit,publicLink,feedbackEnabled,"
                      "app,builds,betaTesters")
_TESTER_FIELDS = "firstName,lastName,email,inviteType,state,apps,betaGroups,builds"
_REVIEW_FIELDS = "rating,title,body,reviewerNickname,createdDate,territory,response"
_REVIEW_RESPONSE_FIELDS = "responseBody,lastModifiedDate,state"
_IAP_FIELDS = ("name,productId,inAppPurchaseType,state,reviewNote,familySharable,contentHosting")
_SUBSCRIPTION_GROUP_FIELDS = "referenceName,subscriptions"
_SUBSCRIPTION_FIELDS = ("name,productId,familySharable,state,subscriptionPeriod,reviewNote,groupLevel")
_ANALYTICS_REQUEST_FIELDS = "accessType,stoppedDueToInactivity"
_ANALYTICS_REPORT_FIELDS = "name,category"
_ANALYTICS_INSTANCE_FIELDS = "granularity,processingDate"
_ANALYTICS_SEGMENT_FIELDS = "checksum,sizeInBytes,url"
_DIAGNOSTIC_FIELDS = "diagnosticType,signature,weight,insight"
_PRE_RELEASE_FIELDS = "version,platform"
_BUILD_BETA_DETAIL_FIELDS = "autoNotifyEnabled,internalBuildState,externalBuildState"
_BETA_REVIEW_FIELDS = "betaReviewState,submittedDate"
_BETA_BUILD_LOCALIZATION_FIELDS = "whatsNew,locale"
_BUILD_ICON_FIELDS = "iconAsset,iconType,masked,name"

_LIVE_VERSION_STATES = ("READY_FOR_SALE", "PREORDER_READY_FOR_SALE")
_REPORT_VERSIONS = {"SALES": "1_0", "SUBSCRIPTION": "1_3"}
_FREQUENCIES = frozenset({"DAILY", "WEEKLY", "MONTHLY", "YEARLY"})
_METRIC_TYPES = frozenset({"DISK", "HANG", "BATTERY", "LAUNCH", "MEMORY", "ANIMATION", "TERMINATION",
                           "STORAGE"})

# Apple documents roles for some feature families, not a per-endpoint promise.
_ROLE_NOTE = ("Apple publishes feature-level role guidance, not a per-endpoint guarantee. Permissions vary "
              "by account, API key role, agreements and resource ownership; reads can still be denied.")
_READ_ROLES = ["Account Holder", "Admin", "App Manager", "Developer", "Marketing"]
_REVIEW_WRITE_ROLES = ["Account Holder", "Admin", "Customer Support"]
_REPORT_ROLES = ["Account Holder", "Admin", "Sales and Reports", "Finance"]
_ENGINEERING_ROLES = ["Account Holder", "Admin", "App Manager", "Developer"]

_CONSOLE = "https://appstoreconnect.apple.com"
_GLOBAL_LIMITATIONS = [
    "Not an atomic account snapshot; data is visible at request time and may be denied or hidden by role.",
    "Answers are bounded by maxPages, item limits and Apple's own API limits; hasMore means data was not read.",
    "Apple API changes, agreements, app state and account permissions can make an endpoint unavailable.",
]


class AscDashboardError(ValueError):
    """A safe, user-reportable App Store Connect dashboard failure."""


def _need(condition: bool, message: str = "Invalid App Store Connect dashboard request") -> None:
    if not condition:
        raise AscDashboardError(message)


def _identifier(value: object, field: str) -> str:
    _need(type(value) is str and _ID.fullmatch(value) is not None, f"Invalid {field}")
    return value


def _optional_identifier(args: Json, field: str) -> str | None:
    value = args.get(field)
    return None if value is None else _identifier(value, field)


def _max_pages(args: Json, default: int = 1) -> int:
    value = args.get("maxPages", default)
    _need(type(value) is int and 1 <= value <= MAX_PAGES, f"maxPages must be an integer from 1 to {MAX_PAGES}")
    return value


def _arguments(value: object) -> Json:
    if value is None:
        return {}
    _need(type(value) is dict, "Arguments must be an object")
    result: Json = {}
    aliases = {
        "app_id": "appId", "version_id": "versionId", "localization_id": "localizationId",
        "build_id": "buildId", "group_id": "groupId", "request_id": "requestId",
        "report_id": "reportId", "instance_id": "instanceId", "review_id": "reviewId",
        "response_id": "responseId", "vendor_number": "vendorNumber", "max_pages": "maxPages",
    }
    for key, item in value.items():
        _need(type(key) is str, "Argument names must be strings")
        canonical = aliases.get(key, key)
        _need(canonical not in result, f"Duplicate argument {canonical}")
        result[canonical] = item
    return result


_ALLOWED_ARGS: dict[str, frozenset[str]] = {
    "apps": frozenset({"maxPages"}),
    "versions": frozenset({"appId", "versionId", "maxPages"}),
    "localizations": frozenset({"versionId", "localizationId", "maxPages"}),
    "appInfos": frozenset({"appId", "maxPages"}),
    "availability": frozenset({"appId", "maxPages"}),
    "pricing": frozenset({"appId", "maxPages"}),
    "screenshots": frozenset({"appId", "versionId", "localizationId", "maxPages"}),
    "previews": frozenset({"appId", "versionId", "localizationId", "maxPages"}),
    "builds": frozenset({"appId", "buildId", "maxPages"}),
    "betaGroups": frozenset({"appId", "groupId", "maxPages"}),
    "testers": frozenset({"appId", "groupId", "maxPages"}),
    "reviews": frozenset({"appId", "reviewId", "maxPages"}),
    "reviewStats": frozenset({"appId", "maxPages"}),
    "review_stats": frozenset({"appId", "maxPages"}),
    "prepareResponse": frozenset({"reviewId", "body"}),
    "prepare_review_response": frozenset({"reviewId", "body"}),
    "submitResponse": frozenset({"reviewId", "responseId", "body", "confirmed"}),
    "submit_review_response": frozenset({"reviewId", "responseId", "body", "confirmed"}),
    "deleteResponse": frozenset({"responseId", "confirmed"}),
    "delete_review_response": frozenset({"responseId", "confirmed"}),
    "purchases": frozenset({"appId", "maxPages"}),
    "subscriptionGroups": frozenset({"appId", "maxPages"}),
    "subscriptions": frozenset({"appId", "groupId", "maxPages"}),
    "sales": frozenset({"vendorNumber", "body", "maxPages"}),
    "analyticsRequests": frozenset({"appId", "requestId", "maxPages"}),
    "analyticsReports": frozenset({"requestId", "maxPages"}),
    "analyticsInstances": frozenset({"reportId", "maxPages"}),
    "analyticsSegments": frozenset({"instanceId", "maxPages"}),
    "metrics": frozenset({"appId", "buildId", "body", "maxPages"}),
    "diagnostics": frozenset({"appId", "buildId", "maxPages"}),
    "capabilities": frozenset({"appId", "maxPages"}),
}


def _check_arguments(operation: str, args: Json) -> None:
    allowed = _ALLOWED_ARGS.get(operation)
    _need(allowed is not None and set(args) <= allowed, "Unsupported argument for this operation")


def _query(**values: object) -> Json:
    result: Json = {}
    for key, value in values.items():
        if value is None:
            continue
        _need(type(key) is str and (_KEY.fullmatch(key) is not None or "[" in key), "Invalid query key")
        if type(value) is bool:
            result[key] = "true" if value else "false"
        elif type(value) in {str, int}:
            result[key] = str(value)
        else:
            raise AscDashboardError("Invalid query value")
    return result


def _safe(value: object, depth: int = 0) -> object:
    """Keep provider data JSON-renderable and bounded before it reaches a UI."""
    if value is None or type(value) in {bool, int, float}:
        return value
    if type(value) is str:
        return value if len(value) <= MAX_STRING_CHARS else value[:MAX_STRING_CHARS]
    if depth >= 6:
        return None
    if type(value) in {list, tuple}:
        return [_safe(item, depth + 1) for item in value[:MAX_COLLECTION_ITEMS]]
    if type(value) is dict:
        result: Json = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_OBJECT_KEYS:
                break
            if type(key) is str and _KEY.fullmatch(key) is not None:
                result[key] = _safe(item, depth + 1)
        return result
    return None


def _resource(value: object) -> tuple[str, str, Json, Json]:
    _need(type(value) is dict, "Apple returned a malformed resource")
    resource_id = value.get("id")
    resource_type = value.get("type")
    _need(type(resource_id) is str and _ID.fullmatch(resource_id) is not None,
          "Apple returned an invalid resource ID")
    _need(type(resource_type) is str and _TYPE.fullmatch(resource_type) is not None,
          "Apple returned an invalid resource type")
    attributes = value.get("attributes", {})
    relationships = value.get("relationships", {})
    _need(type(attributes) is dict and type(relationships) is dict,
          "Apple returned malformed resource fields")
    return resource_id, resource_type, attributes, relationships


def _included_index(values: object) -> dict[tuple[str, str], Json]:
    _need(type(values) is list, "Apple returned malformed included data")
    result: dict[tuple[str, str], Json] = {}
    for value in values[:MAX_INCLUDED]:
        resource_id, resource_type, _, _ = _resource(value)
        result[(resource_type, resource_id)] = value
    return result


def _flatten(value: object, included: dict[tuple[str, str], Json], *,
             seen: frozenset[tuple[str, str]] = frozenset()) -> Json:
    resource_id, resource_type, attributes, relationships = _resource(value)
    item: Json = {"id": resource_id, "type": resource_type}
    for key, attribute in attributes.items():
        if type(key) is str and _KEY.fullmatch(key) is not None and key not in item:
            item[key] = _safe(attribute)
    identity = (resource_type, resource_id)
    if identity in seen or len(seen) >= 2:
        return item
    next_seen = seen | {identity}
    for name, relationship in relationships.items():
        if type(name) is not str or _KEY.fullmatch(name) is None or type(relationship) is not dict:
            continue
        data = relationship.get("data")
        if data is None:
            continue
        if type(data) is dict:
            related_id = data.get("id")
            related_type = data.get("type")
            _need(type(related_id) is str and _ID.fullmatch(related_id) is not None
                  and type(related_type) is str and _TYPE.fullmatch(related_type) is not None,
                  "Apple returned malformed relationship data")
            item[f"{name}Id"] = related_id
            related = included.get((related_type, related_id))
            if related is not None:
                item[name] = _flatten(related, included, seen=next_seen)
        elif type(data) is list:
            ids: list[str] = []
            related_items: list[Json] = []
            for entry in data[:MAX_COLLECTION_ITEMS]:
                _need(type(entry) is dict, "Apple returned malformed relationship data")
                related_id = entry.get("id")
                related_type = entry.get("type")
                _need(type(related_id) is str and _ID.fullmatch(related_id) is not None
                      and type(related_type) is str and _TYPE.fullmatch(related_type) is not None,
                      "Apple returned malformed relationship data")
                ids.append(related_id)
                related = included.get((related_type, related_id))
                if related is not None:
                    related_items.append(_flatten(related, included, seen=next_seen))
            total = None
            meta = relationship.get("meta")
            if type(meta) is dict and type(meta.get("paging")) is dict:
                candidate = meta["paging"].get("total")
                if type(candidate) is int and candidate >= 0:
                    total = candidate
            item[f"{name}Ids"] = ids
            item[f"{name}Count"] = total if total is not None else len(data)
            if related_items:
                item[name] = related_items
    return item


def _page(value: object, max_items: int = MAX_ITEMS) -> tuple[list[Json], bool]:
    _need(type(value) is dict, "Transport returned a malformed page")
    data = value.get("data")
    included_values = value.get("included", [])
    has_more = value.get("hasMore", False)
    _need(type(data) is list and type(has_more) is bool, "Transport returned a malformed page")
    included = _included_index(included_values)
    truncated = len(data) > max_items
    items = [_flatten(row, included) for row in data[:max_items]]
    return items, has_more or truncated


def _response(value: object, max_items: int = MAX_ITEMS) -> tuple[list[Json], bool]:
    if value is None:
        return [], False
    _need(type(value) is dict, "Transport returned malformed Apple data")
    if "data" not in value:
        if "id" in value and "type" in value:
            value = {"data": value, "included": [], "hasMore": False}
        else:
            raise AscDashboardError("Transport returned malformed Apple data")
    data = value["data"]
    included = value.get("included", [])
    has_more = value.get("hasMore", False)
    if data is None:
        _need(type(included) is list and type(has_more) is bool, "Transport returned malformed Apple data")
        return [], has_more
    if type(data) is dict:
        page = {"data": [data], "included": included, "hasMore": has_more}
    elif type(data) is list:
        page = {"data": data, "included": included, "hasMore": has_more}
    else:
        raise AscDashboardError("Transport returned malformed Apple data")
    return _page(page, max_items)


def _icon_url(value: object) -> str | None:
    if type(value) is not dict:
        return None
    template = value.get("templateUrl")
    if type(template) is not str or not template.startswith("https://"):
        return None
    if not all(marker in template for marker in ("{w}", "{h}", "{f}")):
        return template if len(template) <= 4096 else None
    return template.replace("{w}", "128").replace("{h}", "128").replace("{f}", "png")


def _response_body(value: object) -> str:
    if type(value) is dict:
        for key in ("responseBody", "body", "text"):
            if key in value:
                value = value[key]
                break
        else:
            raise AscDashboardError("A review response body is required")
    _need(type(value) is str, "A review response body is required")
    text = value.strip()
    _need(1 <= len(text) <= MAX_REVIEW_RESPONSE_CHARS, "A review response body is required")
    _need(not any(ord(character) < 32 and character not in "\n\r\t" for character in text),
          "A review response body contains unsupported control characters")
    try:
        text.encode("utf-8")
    except UnicodeError:
        raise AscDashboardError("A review response body contains invalid Unicode") from None
    return text


def _review_response_payload(review_id: str, body: str) -> Json:
    return {"data": {"type": "customerReviewResponses",
                     "attributes": {"responseBody": body},
                     "relationships": {"review": {"data": {"type": "customerReviews",
                                                           "id": review_id}}}}}


_REVIEW_SUMMARY_FIELDS = ("rating", "title", "body", "reviewerNickname", "createdDate", "territory")


def _review_response_fields(value: Json) -> tuple[str | None, bool, str | None, str | None]:
    """Read the included response without mutating the caller's review record."""
    response = value.get("response")
    response_id = value.get("responseId") or (response.get("id") if type(response) is dict else None)
    if type(response_id) is not str:
        response_id = None
    body = response.get("responseBody") if type(response) is dict else None
    state = response.get("state") if type(response) is dict else None
    return (response_id, response_id is not None,
            body if type(body) is str else None, state if type(state) is str else None)


def _review_summary(value: Json, review_id: str) -> ReviewSummary:
    """Build a fresh, bounded review view; the source record is never changed."""
    response_id, has_response, response_body, response_state = _review_response_fields(value)
    summary: Json = {"id": review_id, "hasResponse": has_response,
                     "responseId": response_id, "responseBody": response_body,
                     "responseState": response_state}
    resource_type = value.get("type")
    if type(resource_type) is str:
        summary["type"] = resource_type
    for key in _REVIEW_SUMMARY_FIELDS:
        if key in value:
            summary[key] = _safe(value[key])
    return cast(ReviewSummary, _safe(summary))


def _date_key(value: object) -> str:
    return value if type(value) is str else ""


def _latest_build(builds: list[Json]) -> Json | None:
    if not builds:
        return None
    return max(builds, key=lambda value: _date_key(value.get("uploadedDate")))


def _live_version(versions: list[Json]) -> Json | None:
    if not versions:
        return None
    live = [value for value in versions
            if value.get("appVersionState") == "READY_FOR_DISTRIBUTION"
            or value.get("appStoreState") in _LIVE_VERSION_STATES]
    return max(live, key=lambda value: _date_key(value.get("createdDate")), default=None)


def _territory_code(value: Json) -> str | None:
    code = value.get("territoryId")
    if type(code) is not str and type(value.get("territory")) is dict:
        code = value["territory"].get("id")
    return code if type(code) is str and code else None


class AscDashboard(AscTransport):
    """Flattened, bounded App Store Connect resources for the desktop dashboard.

    All methods are synchronous because the inherited transport is synchronous.
    The review-response writes return only after the transport completes; the
    transport, not this class, is responsible for HTTP status verification.
    The result is always the flat ``items/hasMore`` object; this class adds no
    second envelope or compatibility view.
    """

    @overload
    def dispatch(self, operation: Literal["apps"], args: object = None) -> DashboardPage[AppItem]: ...

    @overload
    def dispatch(self, operation: Literal["versions"], args: object = None) -> DashboardPage[VersionItem]: ...

    @overload
    def dispatch(self, operation: Literal["builds"], args: object = None) -> DashboardPage[BuildItem]: ...

    @overload
    def dispatch(self, operation: Literal["testers"], args: object = None) -> DashboardPage[TesterItem]: ...

    @overload
    def dispatch(self, operation: Literal["reviews"], args: object = None) -> DashboardPage[ReviewItem]: ...

    @overload
    def dispatch(self, operation: Literal["reviewStats", "review_stats"],
                 args: object = None) -> DashboardPage[ReviewStatsItem]: ...

    @overload
    def dispatch(self, operation: Literal["prepareResponse", "prepare_review_response"],
                 args: object = None) -> DashboardPage[ReviewResponsePreviewItem]: ...

    @overload
    def dispatch(self, operation: Literal["submitResponse", "submit_review_response"],
                 args: object = None) -> DashboardPage[ReviewResponseItem]: ...

    @overload
    def dispatch(self, operation: Literal["deleteResponse", "delete_review_response"],
                 args: object = None) -> DashboardPage[DeleteResponseItem]: ...

    @overload
    def dispatch(self, operation: Literal["capabilities"],
                 args: object = None) -> DashboardPage[CapabilityItem]: ...

    @overload
    def dispatch(self, operation: Literal["sales"], args: object = None) -> DashboardPage[SalesItem]: ...

    @overload
    def dispatch(self, operation: Literal["metrics"], args: object = None) -> DashboardPage[MetricItem]: ...

    @overload
    def dispatch(self, operation: str, args: object = None) -> DashboardPage[ResourceItem]: ...

    def dispatch(self, operation: str, args: object = None) -> DashboardPage[Any]:
        _need(type(operation) is str, "Operation must be a string")
        handler: Callable[[Json], tuple[list[Json], bool]] | None = _OPERATIONS.get(operation)
        if handler is None:
            handler = _ALIAS_OPERATIONS.get(operation)
        _need(handler is not None, "Unsupported App Store Connect dashboard operation")
        values = _arguments(args)
        _check_arguments(operation, values)
        items, has_more = handler(self, values)
        _need(type(items) is list and type(has_more) is bool,
              "Dashboard operation returned malformed data")
        return {"items": items, "hasMore": has_more}

    # -- transport helpers -------------------------------------------------

    def _pages(self, path: str, params: Json, max_pages: int, *,
               max_items: int = MAX_ITEMS) -> tuple[list[Json], bool]:
        value = self.pages(path, params, max_pages=max_pages)
        return _page(value, max_items)

    def _request(self, method: str, path: str, params: Json | None = None, body: object = None, *,
                 raw: bool = False) -> object:
        return self.request(method, path, params=params, body=body, raw=raw)

    # -- apps and versions -------------------------------------------------

    def _portfolio_pages(self, max_pages: int) -> tuple[list[Json], bool, str]:
        """Read one bounded portfolio page set, degrading to app-only summaries.

        A key that cannot read builds or versions still gets the apps it can
        see. The first request carries appStoreIcon/builds/appStoreVersions so
        normal accounts need one request per page, not two requests per app.
        """
        summary_fields = _APP_FIELDS.split(",appStoreIcon", 1)[0]
        attempts = (
            ("full", {
                "fields[buildIcons]": _BUILD_ICON_FIELDS,
                "fields[builds]": _BUILD_FIELDS,
                "fields[appStoreVersions]": _VERSION_FIELDS,
                "include": "appStoreIcon,builds,appStoreVersions",
                "limit[builds]": 1,
                "limit[appStoreVersions]": 5,
            }),
            ("icon", {"fields[buildIcons]": _BUILD_ICON_FIELDS, "include": "appStoreIcon"}),
            ("summary", {}),
        )
        last_error: AscTransportError | None = None
        for detail, extra in attempts:
            try:
                apps, has_more = self._pages("/v1/apps", _query(
                    limit=200, sort="name", **{"fields[apps]": (summary_fields + "," + extra["include"]
                          if "include" in extra else summary_fields)}, **extra), max_pages)
                return apps, has_more, detail
            except AscTransportError as error:
                # A rejected include must not hide apps this key can still
                # read. Preserve network, rate-limit and authentication errors.
                if error.status != 403:
                    raise
                last_error = error
        if last_error is not None:
            raise last_error
        raise AscDashboardError("The app portfolio could not be read")

    def _op_apps(self, args: Json) -> tuple[list[Json], bool]:
        apps, has_more, detail = self._portfolio_pages(_max_pages(args))
        for app in apps:
            builds = [value for value in (app.get("builds") or []) if type(value) is dict]
            versions = [value for value in (app.get("appStoreVersions") or []) if type(value) is dict]
            latest_build = _latest_build(builds)
            live_version = _live_version(versions)
            if latest_build is not None:
                self._build_items([latest_build])
            app["latestBuild"] = latest_build
            app["latestBuildId"] = latest_build.get("id") if latest_build else None
            app["latestBuildVersion"] = latest_build.get("version") if latest_build else None
            app["latestBuildState"] = latest_build.get("processingState") if latest_build else None
            app["liveVersion"] = live_version
            app["liveVersionId"] = live_version.get("id") if live_version else None
            app["liveVersionString"] = live_version.get("versionString") if live_version else None
            app["liveVersionState"] = (live_version.get("appVersionState") or live_version.get("appStoreState")
                                       if live_version else None)
            app["status"] = app["liveVersionState"] or app["latestBuildState"] or "NOT_VISIBLE"
            app["versionString"] = app["liveVersionString"]
            app["appStoreState"] = app["liveVersionState"]
            app["platform"] = live_version.get("platform") if live_version else None
            icon_resource = app.get("appStoreIcon")
            icon = (_icon_url(icon_resource.get("iconAsset")) if type(icon_resource) is dict else None)
            if icon is None and latest_build is not None:
                icon = _icon_url(latest_build.get("iconAssetToken"))
            app["iconUrl"] = icon
            app["icon"] = icon
            app["portfolioDetail"] = detail
        return apps, has_more

    def _op_versions(self, args: Json) -> tuple[list[Json], bool]:
        version_id = _optional_identifier(args, "versionId")
        if version_id is not None:
            value = self._request("GET", f"/v1/appStoreVersions/{version_id}", _query(
                **{"fields[appStoreVersions]": _VERSION_FIELDS,
                   "fields[builds]": _BUILD_FIELDS,
                   "fields[appStoreVersionLocalizations]": _LOCALIZATION_FIELDS,
                   "include": "build,appStoreVersionLocalizations"}))
            return _response(value)
        app_id = _identifier(args.get("appId"), "appId")
        return self._pages(f"/v1/apps/{app_id}/appStoreVersions", _query(
            limit=200, **{"fields[appStoreVersions]": _VERSION_FIELDS,
                          "fields[builds]": _BUILD_FIELDS,
                          "fields[appStoreVersionLocalizations]": _LOCALIZATION_FIELDS,
                          "include": "build,appStoreVersionLocalizations"}), _max_pages(args))

    def _localization_path(self, args: Json) -> tuple[str, Json, int, bool]:
        localization_id = _optional_identifier(args, "localizationId")
        if localization_id is not None:
            return f"/v1/appStoreVersionLocalizations/{localization_id}", {}, 1, True
        version_id = _identifier(args.get("versionId"), "versionId")
        return (f"/v1/appStoreVersions/{version_id}/appStoreVersionLocalizations",
                _query(limit=200, **{"fields[appStoreVersionLocalizations]": _LOCALIZATION_FIELDS}),
                _max_pages(args), False)

    def _op_localizations(self, args: Json) -> tuple[list[Json], bool]:
        path, params, max_pages, single = self._localization_path(args)
        if single:
            value = self._request("GET", path, _query(
                **{"fields[appStoreVersionLocalizations]": _LOCALIZATION_FIELDS,
                   "fields[appScreenshotSets]": _SCREENSHOT_SET_FIELDS,
                   "fields[appPreviewSets]": _PREVIEW_SET_FIELDS,
                   "include": "appScreenshotSets,appPreviewSets"}))
            return _response(value)
        return self._pages(path, params, max_pages)

    def _op_app_infos(self, args: Json) -> tuple[list[Json], bool]:
        app_id = _identifier(args.get("appId"), "appId")
        return self._pages(f"/v1/apps/{app_id}/appInfos", _query(
            limit=200, **{"fields[appInfos]": _APP_INFO_FIELDS,
                          "fields[appInfoLocalizations]": _APP_INFO_LOCALIZATION_FIELDS,
                          "include": "appInfoLocalizations,primaryCategory,primarySubcategoryOne,"
                                     "primarySubcategoryTwo,secondaryCategory,secondarySubcategoryOne,"
                                     "secondarySubcategoryTwo"}), _max_pages(args))

    # -- availability, pricing and media ----------------------------------

    def _op_availability(self, args: Json) -> tuple[list[Json], bool]:
        app_id = _identifier(args.get("appId"), "appId")
        value = self._request("GET", f"/v1/apps/{app_id}/appAvailabilityV2", _query(
            **{"fields[appAvailabilities]": "availableInNewTerritories"}))
        items, has_more = _response(value)
        for item in items:
            territories, more = self._pages(
                f"/v2/appAvailabilities/{item['id']}/territoryAvailabilities",
                _query(limit=200, **{
                    "fields[territoryAvailabilities]": _TERRITORY_AVAILABILITY_FIELDS,
                    "fields[territories]": "currency",
                    "include": "territory",
                }), _max_pages(args))
            has_more = has_more or more
            available: list[str] = []
            for territory in territories:
                code = _territory_code(territory)
                if code is None:
                    continue
                territory["territoryCode"] = code
                if territory.get("available") is True and code not in available:
                    available.append(code)
            item["territoryAvailabilities"] = territories
            item["territoryCount"] = len(territories)
            item["availableTerritories"] = available
            item["territories"] = ",".join(available)
        return items, has_more

    def _op_pricing(self, args: Json) -> tuple[list[Json], bool]:
        app_id = _identifier(args.get("appId"), "appId")
        value = self._request("GET", f"/v1/apps/{app_id}/appPriceSchedule", _query(
            **{"fields[appPriceSchedules]": "app,baseTerritory,manualPrices,automaticPrices",
               "fields[appPrices]": _APP_PRICE_FIELDS,
               "fields[territories]": "currency",
               "include": "baseTerritory,manualPrices,automaticPrices",
               "limit[manualPrices]": 50, "limit[automaticPrices]": 50}))
        items, has_more = _response(value)
        for item in items:
            manual = [value for value in (item.get("manualPrices") or []) if type(value) is dict]
            automatic = [value for value in (item.get("automaticPrices") or []) if type(value) is dict]
            prices = manual + automatic
            item["prices"] = prices
            item["priceCount"] = len(prices)
            base = item.get("baseTerritory")
            base_id = item.get("baseTerritoryId") or (
                base.get("id") if type(base) is dict else None)
            item["baseTerritoryId"] = base_id
            item["baseTerritoryCode"] = base_id
            item["baseTerritoryCurrency"] = base.get("currency") if type(base) is dict else None
            price_points: list[str] = []
            customer_price = None
            for price in prices:
                price_point_id = price.get("appPricePointId")
                if type(price_point_id) is str and price_point_id not in price_points:
                    price_points.append(price_point_id)
                point = price.get("appPricePoint")
                if customer_price is None and type(point) is dict:
                    customer_price = point.get("customerPrice")
            item["pricePointIds"] = price_points
            # App price amounts live on appPricePoint, not on appPrices. This
            # summary exposes the documented linkage; amounts are reported only
            # when Apple already included the linked point in this response.
            item["customerPrice"] = customer_price
        return items, has_more

    def _localization_ids(self, args: Json) -> tuple[list[str], bool]:
        """Resolve one fixed localization list from localization, version or app."""
        localization_id = _optional_identifier(args, "localizationId")
        if localization_id is not None:
            return [localization_id], False
        max_pages = _max_pages(args)
        version_id = _optional_identifier(args, "versionId")
        if version_id is not None:
            path = f"/v1/appStoreVersions/{version_id}/appStoreVersionLocalizations"
            params = _query(limit=20, **{"fields[appStoreVersionLocalizations]": _LOCALIZATION_FIELDS})
            items, has_more = self._pages(path, params, max_pages, max_items=20)
            return [item["id"] for item in items], has_more or len(items) > 20
        app_id = _identifier(args.get("appId"), "appId")
        versions, has_more = self._pages(f"/v1/apps/{app_id}/appStoreVersions", _query(
            limit=20,
            **{"fields[appStoreVersions]": _VERSION_FIELDS,
               "fields[appStoreVersionLocalizations]": _LOCALIZATION_FIELDS,
               "include": "appStoreVersionLocalizations"}), 1, max_items=20)
        ids: list[str] = []
        for version in versions:
            related = version.get("appStoreVersionLocalizations") or []
            if related:
                for localization in related[:20]:
                    if type(localization) is dict and type(localization.get("id")) is str:
                        ids.append(_identifier(localization["id"], "localizationId"))
            elif len(ids) < 20:
                path = f"/v1/appStoreVersions/{version['id']}/appStoreVersionLocalizations"
                items, more = self._pages(path, _query(
                    limit=20, **{"fields[appStoreVersionLocalizations]": _LOCALIZATION_FIELDS}),
                    1, max_items=20)
                ids.extend(item["id"] for item in items)
                has_more = has_more or more
            if len(ids) >= 20:
                has_more = True
                break
        unique: list[str] = []
        for localization_id in ids:
            if localization_id not in unique:
                unique.append(localization_id)
        return unique[:20], has_more or len(unique) > 20

    def _media(self, args: Json, *, path_suffix: str, fields: str, set_fields: str,
               relationship: str, alias: str) -> tuple[list[Json], bool]:
        localization_ids, has_more = self._localization_ids(args)
        items: list[Json] = []
        count_key = "screenshotCount" if alias == "screenshots" else "previewCount"
        for localization_id in localization_ids:
            page_items, more = self._pages(
                f"/v1/appStoreVersionLocalizations/{localization_id}/{path_suffix}",
                _query(limit=200, **{f"fields[{path_suffix}]": set_fields,
                                     f"fields[{relationship}]": fields,
                                     "include": relationship, f"limit[{relationship}]": 50}),
                1)
            has_more = has_more or more
            for item in page_items:
                item["localizationId"] = localization_id
                values = item.get(relationship) or []
                item[alias] = values
                item[f"{alias}Count"] = len(values)
                item[count_key] = len(values)
                item["deviceType"] = item.get("screenshotDisplayType") or item.get("previewType")
                if values:
                    first = values[0]
                    item["assetToken"] = first.get("assetToken")
                    item["fileUrl"] = first.get("imageAsset", {}).get("templateUrl") if (
                        type(first.get("imageAsset")) is dict) else first.get("videoUrl")
                    item["imageUrl"] = item["fileUrl"]
                items.append(item)
                if len(items) >= MAX_ITEMS:
                    return items, True
        return items, has_more

    def _op_screenshots(self, args: Json) -> tuple[list[Json], bool]:
        return self._media(args, path_suffix="appScreenshotSets", fields=_SCREENSHOT_FIELDS,
                           set_fields=_SCREENSHOT_SET_FIELDS, relationship="appScreenshots",
                           alias="screenshots")

    def _op_previews(self, args: Json) -> tuple[list[Json], bool]:
        return self._media(args, path_suffix="appPreviewSets", fields=_PREVIEW_FIELDS,
                           set_fields=_PREVIEW_SET_FIELDS, relationship="appPreviews",
                           alias="previews")

    # -- builds and testers ------------------------------------------------

    def _build_warnings(self, item: Json) -> list[Json]:
        warnings: list[Json] = []
        raw = item.get("warnings")
        if type(raw) is list:
            for value in raw[:50]:
                warnings.append({"code": "provider", "message": _safe(value)})
        elif type(item.get("warning")) is str:
            warnings.append({"code": "provider", "message": item["warning"]})
        state = item.get("processingState")
        if type(state) is str and state not in {"VALID", "PROCESSING"}:
            warnings.append({"code": "processingState", "message": state})
        if item.get("expired") is True:
            warnings.append({"code": "expired", "message": "Build has expired"})
        detail = item.get("buildBetaDetail")
        if type(detail) is dict and detail.get("internalBuildState") == "MISSING_EXPORT_COMPLIANCE":
            warnings.append({"code": "missingExportCompliance",
                             "message": "Beta review is waiting for export compliance"})
        return warnings

    def _build_items(self, items: list[Json]) -> None:
        for item in items:
            item["betaDetail"] = item.get("buildBetaDetail")
            item["review"] = item.get("betaAppReviewSubmission")
            item["notes"] = item.get("betaBuildLocalizations") or []
            item["warnings"] = self._build_warnings(item)
            item["iconUrl"] = _icon_url(item.get("iconAssetToken"))
            pre_release = item.get("preReleaseVersion")
            item["preReleaseVersionId"] = item.get("preReleaseVersionId") or (
                pre_release.get("id") if type(pre_release) is dict else None)
            item["preReleaseVersionString"] = pre_release.get("version") if type(pre_release) is dict else None
            notes = item["notes"]
            if notes:
                item["whatsNew"] = notes[0].get("whatsNew")
                item["notesLocales"] = [value.get("locale") for value in notes if type(value) is dict]

    def _op_builds(self, args: Json) -> tuple[list[Json], bool]:
        build_id = _optional_identifier(args, "buildId")
        params = _query(
            **{"fields[builds]": _BUILD_FIELDS,
               "fields[preReleaseVersions]": _PRE_RELEASE_FIELDS,
               "fields[buildBetaDetails]": _BUILD_BETA_DETAIL_FIELDS,
               "fields[betaAppReviewSubmissions]": _BETA_REVIEW_FIELDS,
               "fields[betaBuildLocalizations]": _BETA_BUILD_LOCALIZATION_FIELDS,
               "fields[buildIcons]": _BUILD_ICON_FIELDS,
               "fields[buildBundles]": "bundleId,bundleType,fileName,minimumOsVersion",
               "fields[buildUploads]": "cfBundleShortVersionString,cfBundleVersion,createdDate,state,platform",
               "include": "preReleaseVersion,buildBetaDetail,betaAppReviewSubmission,betaBuildLocalizations,"
                          "icons,buildBundles,buildUpload"})
        if build_id is not None:
            items, has_more = _response(self._request("GET", f"/v1/builds/{build_id}", params))
        else:
            app_id = _identifier(args.get("appId"), "appId")
            items, has_more = self._pages("/v1/builds", _query(
                **{"filter[app]": app_id, "sort": "-uploadedDate", "limit": 200, **params}),
                _max_pages(args))
        self._build_items(items)
        return items, has_more

    def _op_beta_groups(self, args: Json) -> tuple[list[Json], bool]:
        group_id = _optional_identifier(args, "groupId")
        if group_id is not None:
            params = _query(
                **{"fields[betaGroups]": _BETA_GROUP_FIELDS,
                   "fields[betaTesters]": _TESTER_FIELDS,
                   "fields[builds]": _BUILD_FIELDS,
                   "include": "betaTesters,builds",
                   "limit[betaTesters]": 50, "limit[builds]": 50})
            items, has_more = _response(self._request(
                "GET", f"/v1/betaGroups/{group_id}", params))
        else:
            app_id = _identifier(args.get("appId"), "appId")
            items, has_more = self._pages(f"/v1/apps/{app_id}/betaGroups", _query(
                limit=200, **{"fields[betaGroups]": _BETA_GROUP_FIELDS}), _max_pages(args))
        for item in items:
            testers = item.get("betaTesters")
            builds = item.get("builds")
            item["testerCount"] = (item.get("betaTestersCount")
                                   if type(item.get("betaTestersCount")) is int
                                   else len(testers) if type(testers) is list else 0)
            item["buildCount"] = (item.get("buildsCount")
                                  if type(item.get("buildsCount")) is int
                                  else len(builds) if type(builds) is list else 0)
        return items, has_more

    def _op_testers(self, args: Json) -> tuple[list[Json], bool]:
        app_id = _optional_identifier(args, "appId")
        group_id = _optional_identifier(args, "groupId")
        _need(app_id is not None or group_id is not None, "appId or groupId is required")
        if group_id is not None:
            # The relationship endpoint is the only documented way to list the
            # testers in one group without filtering the account-wide list.
            items, has_more = self._pages(
                f"/v1/betaGroups/{group_id}/betaTesters",
                _query(limit=200, **{"fields[betaTesters]": _TESTER_FIELDS}),
                _max_pages(args))
        else:
            items, has_more = self._pages("/v1/betaTesters", _query(
                limit=200, **{"filter[apps]": app_id, "fields[betaTesters]": _TESTER_FIELDS,
                              "fields[apps]": _APP_FIELDS, "fields[betaGroups]": _BETA_GROUP_FIELDS,
                              "fields[builds]": _BUILD_FIELDS,
                              "include": "apps,betaGroups,builds",
                              "limit[apps]": 50, "limit[betaGroups]": 50, "limit[builds]": 50}),
                _max_pages(args))
        for item in items:
            apps = [value for value in (item.get("apps") or []) if type(value) is dict]
            builds = [value for value in (item.get("builds") or []) if type(value) is dict]
            group_ids = item.get("betaGroupsIds")
            if type(group_ids) is not list:
                group_ids = [group_id] if group_id is not None else []
            item["displayName"] = " ".join(part for part in (item.get("firstName"), item.get("lastName"))
                                           if type(part) is str and part).strip() or item.get("email")
            item["groupIds"] = group_ids
            item["appIds"] = item.get("appsIds", [])
            item["groupCount"] = (item.get("betaGroupsCount")
                                  if type(item.get("betaGroupsCount")) is int else len(group_ids))
            item["appCount"] = (item.get("appsCount")
                                if type(item.get("appsCount")) is int else len(apps))
            item["buildCount"] = (item.get("buildsCount")
                                  if type(item.get("buildsCount")) is int else len(builds))
            item["summary"] = {"state": item.get("state"), "inviteType": item.get("inviteType"),
                               "groups": item["groupCount"], "apps": item["appCount"],
                               "builds": item["buildCount"]}
        return items, has_more

    # -- reviews -----------------------------------------------------------

    def _review_params(self) -> Json:
        return _query(
            sort="-createdDate", limit=200,
            **{"fields[customerReviews]": _REVIEW_FIELDS,
               "fields[customerReviewResponses]": _REVIEW_RESPONSE_FIELDS,
               "include": "response"})

    def _review_items(self, args: Json) -> tuple[list[Json], bool]:
        review_id = _optional_identifier(args, "reviewId")
        if review_id is not None:
            items, has_more = _response(self._request(
                "GET", f"/v1/customerReviews/{review_id}", _query(
                    **{"fields[customerReviews]": _REVIEW_FIELDS,
                       "fields[customerReviewResponses]": _REVIEW_RESPONSE_FIELDS,
                       "include": "response"})))
        else:
            app_id = _identifier(args.get("appId"), "appId")
            items, has_more = self._pages(f"/v1/apps/{app_id}/customerReviews",
                                         self._review_params(), _max_pages(args))
        self._review_enrich(items)
        return items, has_more

    def _review_enrich(self, items: list[Json]) -> None:
        for item in items:
            response_id, has_response, response_body, response_state = _review_response_fields(item)
            item["responseId"] = response_id
            item["hasResponse"] = has_response
            item["responseBody"] = response_body
            item["responseState"] = response_state

    def _op_reviews(self, args: Json) -> tuple[list[Json], bool]:
        return self._review_items(args)

    def review_stats(self, app_id: str, *, max_pages: int = 1) -> ReviewStats:
        """Aggregate the bounded review page; this is not an all-time store statistic."""
        app_id = _identifier(app_id, "appId")
        _need(type(max_pages) is int and 1 <= max_pages <= MAX_PAGES,
              f"maxPages must be an integer from 1 to {MAX_PAGES}")
        items, has_more = self._pages(f"/v1/apps/{app_id}/customerReviews",
                                     self._review_params(), max_pages)
        self._review_enrich(items)
        by_rating = {str(value): 0 for value in range(1, 6)}
        by_territory: dict[str, int] = {}
        by_territory_rating: dict[str, dict[str, int]] = {}
        response_states: dict[str, int] = {}
        responded = 0
        ratings: list[int] = []
        for item in items:
            rating = item.get("rating")
            valid_rating = type(rating) is int and 1 <= rating <= 5
            if valid_rating:
                by_rating[str(rating)] += 1
                ratings.append(rating)
            territory = item.get("territory")
            if type(territory) is str and territory:
                by_territory[territory] = by_territory.get(territory, 0) + 1
                if valid_rating:
                    bucket = by_territory_rating.setdefault(territory, {})
                    bucket[str(rating)] = bucket.get(str(rating), 0) + 1
            state = item.get("responseState")
            if item.get("hasResponse"):
                responded += 1
                if type(state) is str:
                    response_states[state] = response_states.get(state, 0) + 1
        return {"total": len(items), "averageRating": (round(sum(ratings) / len(ratings), 2)
                                                       if ratings else None),
                "byRating": by_rating, "byTerritory": by_territory,
                "byTerritoryRating": by_territory_rating, "territoryCount": len(by_territory),
                "responded": responded, "unanswered": len(items) - responded,
                "responseStates": response_states, "hasMore": has_more}

    def _op_review_stats(self, args: Json) -> tuple[list[Json], bool]:
        app_id = _identifier(args.get("appId"), "appId")
        stats = self.review_stats(app_id, max_pages=_max_pages(args))
        return [{"id": app_id, "appId": app_id, **stats}], stats["hasMore"]

    @overload
    def prepare_review_response(self, review_id: str, body: object) -> ReviewResponsePreview: ...

    @overload
    def prepare_review_response(self, review_id: ReviewItem,
                                body: object) -> ReviewResponsePreview: ...

    def prepare_review_response(
            self, review_id: str | ReviewItem | Json, body: object) -> ReviewResponsePreview:
        """Build the exact Apple request and a bounded review summary without HTTP.

        ``review_id`` is either a validated identifier or a review record already
        returned by :meth:`dispatch`. A record binds its ``id`` and contributes
        only the bounded summary fields; it is never mutated or re-fetched.
        """
        if type(review_id) is str:
            bound_id = _identifier(review_id, "reviewId")
            summary = cast(ReviewSummary, {"id": bound_id})
        elif type(review_id) is dict:
            bound_id = _identifier(review_id.get("id") or review_id.get("reviewId"), "reviewId")
            summary = _review_summary(review_id, bound_id)
        else:
            raise AscDashboardError("Invalid reviewId")
        text = _response_body(body)
        return cast(ReviewResponsePreview, {
            "reviewId": bound_id, "method": "POST", "path": "/v1/customerReviewResponses",
            "body": _review_response_payload(bound_id, text), "preview": True,
            "requiresConfirmation": True, "review": summary,
        })

    def submit_review_response(self, review_id: str, body: object, *, confirmed: bool = False) -> Json:
        """Publish or replace one response. ``confirmed`` must be the literal True."""
        _need(confirmed is True, "Review response submission requires confirmed=True")
        preview = self.prepare_review_response(review_id, body)
        items, _ = _response(self._request("POST", preview["path"], body=preview["body"]))
        _need(len(items) == 1, "App Store Connect did not return one review response")
        item = items[0]
        item["reviewId"] = item.get("reviewId") or preview["reviewId"]
        item["submitted"] = True
        return item

    def delete_review_response(self, response_id: str, *, confirmed: bool = False) -> bool:
        """Delete one response. Returns literal True only after the transport returns."""
        _need(confirmed is True, "Review response deletion requires confirmed=True")
        response_id = _identifier(response_id, "responseId")
        self._request("DELETE", f"/v1/customerReviewResponses/{response_id}")
        return True

    def _op_prepare_response(self, args: Json) -> tuple[list[Json], bool]:
        preview = self.prepare_review_response(
            _identifier(args.get("reviewId"), "reviewId"), args.get("body"))
        return [{"id": preview["reviewId"], "reviewId": preview["reviewId"],
                 "method": preview["method"], "path": preview["path"], "body": preview["body"],
                 "preview": True, "requiresConfirmation": True, "review": preview["review"]}], False

    def _op_submit_response(self, args: Json) -> tuple[list[Json], bool]:
        item = self.submit_review_response(
            _identifier(args.get("reviewId"), "reviewId"), args.get("body"),
            confirmed=args.get("confirmed", False))
        return [item], False

    def _op_delete_response(self, args: Json) -> tuple[list[Json], bool]:
        response_id = _identifier(args.get("responseId"), "responseId")
        result = self.delete_review_response(response_id, confirmed=args.get("confirmed", False))
        _need(result is True, "Review response deletion was not confirmed")
        return [{"id": response_id, "responseId": response_id, "deleted": True}], False

    # -- purchases and subscriptions --------------------------------------

    def _op_purchases(self, args: Json) -> tuple[list[Json], bool]:
        app_id = _identifier(args.get("appId"), "appId")
        return self._pages(f"/v1/apps/{app_id}/inAppPurchasesV2", _query(
            limit=200, **{"fields[inAppPurchases]": _IAP_FIELDS}), _max_pages(args))

    def _subscription_groups(self, args: Json) -> tuple[list[Json], bool]:
        app_id = _identifier(args.get("appId"), "appId")
        items, has_more = self._pages(f"/v1/apps/{app_id}/subscriptionGroups", _query(
            limit=200, **{"fields[subscriptionGroups]": _SUBSCRIPTION_GROUP_FIELDS,
                          "fields[subscriptions]": _SUBSCRIPTION_FIELDS,
                          "include": "subscriptions", "limit[subscriptions]": 50}),
            _max_pages(args))
        for item in items:
            subscriptions = item.get("subscriptions") or []
            item["subscriptionCount"] = item.get("subscriptionsCount", len(subscriptions))
        return items, has_more

    def _op_subscription_groups(self, args: Json) -> tuple[list[Json], bool]:
        return self._subscription_groups(args)

    def _op_subscriptions(self, args: Json) -> tuple[list[Json], bool]:
        group_id = _optional_identifier(args, "groupId")
        if group_id is not None:
            return self._pages(f"/v1/subscriptionGroups/{group_id}/subscriptions", _query(
                limit=200, **{"fields[subscriptions]": _SUBSCRIPTION_FIELDS}), _max_pages(args))
        app_id = _identifier(args.get("appId"), "appId")
        groups, has_more = self._subscription_groups({**args, "appId": app_id})
        items: list[Json] = []
        for group in groups[:MAX_ITEMS]:
            for subscription in group.get("subscriptions") or []:
                subscription = dict(subscription)
                subscription["groupId"] = group["id"]
                subscription["groupName"] = group.get("referenceName")
                items.append(subscription)
                if len(items) >= MAX_ITEMS:
                    return items, True
        return items, has_more

    # -- sales -------------------------------------------------------------

    def _sales_params(self, args: Json) -> tuple[str, Json]:
        vendor = args.get("vendorNumber")
        _need(type(vendor) is str and _VENDOR.fullmatch(vendor) is not None, "vendorNumber is required")
        body = args.get("body")
        if body is None:
            body = {}
        _need(type(body) is dict, "Sales options must be an object")
        names = {
            "reportType": "reportType", "report_type": "reportType", "filter[reportType]": "reportType",
            "reportSubType": "reportSubType", "report_sub_type": "reportSubType",
            "filter[reportSubType]": "reportSubType",
            "frequency": "frequency", "filter[frequency]": "frequency",
            "reportDate": "reportDate", "report_date": "reportDate", "filter[reportDate]": "reportDate",
            "version": "version", "reportVersion": "version", "report_version": "version",
            "filter[version]": "version",
        }
        options: dict[str, object] = {}
        for key, value in body.items():
            _need(type(key) is str and key in names, "Unsupported sales option")
            name = names[key]
            _need(name not in options, f"Duplicate sales option {name}")
            options[name] = value
        report_type = options.get("reportType", "SALES")
        report_subtype = options.get("reportSubType", "SUMMARY")
        frequency = options.get("frequency", "DAILY")
        report_date = options.get("reportDate")
        version = options.get("version")
        _need(type(report_type) is str and report_type in _REPORT_VERSIONS, "Unsupported sales report type")
        _need(report_subtype == "SUMMARY", "Unsupported sales report subtype")
        _need(type(frequency) is str and frequency in _FREQUENCIES
              and (report_type == "SALES" or frequency == "DAILY"), "Unsupported sales frequency")
        _need(version is None or version == _REPORT_VERSIONS[report_type], "Unsupported sales report version")
        version = _REPORT_VERSIONS[report_type]
        if report_date is None:
            report_date = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
        _need(type(report_date) is str and _DATE.fullmatch(report_date) is not None, "Invalid sales report date")
        params = {
            "filter[vendorNumber]": vendor, "filter[reportType]": report_type,
            "filter[reportSubType]": report_subtype, "filter[frequency]": frequency,
            "filter[reportDate]": report_date,
        }
        params["filter[version]"] = version
        return str(report_type), _query(**params)

    def _op_sales(self, args: Json) -> tuple[list[Json], bool]:
        report_type, params = self._sales_params(args)
        raw = self._request("GET", "/v1/salesReports", params, raw=True)
        _need(type(raw) is bytes and 0 < len(raw) <= MAX_SALES_COMPRESSED_BYTES,
              "Sales report response was empty or too large")
        _need(raw[:2] == b"\x1f\x8b", "Sales report was not gzip-compressed")
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                data = stream.read(MAX_SALES_UNCOMPRESSED_BYTES + 1)
        except (OSError, EOFError, zlib.error):
            raise AscDashboardError("Sales report gzip data was invalid") from None
        _need(0 < len(data) <= MAX_SALES_UNCOMPRESSED_BYTES, "Sales report gzip data was too large")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise AscDashboardError("Sales report was not valid UTF-8") from None
        lines = (line.rstrip("\r\n") for line in io.StringIO(text) if line.strip())
        first = next(lines, "")
        _need(bool(first), "Sales report contained no header")
        header = first.split("\t", 64)
        _need(0 < len(header) <= 64 and all(column.strip() for column in header),
              "Sales report header was malformed")
        names: list[str] = []
        used_names = {"id", "rowNumber", "reportType"}
        for column in header:
            name = re.sub(r"[^A-Za-z0-9]+", " ", column).strip().lower().split()
            normalized = (name[0] + "".join(part.capitalize() for part in name[1:])) if name else "column"
            if not _KEY.fullmatch(normalized):
                normalized = "column"
            candidate = normalized
            suffix = 2
            while candidate in used_names:
                candidate = f"{normalized}{suffix}"
                suffix += 1
            used_names.add(candidate)
            names.append(candidate)
        items: list[Json] = []
        for index, line in enumerate(lines, start=1):
            if index > MAX_SALES_ROWS:
                return items, True
            columns = line.split("\t", len(names))
            _need(len(columns) == len(names), "Sales report row was malformed")
            item: Json = {"id": f"sales-{index}", "rowNumber": index, "reportType": report_type}
            for name, value in zip(names, columns):
                item[name] = value
            items.append(item)
        return items, False

    # -- analytics, metrics and diagnostics -------------------------------

    def _op_analytics_requests(self, args: Json) -> tuple[list[Json], bool]:
        request_id = _optional_identifier(args, "requestId")
        params = _query(**{"fields[analyticsReportRequests]": _ANALYTICS_REQUEST_FIELDS})
        if request_id is not None:
            return _response(self._request("GET", f"/v1/analyticsReportRequests/{request_id}", params))
        app_id = _identifier(args.get("appId"), "appId")
        return self._pages(f"/v1/apps/{app_id}/analyticsReportRequests", params, _max_pages(args))

    def _op_analytics_reports(self, args: Json) -> tuple[list[Json], bool]:
        request_id = _identifier(args.get("requestId"), "requestId")
        return self._pages(f"/v1/analyticsReportRequests/{request_id}/reports", _query(
            limit=200, **{"fields[analyticsReports]": _ANALYTICS_REPORT_FIELDS}), _max_pages(args))

    def _op_analytics_instances(self, args: Json) -> tuple[list[Json], bool]:
        report_id = _identifier(args.get("reportId"), "reportId")
        return self._pages(f"/v1/analyticsReports/{report_id}/instances", _query(
            limit=200, **{"fields[analyticsReportInstances]": _ANALYTICS_INSTANCE_FIELDS}),
            _max_pages(args))

    def _op_analytics_segments(self, args: Json) -> tuple[list[Json], bool]:
        instance_id = _identifier(args.get("instanceId"), "instanceId")
        return self._pages(f"/v1/analyticsReportInstances/{instance_id}/segments", _query(
            limit=200, **{"fields[analyticsReportSegments]": _ANALYTICS_SEGMENT_FIELDS}),
            _max_pages(args))

    def _metric_params(self, args: Json) -> Json:
        body = args.get("body")
        if body is None:
            return {}
        _need(type(body) is dict, "Metric options must be an object")
        aliases = {"metricType": "filter[metricType]", "metric_type": "filter[metricType]",
                   "deviceType": "filter[deviceType]", "device_type": "filter[deviceType]",
                   "platform": "filter[platform]"}
        params: Json = {}
        for key, value in body.items():
            _need(type(key) is str and key in aliases, "Unsupported metric option")
            name = aliases[key]
            _need(name not in params, "Duplicate metric option")
            _need(type(value) is str and _PLATFORM.fullmatch(value) is not None, "Invalid metric option")
            if name == "filter[metricType]":
                _need(value in _METRIC_TYPES, "Invalid metric type")
            if name == "filter[platform]":
                _need(value == "IOS", "Only iOS metrics are supported")
            params[name] = value
        return params

    def _op_metrics(self, args: Json) -> tuple[list[Json], bool]:
        build_id = _optional_identifier(args, "buildId")
        if build_id is not None:
            path = f"/v1/builds/{build_id}/perfPowerMetrics"
        else:
            app_id = _identifier(args.get("appId"), "appId")
            path = f"/v1/apps/{app_id}/perfPowerMetrics"
        value = self._request("GET", path, self._metric_params(args))
        _need(type(value) is dict, "Transport returned malformed metrics data")
        product_data = value.get("productData")
        insights = _safe(value.get("insights", {}))
        version = value.get("version")
        if type(product_data) is list:
            items: list[Json] = []
            for index, product in enumerate(product_data[:MAX_METRIC_ITEMS]):
                if type(product) is not dict:
                    continue
                platform = product.get("platform")
                categories = product.get("metricCategories")
                if type(categories) is list and categories:
                    for category in categories[:MAX_COLLECTION_ITEMS]:
                        if type(category) is not dict:
                            continue
                        identifier = category.get("identifier")
                        items.append({"id": f"metric-{index}-{len(items)}", "platform": platform,
                                      "metricCategory": identifier, "version": version,
                                      "metrics": _safe(category.get("metrics", [])),
                                      "insights": insights})
                else:
                    items.append({"id": f"metric-{index}", "platform": platform,
                                  "version": version, "metrics": _safe(product),
                                  "insights": insights})
                if len(items) >= MAX_METRIC_ITEMS:
                    return items[:MAX_METRIC_ITEMS], True
            return items, len(items) >= MAX_METRIC_ITEMS
        return [{"id": "metrics", **_safe(value)}], False

    def _op_diagnostics(self, args: Json) -> tuple[list[Json], bool]:
        build_id = _optional_identifier(args, "buildId")
        if build_id is None:
            app_id = _identifier(args.get("appId"), "appId")
            builds, _ = self._pages("/v1/builds", _query(
                **{"filter[app]": app_id, "sort": "-uploadedDate", "limit": 1,
                   "fields[builds]": _BUILD_FIELDS}), 1, max_items=1)
            if not builds:
                return [], False
            build_id = builds[0]["id"]
        return self._pages(f"/v1/builds/{build_id}/diagnosticSignatures", _query(
            limit=200, **{"fields[diagnosticSignatures]": _DIAGNOSTIC_FIELDS}), _max_pages(args))

    # -- capability matrix -------------------------------------------------

    def _op_capabilities(self, args: Json) -> tuple[list[Json], bool]:
        app_id = _optional_identifier(args, "appId")
        items = [_capability(item, app_id) for item in ASC_CAPABILITY_MATRIX]
        return items, False


def _console_links(paths: list[tuple[str, str]], app_id: str | None) -> list[Json]:
    links: list[Json] = []
    for label, suffix in paths:
        if suffix.startswith("/apps/{appId}/"):
            if app_id is None:
                url = _CONSOLE + "/apps"
            else:
                url = _CONSOLE + suffix.replace("{appId}", app_id)
        else:
            url = _CONSOLE + suffix
        links.append({"label": label, "url": url})
    return links


def _capability(value: dict[str, object], app_id: str | None) -> Json:
    result: Json = {
        "id": value["id"],
        "name": value["label"],
        "operation": value["operation"],
        "label": value["label"],
        "description": value.get("description", value["label"]),
        "kind": value["kind"],
        "roles": list(value["roles"]),
        "roleSource": _ROLE_NOTE,
        "consoleLinks": _console_links(value["console"], app_id),  # type: ignore[arg-type]
        "limitations": list(_GLOBAL_LIMITATIONS) + list(value.get("limitations", [])),
        "requiresConfirmation": value.get("requiresConfirmation", False),
        "supported": value["kind"] in {"read", "preview", "mutation"},
        "endpoints": list(value["endpoints"]),
    }
    result["consoleUrl"] = result["consoleLinks"][0]["url"] if result["consoleLinks"] else _CONSOLE + "/apps"
    return result


_CAPABILITIES: tuple[dict[str, object], ...] = (
    {"id": "apps", "operation": "apps", "label": "Apps, latest build, live version and icon",
     "kind": "read", "roles": _READ_ROLES, "console": [("Apps", "/apps")],
     "limitations": ["Portfolio pages include appStoreIcon, builds and appStoreVersions when the key may read them; "
                     "a lower-role key degrades to bounded app summaries instead of failing the whole portfolio."]},
    {"id": "versions", "operation": "versions", "label": "App Store versions",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("App versions", "/apps/{appId}/distribution/ios/version/inflight")]},
    {"id": "localizations", "operation": "localizations", "label": "Version localizations",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("App versions", "/apps/{appId}/distribution/ios/version/inflight")]},
    {"id": "appInfos", "operation": "appInfos", "label": "App info and localizations",
     "kind": "read", "roles": _READ_ROLES, "console": [("App information", "/apps/{appId}/appstore/info")]},
    {"id": "availability", "operation": "availability", "label": "Territory availability",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("Pricing and availability", "/apps/{appId}/pricing-and-availability")]},
    {"id": "pricing", "operation": "pricing", "label": "App price schedule",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("Pricing and availability", "/apps/{appId}/pricing-and-availability")],
     "limitations": ["The summary reports schedule dates and documented appPricePoint/territory linkage. "
                     "Apple does not expose customerPrice on appPrices; amounts require a separate app price point lookup."]},
    {"id": "screenshots", "operation": "screenshots", "label": "Screenshot sets and screenshots",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("App versions", "/apps/{appId}/distribution/ios/version/inflight")]},
    {"id": "previews", "operation": "previews", "label": "App preview sets and previews",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("App versions", "/apps/{appId}/distribution/ios/version/inflight")]},
    {"id": "builds", "operation": "builds", "label": "Builds, warnings, beta detail, review and notes",
     "kind": "read", "roles": _ENGINEERING_ROLES,
     "console": [("TestFlight builds", "/apps/{appId}/testflight/ios")],
     "limitations": ["Warnings are derived from visible processing, expiry and beta state; Apple does not expose every build warning."]},
    {"id": "betaGroups", "operation": "betaGroups", "label": "Beta groups",
     "kind": "read", "roles": _ENGINEERING_ROLES,
     "console": [("TestFlight groups", "/apps/{appId}/testflight/ios")]},
    {"id": "testers", "operation": "testers", "label": "Beta tester summary",
     "kind": "read", "roles": _ENGINEERING_ROLES,
     "console": [("TestFlight testers", "/apps/{appId}/testflight/ios")],
     "limitations": ["A group tester list uses the documented /v1/betaGroups/{id}/betaTesters relationship. "
                     "Tester visibility and group membership depend on the key's role and account state."]},
    {"id": "reviews", "operation": "reviews", "label": "Customer reviews and responses",
     "kind": "read", "roles": _REVIEW_WRITE_ROLES,
     "console": [("Ratings and reviews", "/apps/{appId}/appstore/reviews")],
     "limitations": ["Summary statistics cover the fetched reviews."]},
    {"id": "prepareResponse", "operation": "prepareResponse", "label": "Preview a review response",
     "kind": "preview", "roles": _REVIEW_WRITE_ROLES,
     "console": [("Ratings and reviews", "/apps/{appId}/appstore/reviews")],
     "limitations": ["Preview only; it does not contact App Store Connect or guarantee the later write will be allowed."]},
    {"id": "submitResponse", "operation": "submitResponse", "label": "Publish or replace a review response",
     "kind": "mutation", "roles": _REVIEW_WRITE_ROLES, "requiresConfirmation": True,
     "console": [("Ratings and reviews", "/apps/{appId}/appstore/reviews")],
     "limitations": ["Requires literal confirmed=True. Apple may publish after a delay and the response can be replaced."]},
    {"id": "deleteResponse", "operation": "deleteResponse", "label": "Delete a review response",
     "kind": "mutation", "roles": _REVIEW_WRITE_ROLES, "requiresConfirmation": True,
     "console": [("Ratings and reviews", "/apps/{appId}/appstore/reviews")],
     "limitations": ["Requires literal confirmed=True. Removal is not instant on the App Store."]},
    {"id": "purchases", "operation": "purchases", "label": "In-app purchases",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("In-app purchases", "/apps/{appId}/appstore/features/in-app-purchases")]},
    {"id": "subscriptionGroups", "operation": "subscriptionGroups", "label": "Subscription groups",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("Subscriptions", "/apps/{appId}/appstore/features/subscriptions")]},
    {"id": "subscriptions", "operation": "subscriptions", "label": "Subscriptions",
     "kind": "read", "roles": _READ_ROLES,
     "console": [("Subscriptions", "/apps/{appId}/appstore/features/subscriptions")]},
    {"id": "sales", "operation": "sales", "label": "Sales and Trends gzip TSV",
     "kind": "read", "roles": _REPORT_ROLES,
     "console": [("Sales and Trends", "/sales-and-trends")],
     "limitations": ["Report type, subtype and frequency are checked against Apple's Sales and Trends enums; rows and gzip bytes are bounded.",
                     "Summary sales use version 1_0. Daily subscription summaries use version 1_3.",
                     "Report availability, combos, corrections and retention are controlled by Apple."]},
    {"id": "analyticsRequests", "operation": "analyticsRequests", "label": "Analytics report requests",
     "kind": "read", "roles": _REPORT_ROLES,
     "console": [("Analytics", "/apps/{appId}/analytics")],
     "limitations": ["Apple generates analytics reports after a delay; this dashboard does not create a request."]},
    {"id": "analyticsReports", "operation": "analyticsReports", "label": "Analytics reports",
     "kind": "read", "roles": _REPORT_ROLES,
     "console": [("Analytics", "/apps/{appId}/analytics")]},
    {"id": "analyticsInstances", "operation": "analyticsInstances", "label": "Analytics report instances",
     "kind": "read", "roles": _REPORT_ROLES,
     "console": [("Analytics", "/apps/{appId}/analytics")]},
    {"id": "analyticsSegments", "operation": "analyticsSegments", "label": "Analytics report segments",
     "kind": "read", "roles": _REPORT_ROLES,
     "console": [("Analytics", "/apps/{appId}/analytics")],
     "limitations": ["Segment metadata includes Apple's download URL; this dashboard does not download the segment."]},
    {"id": "metrics", "operation": "metrics", "label": "Power and performance metrics",
     "kind": "read", "roles": _ENGINEERING_ROLES,
     "console": [("Metrics", "/apps/{appId}/analytics/metrics")],
     "limitations": ["Apple only produces metrics after sufficient usage; empty data is not a failure."]},
    {"id": "diagnostics", "operation": "diagnostics", "label": "Diagnostic signatures",
     "kind": "read", "roles": _ENGINEERING_ROLES,
     "console": [("Diagnostics", "/apps/{appId}/analytics/metrics")],
     "limitations": ["Only diagnostic signatures are read; this dashboard does not download diagnostic logs."]},
    {"id": "capabilities", "operation": "capabilities", "label": "Capability matrix",
     "kind": "read", "roles": _READ_ROLES, "console": [("App Store Connect", "/apps")],
     "limitations": ["This matrix describes dashboard support, not a live permission or release-readiness check."]},
)


# Primary resource for each operation. Drill-downs name the resource whose ID
# the operator selects in the dashboard.
_ENDPOINTS = {
    "apps": "GET /v1/apps",
    "versions": "GET /v1/apps/{id}/appStoreVersions",
    "localizations": "GET /v1/appStoreVersions/{id}/appStoreVersionLocalizations",
    "appInfos": "GET /v1/apps/{id}/appInfos",
    "availability": "GET /v1/apps/{id}/appAvailabilityV2",
    "pricing": "GET /v1/apps/{id}/appPriceSchedule",
    "screenshots": "GET /v1/appStoreVersionLocalizations/{id}/appScreenshotSets",
    "previews": "GET /v1/appStoreVersionLocalizations/{id}/appPreviewSets",
    "builds": "GET /v1/builds",
    "betaGroups": "GET /v1/apps/{id}/betaGroups",
    "testers": "GET /v1/betaGroups/{id}/betaTesters",
    "reviews": "GET /v1/apps/{id}/customerReviews",
    "submitResponse": "POST /v1/customerReviewResponses",
    "deleteResponse": "DELETE /v1/customerReviewResponses/{id}",
    "purchases": "GET /v1/apps/{id}/inAppPurchasesV2",
    "subscriptionGroups": "GET /v1/apps/{id}/subscriptionGroups",
    "subscriptions": "GET /v1/subscriptionGroups/{id}/subscriptions",
    "sales": "GET /v1/salesReports",
    "analyticsRequests": "GET /v1/apps/{id}/analyticsReportRequests",
    "analyticsReports": "GET /v1/analyticsReportRequests/{id}/reports",
    "analyticsInstances": "GET /v1/analyticsReports/{id}/instances",
    "analyticsSegments": "GET /v1/analyticsReportInstances/{id}/segments",
    "metrics": "GET /v1/apps/{id}/perfPowerMetrics",
    "diagnostics": "GET /v1/builds/{id}/diagnosticSignatures",
}

_CONSOLE_FEATURES = (
    ("business", "Tax, banking and agreement signatures", "/business", ["Account Holder", "Finance"],
     "Manage financial details and sign agreements in Business. Agreement signatures require the Account Holder."),
    ("resolutionCenter", "App Review correspondence", "/apps/{appId}/distribution", _ENGINEERING_ROLES,
     "Read and reply to App Review message threads in App Store Connect."),
    ("analyticsHistory", "Historical analytics coverage", "/apps/{appId}/analytics", _REPORT_ROLES,
     "An Admin can request a one-time snapshot of available history. Coverage depends on the report and retention period."),
    ("accountSettings", "Users, access and billing settings", "/access/users", ["Admin", "Account Holder"],
     "Use App Store Connect for account settings. Apple also exposes users and invitations through separate APIs."),
)

ASC_CAPABILITY_MATRIX = (
    *({**row, "endpoints": [_ENDPOINTS[row["id"]]] if row["id"] in _ENDPOINTS else []}
      for row in _CAPABILITIES),
    *({"id": key, "label": label, "operation": None, "kind": "console", "roles": roles,
       "endpoints": [], "console": [(label, path)], "description": detail}
      for key, label, path, roles, detail in _CONSOLE_FEATURES),
)


_OPERATIONS: dict[str, Callable[[AscDashboard, Json], tuple[list[Json], bool]]] = {
    "apps": AscDashboard._op_apps,
    "versions": AscDashboard._op_versions,
    "localizations": AscDashboard._op_localizations,
    "appInfos": AscDashboard._op_app_infos,
    "availability": AscDashboard._op_availability,
    "pricing": AscDashboard._op_pricing,
    "screenshots": AscDashboard._op_screenshots,
    "previews": AscDashboard._op_previews,
    "builds": AscDashboard._op_builds,
    "betaGroups": AscDashboard._op_beta_groups,
    "testers": AscDashboard._op_testers,
    "reviews": AscDashboard._op_reviews,
    "prepareResponse": AscDashboard._op_prepare_response,
    "submitResponse": AscDashboard._op_submit_response,
    "deleteResponse": AscDashboard._op_delete_response,
    "purchases": AscDashboard._op_purchases,
    "subscriptionGroups": AscDashboard._op_subscription_groups,
    "subscriptions": AscDashboard._op_subscriptions,
    "sales": AscDashboard._op_sales,
    "analyticsRequests": AscDashboard._op_analytics_requests,
    "analyticsReports": AscDashboard._op_analytics_reports,
    "analyticsInstances": AscDashboard._op_analytics_instances,
    "analyticsSegments": AscDashboard._op_analytics_segments,
    "metrics": AscDashboard._op_metrics,
    "diagnostics": AscDashboard._op_diagnostics,
    "capabilities": AscDashboard._op_capabilities,
}

_ALIAS_OPERATIONS: dict[str, Callable[[AscDashboard, Json], tuple[list[Json], bool]]] = {
    "reviewStats": AscDashboard._op_review_stats,
    "review_stats": AscDashboard._op_review_stats,
    "prepare_review_response": AscDashboard._op_prepare_response,
    "submit_review_response": AscDashboard._op_submit_response,
    "delete_review_response": AscDashboard._op_delete_response,
}

__all__ = [
    "ASC_CAPABILITY_MATRIX", "AppItem", "AscDashboard", "AscDashboardError", "BuildItem",
    "BuildWarning", "CapabilityItem", "ConsoleLink", "DashboardOperation", "DashboardPage",
    "DeleteResponseItem", "DeveloperResponseItem", "MAX_PAGES", "MetricItem", "ResourceItem",
    "ReviewItem", "ReviewResponseItem", "ReviewResponsePreview", "ReviewResponsePreviewItem",
    "ReviewStats", "ReviewStatsItem", "ReviewSummary", "SalesItem", "TesterItem",
    "TesterSummary", "VersionItem",
]
