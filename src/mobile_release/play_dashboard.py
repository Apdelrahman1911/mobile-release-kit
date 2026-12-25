"""Google Play dashboard client and bounded synthetic-DATA projections.

The client uses only fixed Google API origins. Credential/transport selection is
injected by native code; this module never reads a credential path, writes a
token, follows a redirect, or exposes an access token in a result/error.
"""

from __future__ import annotations

import json
import math
import re
import time
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote, urlencode

from ._play_dashboard_http import HttpResponse, PlayHttpTransport, decode_http_response
from ._play_dashboard_capabilities import (PLAY_CAPABILITY_MATRIX, bulk_reports_status as _bulk_reports_status,
                                           capability_matrix as _capability_matrix,
                                           console_links as _console_links)
from ._play_dashboard_model import (normalize_anomaly, normalize_error_issue,
                                    normalize_metric_rows, normalize_offer, normalize_product,
                                    normalize_subscription)

PUBLISHER_SCOPE = "https://www.googleapis.com/auth/androidpublisher"
REPORTING_SCOPE = "https://www.googleapis.com/auth/playdeveloperreporting"
PUBLISHER_ORIGIN = "https://androidpublisher.googleapis.com"
REPORTING_ORIGIN = "https://playdeveloperreporting.googleapis.com"
PUBLISHER_BASE = PUBLISHER_ORIGIN + "/androidpublisher/v3"
REPORTING_BASE = REPORTING_ORIGIN + "/v1beta1"
REPLY_MAX_CHARS = 350
IMAGE_TYPES = (
    "icon", "featureGraphic", "phoneScreenshots", "sevenInchScreenshots",
    "tenInchScreenshots", "tvScreenshots", "tvBanner", "wearScreenshots",
)
REPORTING_METRIC_SETS = {
    "crashRate": {"resource": "crashRateMetricSet", "metrics": ("crashRate", "distinctUsers")},
    "anrRate": {"resource": "anrRateMetricSet", "metrics": ("anrRate", "distinctUsers")},
    "slowStartRate": {"resource": "slowStartRateMetricSet", "metrics": ("slowStartRate", "distinctUsers")},
    "slowRenderingRate": {"resource": "slowRenderingRateMetricSet",
                          "metrics": ("slowRenderingRate20Fps", "slowRenderingRate30Fps", "distinctUsers")},
    "lmkRate": {"resource": "lmkRateMetricSet",
                "metrics": ("userPerceivedLmkRate", "userPerceivedLmkRate7dUserWeighted",
                            "userPerceivedLmkRate28dUserWeighted", "distinctUsers")},
    "excessiveWakeupRate": {"resource": "excessiveWakeupRateMetricSet",
                            "metrics": ("excessiveWakeupRate", "distinctUsers")},
    "stuckBackgroundWakelockRate": {"resource": "stuckBackgroundWakelockRateMetricSet",
                                    "metrics": ("stuckBgWakelockRate", "distinctUsers")},
}
METRIC_SET_NAMES = tuple(REPORTING_METRIC_SETS)
_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", re.ASCII)
_REVIEW_ID = re.compile(r"[A-Za-z0-9._:-]{1,512}", re.ASCII)
_SORTS = {"newest", "oldest", "rating-high", "rating-low", "helpful",
          "version-high", "version-low", "language"}
_MAX_IMAGES = 200


class PlayDashboardError(ValueError):
    """A fixed diagnostic; never credential, token or provider text."""


class PlayApiError(PlayDashboardError):
    def __init__(self, kind: str, message: str = "", *, status: int | None = None,
                 reason: str | None = None, retry_after: int | None = None,
                 endpoint: str | None = None):
        super().__init__(kind)
        self.kind = kind
        self.status = status
        self.reason = reason
        self.retry_after = retry_after
        self.endpoint = endpoint

    def __str__(self) -> str:
        return f"Google Play request failed ({self.kind})"

    def safe(self) -> dict:
        value = {"kind": self.kind}
        if self.status is not None:
            value["status"] = self.status
        if self.reason is not None:
            value["reason"] = self.reason
        if self.retry_after is not None:
            value["retryAfter"] = self.retry_after
        return value


def _require(condition: bool, message: str = "The Google Play request was refused") -> None:
    if not condition:
        raise PlayApiError("invalid-request", message)


def _package(value: object) -> str:
    _require(type(value) is str and len(value) <= 255
             and _PACKAGE.fullmatch(value) is not None,
             "The Google Play package name was refused")
    return value


def _review_id(value: object) -> str:
    _require(type(value) is str and _REVIEW_ID.fullmatch(value) is not None,
             "The Google Play review id was refused")
    return value


def _text(value: object, maximum: int) -> str | None:
    return value if type(value) is str and 0 < len(value) <= maximum else None


def _integer(value: object) -> int | None:
    if type(value) is int:
        return value
    if type(value) is str and re.fullmatch(r"-?[0-9]{1,18}", value, re.ASCII):
        return int(value)
    return None


def _number(value: object) -> float | None:
    if type(value) in (int, float, str):
        try:
            number = float(value)
        except (OverflowError, ValueError):
            return None
        return number if math.isfinite(number) else None
    return None


def _next_token(page: dict, seen: set[str], *, maximum: int, publisher: bool = False) -> str | None:
    pagination = page.get("tokenPagination", page) if publisher else page
    if type(pagination) is not dict:
        raise PlayApiError("invalid-response")
    token = pagination.get("nextPageToken")
    if token is None:
        return None
    if (type(token) is not str or not 0 < len(token) <= maximum or token in seen
            or not token.isprintable()):
        raise PlayApiError("invalid-response")
    seen.add(token)
    return token


def _timestamp(value: object) -> str | None:
    if type(value) is str:
        if re.fullmatch(r"[0-9]{1,18}", value, re.ASCII):
            value = {"seconds": value}
        else:
            return value if len(value) <= 64 else None
    if type(value) is dict:
        seconds = _integer(value.get("seconds"))
        if seconds is not None and 0 <= seconds <= 253402300799:
            try:
                return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except (OverflowError, OSError, ValueError):
                return None
    return None


def _timestamp_seconds(value: object) -> int | None:
    if type(value) is dict:
        return _integer(value.get("seconds"))
    if type(value) is str and re.fullmatch(r"[0-9]{1,18}", value, re.ASCII):
        return int(value)
    return None


def _decimal(value: object) -> str | None:
    if type(value) is dict:
        return _decimal(value.get("value"))
    if type(value) in (str, int) and not type(value) is bool:
        return str(value)
    return None


def _safe_copy(value: object, depth: int = 0):
    if depth > 8:
        return None
    if type(value) in (str, int, bool) or value is None:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    if type(value) is dict:
        return {str(key)[:128]: _safe_copy(child, depth + 1)
                for key, child in list(value.items())[:128]
                if type(key) is str}
    if type(value) is list:
        return [_safe_copy(child, depth + 1) for child in value[:512]]
    return None


def normalize_reviews(values: object) -> list[dict]:
    _require(type(values) is list and len(values) <= 10_000,
             "The Google Play reviews response was refused")
    result = []
    for value in values:
        if type(value) is not dict:
            continue
        review_id = _text(value.get("reviewId"), 512)
        if review_id is None:
            continue
        user = reply = None
        comments = value.get("comments", [])
        if type(comments) is list:
            for comment in comments[:32]:
                if type(comment) is not dict:
                    continue
                if user is None and type(comment.get("userComment")) is dict:
                    user = comment["userComment"]
                if reply is None and type(comment.get("developerComment")) is dict:
                    reply = comment["developerComment"]
        user = user or {}
        reply = reply or {}
        seconds = _timestamp_seconds(user.get("lastModified"))
        rating = _integer(user.get("starRating"))
        if type(rating) is int and not 1 <= rating <= 5:
            rating = None
        language = _text(user.get("reviewerLanguage"), 32)
        modified = _timestamp(user.get("lastModified"))
        developer = None if not reply else {
            "text": _text(reply.get("text"), 8192),
            "lastModified": _timestamp(reply.get("lastModified")),
        }
        result.append({
            "reviewId": review_id,
            "authorName": _text(value.get("authorName"), 512),
            "starRating": rating,
            "rating": rating,
            "text": _text(user.get("text"), 8192) or "",
            "originalText": _text(user.get("originalText"), 8192),
            "reviewerLanguage": language,
            "language": language,
            "device": _text(user.get("device"), 256),
            "androidOsVersion": _integer(user.get("androidOsVersion")),
            "appVersionCode": _integer(user.get("appVersionCode")),
            "appVersionName": _text(user.get("appVersionName"), 256),
            "thumbsUpCount": _integer(user.get("thumbsUpCount")) or 0,
            "thumbsDownCount": _integer(user.get("thumbsDownCount")) or 0,
            "lastModified": modified,
            "updatedAt": modified,
            "replied": bool(reply),
            "developerComment": developer,
            "reply": developer,
            "developerReply": developer,
            "_seconds": seconds,
        })
    return result


def filter_reviews(reviews: list[dict], *, search: str | None = None,
                   min_rating: int | None = None, max_rating: int | None = None,
                   language: str | None = None, version_code: int | str | None = None,
                   device: str | None = None, replied: bool | None = None,
                   has_text: bool | None = None) -> list[dict]:
    if search is not None:
        _require(type(search) is str and len(search) <= 256, "The review filter was refused")
        needle = search.casefold()
    for value in (min_rating, max_rating):
        _require(value is None or type(value) is int and 1 <= value <= 5,
                 "The review filter was refused")
    _require(min_rating is None or max_rating is None or min_rating <= max_rating,
             "The review filter was refused")
    if language is not None:
        _require(type(language) is str and re.fullmatch(r"[A-Za-z-]{2,32}", language, re.ASCII) is not None,
                 "The review filter was refused")
    version = None
    if version_code is not None:
        version = _integer(version_code)
        _require(version is not None and 0 <= version <= 2**31 - 1,
                 "The review filter was refused")
    if device is not None:
        _require(type(device) is str and 0 < len(device) <= 256, "The review filter was refused")
    _require(replied is None or type(replied) is bool, "The review filter was refused")
    _require(has_text is None or type(has_text) is bool, "The review filter was refused")
    result = []
    for review in reviews:
        if search is not None:
            haystack = " ".join(value for value in (
                review.get("text"), review.get("originalText"), review.get("authorName"),
                review.get("appVersionName"), review.get("reviewerLanguage"),
                (review.get("developerComment") or {}).get("text")
                if type(review.get("developerComment")) is dict else None) if value)
            if needle not in haystack.casefold():
                continue
        rating = review.get("starRating")
        if min_rating is not None and (type(rating) is not int or rating < min_rating):
            continue
        if max_rating is not None and (type(rating) is not int or rating > max_rating):
            continue
        if language is not None and not str(review.get("reviewerLanguage") or "").lower().startswith(language.lower()):
            continue
        if version is not None and review.get("appVersionCode") != version:
            continue
        if device is not None and device.casefold() not in str(review.get("device") or "").casefold():
            continue
        if replied is not None and bool(review.get("replied")) != replied:
            continue
        if has_text is not None and bool(review.get("text")) != has_text:
            continue
        result.append(review)
    return result


def sort_reviews(reviews: list[dict], sort: str = "newest") -> list[dict]:
    _require(type(sort) is str and sort in _SORTS, "The review sort was refused")
    result = list(reviews)
    if sort == "newest":
        result.sort(key=lambda item: item.get("_seconds") or 0, reverse=True)
    elif sort == "oldest":
        result.sort(key=lambda item: item.get("_seconds") or 0)
    elif sort == "rating-high":
        result.sort(key=lambda item: (item.get("starRating") or 0, item.get("_seconds") or 0),
                    reverse=True)
    elif sort == "rating-low":
        result.sort(key=lambda item: (item.get("starRating") or 0, -(item.get("_seconds") or 0)))
    elif sort == "helpful":
        result.sort(key=lambda item: ((item.get("thumbsUpCount") or 0) - (item.get("thumbsDownCount") or 0),
                                      item.get("_seconds") or 0), reverse=True)
    elif sort in {"version-high", "version-low"}:
        result.sort(key=lambda item: (item.get("appVersionCode") or 0, item.get("_seconds") or 0),
                    reverse=sort == "version-high")
    elif sort == "language":
        result.sort(key=lambda item: ((item.get("reviewerLanguage") or "").casefold(),
                                      -(item.get("_seconds") or 0)))
    return result


def review_summary(reviews: list[dict]) -> dict:
    total = len(reviews)
    rated = [review for review in reviews if type(review.get("starRating")) is int
             and 1 <= review["starRating"] <= 5]
    distribution = {str(value): 0 for value in range(1, 6)}
    for review in rated:
        distribution[str(review["starRating"])] += 1
    replied = sum(1 for review in reviews if review.get("replied"))
    average = round(sum(review["starRating"] for review in rated) / len(rated), 2) if rated else None
    return {
        "total": total,
        "rated": len(rated),
        "replied": replied,
        "answered": replied,
        "unreplied": total - replied,
        "unanswered": total - replied,
        "averageRating": average,
        "starDistribution": distribution,
        "ratingCounts": dict(distribution),
        "replyRate": round(replied / total, 2) if total else 0,
    }


def review_page(reviews: list[dict], *, page: int = 1, page_size: int = 20,
                sort: str = "newest", **filters) -> dict:
    _require(type(page) is int and page >= 1, "The review page was refused")
    _require(type(page_size) is int and 1 <= page_size <= 1000, "The review page was refused")
    _require(type(sort) is str and sort in _SORTS, "The review sort was refused")
    selected = sort_reviews(filter_reviews(reviews, **filters), sort)
    pages = max(1, math.ceil(len(selected) / page_size))
    if page > pages:
        page = pages
    start = (page - 1) * page_size
    return {
        "items": selected[start:start + page_size],
        "page": page,
        "pageSize": page_size,
        "totalItems": len(selected),
        "totalPages": pages,
        "hasNextPage": page < pages,
        "hasPreviousPage": page > 1,
    }


def capability_matrix(package_name: str | None = None) -> dict:
    package = _package(package_name) if package_name is not None else None
    value = _capability_matrix(package)
    if package is not None:
        value["packageName"] = package
    value["snapshot"] = True
    value["prepareReply"] = True
    value["submitReply"] = True
    value["replyRequiresEditConsent"] = True
    value["consoleLinks"] = True
    value["authModes"] = ["adc", "vault"]
    return value


def bulk_reports_status(bucket: object) -> dict:
    return _bulk_reports_status(bucket if type(bucket) is str else None)


def console_links(package_name: str | None = None) -> dict:
    package = _package(package_name) if package_name is not None else None
    return _console_links(package)


def _error(reason: str) -> PlayApiError:
    return PlayApiError("auth-unavailable", reason)


class PlayDashboardClient:
    REQUEST_TIMEOUT = 30

    def __init__(self, token_provider, *, transport=None, timeout: int | None = None,
                 clock=None, deadline: float | None = None, cleanup_reserve: int = 20,
                 monotonic=None):
        _require(callable(token_provider) or callable(getattr(token_provider, "provider", None)),
                 "The Google Play token provider was refused")
        _require(clock is None or callable(clock), "The Google Play clock was refused")
        _require(deadline is None or type(deadline) in (int, float) and math.isfinite(deadline),
                 "The Google Play deadline was refused")
        _require(type(cleanup_reserve) is int and 0 <= cleanup_reserve <= 120,
                 "The Google Play cleanup reserve was refused")
        _require(monotonic is None or callable(monotonic), "The Google Play clock was refused")
        self._token_provider = token_provider
        self._transport = transport or PlayHttpTransport(timeout=timeout or self.REQUEST_TIMEOUT)
        self.timeout = timeout or self.REQUEST_TIMEOUT
        _require(type(self.timeout) is int and 1 <= self.timeout <= 300,
                 "The Google Play timeout was refused")
        self._clock = clock
        self._deadline = float(deadline) if deadline is not None else None
        self._cleanup_deadline = (self._deadline + cleanup_reserve
                                  if self._deadline is not None else None)
        self._monotonic = monotonic or time.monotonic

    def _request_timeout(self, *, cleanup: bool = False) -> int:
        end = self._cleanup_deadline if cleanup else self._deadline
        if end is None:
            return self.timeout
        remaining = end - self._monotonic()
        if remaining <= 0:
            raise PlayApiError("deadline-exceeded",
                               "The Google Play request deadline was exceeded")
        return max(1, min(self.timeout, int(remaining)))

    def _today(self) -> date:
        if self._clock is None:
            return date.today()
        try:
            value = self._clock()
        except Exception:
            raise PlayDashboardError("The Google Play clock was refused") from None
        if isinstance(value, datetime):
            return value.astimezone(timezone.utc).date() if value.tzinfo else value.date()
        if isinstance(value, date):
            return value
        if type(value) in (int, float) and math.isfinite(value):
            return datetime.fromtimestamp(value, timezone.utc).date()
        raise PlayDashboardError("The Google Play clock was refused")

    def _token(self, scopes: tuple[str, ...], *, timeout: int | None = None) -> str:
        try:
            if callable(self._token_provider):
                token = self._token_provider(scopes)
            else:
                provider = getattr(self._token_provider, "provider", None)
                _require(callable(provider), "The Google Play token provider was refused")
                token = provider(scopes, timeout=timeout)
        except PlayApiError:
            raise
        except Exception:
            raise _error("The Google authentication provider did not complete") from None
        if type(token) is not str or not token or len(token) > 8192 or any(
                ord(character) < 0x21 or ord(character) > 0x7e for character in token):
            raise _error("The Google authentication provider returned no usable token")
        return token

    def _request(self, method: str, url: str, *, scopes: tuple[str, ...],
                 body: object | None = None, query: dict | None = None,
                 cleanup: bool = False):
        _require(method in ("GET", "POST", "DELETE") and type(url) is str and url.startswith("https://"),
                 "The Google Play request was refused")
        timeout = self._request_timeout(cleanup=cleanup)
        token = self._token(scopes, timeout=timeout)
        timeout = self._request_timeout(cleanup=cleanup)
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
        raw = b""
        if body is not None:
            raw = json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("ascii")
            headers["Content-Type"] = "application/json"
        if query:
            url += ("&" if "?" in url else "?") + urlencode(query, doseq=True)
        try:
            if hasattr(self._transport, "request_json"):
                value = self._transport.request_json(method, url, headers, raw, timeout=timeout)
                return decode_http_response(value) if type(value) is HttpResponse else value
            if hasattr(self._transport, "send"):
                return decode_http_response(self._transport.send(method, url, headers, raw))
            response = self._transport(method, url, headers, raw, timeout)
            return decode_http_response(response)
        except PlayApiError:
            raise
        except Exception:
            raise PlayApiError("transport-unavailable",
                               "The Google Play request did not complete") from None

    @staticmethod
    def _base(package_name: str) -> str:
        return "/androidpublisher/v3/applications/" + quote(_package(package_name), safe="")

    def _publisher(self, package_name: str, suffix: str, *, query: dict | None = None,
                   body: object | None = None, method: str = "GET"):
        return self._request(method, PUBLISHER_ORIGIN + self._base(package_name) + suffix,
                             scopes=(PUBLISHER_SCOPE,), query=query, body=body)

    def _create_edit(self, package_name: str) -> str:
        value = self._publisher(package_name, "/edits", method="POST", body={})
        if (type(value) is not dict or type(value.get("id")) is not str
                or re.fullmatch(r"[A-Za-z0-9_-]{1,256}", value["id"], re.ASCII) is None):
            raise PlayApiError("invalid-response")
        return value["id"]

    def _delete_edit(self, package_name: str, edit: str) -> None:
        # Cleanup may use the reserved tail after the ordinary work deadline.
        self._request("DELETE", PUBLISHER_ORIGIN + self._base(package_name)
                      + "/edits/" + quote(edit, safe=""),
                      scopes=(PUBLISHER_SCOPE,), cleanup=True)

    def _edit_read(self, package_name: str, edit: str, suffix: str):
        return self._publisher(package_name, "/edits/" + quote(edit, safe="") + suffix)

    def _reviews(self, package_name: str) -> tuple[list[dict], bool]:
        seen_tokens: set[str] = set()
        rows, token, pages = [], None, 0
        while pages < 20:
            pages += 1
            query = {"maxResults": "100"}
            if token:
                query["token"] = token
            value = self._publisher(package_name, "/reviews", query=query)
            _require(type(value) is dict, "The Google Play reviews response was refused")
            page = value.get("reviews", [])
            if type(page) is not list or len(rows) + len(page) > 10_000:
                raise PlayApiError("invalid-response", "The Google Play reviews response was refused")
            rows.extend(page)
            token = _next_token(value, seen_tokens, maximum=4096, publisher=True)
            if not token:
                break
        return normalize_reviews(rows), not token

    def list_reviews(self, package_name: str, *, max_results: int = 100,
                     token: str | None = None, sort: str | None = None,
                     translation_language: str | None = None) -> list[dict]:
        _require(type(max_results) is int and 1 <= max_results <= 100,
                 "The review page was refused")
        _require(token is None or type(token) is str and 0 < len(token) <= 4096
                 and token.isprintable() and " " not in token,
                 "The review page was refused")
        query = {"maxResults": str(max_results)}
        if token:
            query["token"] = token
        if translation_language is not None:
            _require(type(translation_language) is str
                     and re.fullmatch(r"[A-Za-z]{2,8}(?:[-_][A-Za-z0-9]{1,8}){0,3}",
                                      translation_language, re.ASCII) is not None,
                     "The review translation language was refused")
            query["translationLanguage"] = translation_language
        value = self._publisher(package_name, "/reviews", query=query)
        _require(type(value) is dict and type(value.get("reviews", [])) is list,
                 "The Google Play reviews response was refused")
        rows = normalize_reviews(value.get("reviews", []))
        return sort_reviews(rows, sort) if sort else rows

    def accessible_apps(self, *, max_results: int = 1000, max_pages: int = 5) -> list[dict]:
        _require(type(max_results) is int and 0 <= max_results <= 5000,
                 "The app limit was refused")
        _require(type(max_pages) is int and 1 <= max_pages <= 20,
                 "The app page limit was refused")
        if max_results == 0:
            return []
        result: list[dict] = []
        seen_tokens: set[str] = set()
        token = None
        for _ in range(max_pages):
            query = {"pageSize": str(min(1000, max_results - len(result)))}
            if token:
                query["pageToken"] = token
            value = self._request("GET", REPORTING_ORIGIN + "/v1beta1/apps:search",
                                  scopes=(REPORTING_SCOPE,), query=query)
            _require(type(value) is dict and type(value.get("apps", [])) is list,
                     "The Google Play apps response was refused")
            for app in value.get("apps", [])[:1000]:
                if type(app) is not dict:
                    continue
                package = _text(app.get("packageName"), 255)
                if package is None or _PACKAGE.fullmatch(package) is None:
                    continue
                result.append({"packageName": package,
                               "displayName": _text(app.get("displayName"), 512),
                               "name": _text(app.get("name"), 512)})
            token = _next_token(value, seen_tokens, maximum=2048)
            if not token or len(result) >= max_results:
                break
        return result[:max_results]

    @staticmethod
    def prepare_review_reply(package_name: str, review_id: str, text: str) -> dict:
        package = _package(package_name)
        review = _review_id(review_id)
        if type(text) is not str or not text or len(text) > REPLY_MAX_CHARS:
            raise PlayDashboardError("The Google Play review reply was refused")
        if any((ord(character) < 32 and character not in "\n\t") or ord(character) == 127
               for character in text):
            raise PlayDashboardError("The Google Play review reply was refused")
        try:
            text.encode("utf-8")
        except UnicodeError:
            raise PlayDashboardError("The Google Play review reply was refused") from None
        return {"packageName": package, "reviewId": review, "text": text}

    def submit_review_reply(self, prepared: dict, confirmed: bool = False) -> dict:
        if type(confirmed) is not bool or confirmed is not True:
            raise PlayApiError("approval-required", "The review reply needs explicit confirmation")
        _require(type(prepared) is dict and set(prepared) == {"packageName", "reviewId", "text"},
                 "The prepared Google Play review reply was refused")
        package, review, text = prepared["packageName"], prepared["reviewId"], prepared["text"]
        expected = self.prepare_review_reply(package, review, text)
        _require(expected == prepared, "The prepared Google Play review reply was refused")
        value = self._publisher(package, "/reviews/" + quote(review, safe="") + ":reply",
                                method="POST", body={"replyText": text})
        result = value.get("result", {}) if type(value) is dict else {}
        if type(result) is not dict:
            result = {}
        reply_text = _text(result.get("replyText"), REPLY_MAX_CHARS)
        if reply_text is None:
            raise PlayApiError("reply-outcome-unconfirmed")
        return {
            "packageName": package,
            "reviewId": review,
            "replyText": reply_text,
            "lastEdited": _timestamp(result.get("lastEdited")),
            "endpoint": f"applications/{package}/reviews/{review}:reply",
        }

    # Snapshot section readers are separate so one refusal cannot erase the rest.
    def _details(self, package: str, edit: str) -> dict:
        value = self._edit_read(package, edit, "/details")
        _require(type(value) is dict, "The Google Play details response was refused")
        email = _text(value.get("contactEmail"), 512)
        website = _text(value.get("contactWebsite"), 1024)
        return {"available": True,
                "packageName": package,
                "defaultLanguage": _text(value.get("defaultLanguage"), 32),
                "contactEmail": email,
                "developerEmail": email,
                "contactPhone": _text(value.get("contactPhone"), 128),
                "contactWebsite": website,
                "websiteUrl": website}

    def _tracks(self, package: str, edit: str) -> list[dict]:
        value = self._edit_read(package, edit, "/tracks")
        _require(type(value) is dict and type(value.get("tracks", [])) is list,
                 "The Google Play tracks response was refused")
        result = []
        for row in value.get("tracks", [])[:256]:
            if type(row) is not dict:
                continue
            track = _text(row.get("track"), 128)
            if track is None:
                continue
            releases = []
            for release in (row.get("releases") or [])[:512] if type(row.get("releases")) is list else []:
                if type(release) is not dict:
                    continue
                notes = []
                for note in (release.get("releaseNotes") or [])[:64] if type(release.get("releaseNotes")) is list else []:
                    if type(note) is dict:
                        notes.append({"language": _text(note.get("language"), 32),
                                      "text": _text(note.get("text"), 2048)})
                versions = release.get("versionCodes", [])
                targeting = _safe_copy(release.get("countryTargeting"))
                countries = []
                if type(targeting) is dict and type(targeting.get("countries")) is list:
                    countries = [code for code in targeting["countries"][:512]
                                 if type(code) is str and 0 < len(code) <= 8]
                releases.append({
                    "name": _text(release.get("name"), 256),
                    "versionCodes": [version for version in (_integer(item) for item in versions[:512])
                                     if version is not None] if type(versions) is list else [],
                    "status": _text(release.get("status"), 64),
                    "userFraction": _number(release.get("userFraction")),
                    "inAppUpdatePriority": _integer(release.get("inAppUpdatePriority")),
                    "releaseNotes": notes,
                    "countryTargeting": targeting,
                    "countries": countries,
                })
            result.append({"track": track, "releases": releases})
        return result

    def _bundles(self, package: str, edit: str) -> list[dict]:
        value = self._edit_read(package, edit, "/bundles")
        _require(type(value) is dict and type(value.get("bundles", [])) is list,
                 "The Google Play bundles response was refused")
        return [{"versionCode": _integer(row.get("versionCode")),
                 "sha1": _text(row.get("sha1"), 128), "sha256": _text(row.get("sha256"), 128)}
                for row in value.get("bundles", [])[:5000] if type(row) is dict]

    def _apks(self, package: str, edit: str) -> list[dict]:
        value = self._edit_read(package, edit, "/apks")
        _require(type(value) is dict and type(value.get("apks", [])) is list,
                 "The Google Play apks response was refused")
        result = []
        for row in value.get("apks", [])[:5000]:
            if type(row) is not dict:
                continue
            binary = row.get("binary") if type(row.get("binary")) is dict else {}
            result.append({"versionCode": _integer(row.get("versionCode")),
                           "sha1": _text(binary.get("sha1"), 128),
                           "sha256": _text(binary.get("sha256"), 128)})
        return result

    def _listings(self, package: str, edit: str) -> list[dict]:
        value = self._edit_read(package, edit, "/listings")
        _require(type(value) is dict and type(value.get("listings", [])) is list,
                 "The Google Play listings response was refused")
        return [{"language": _text(row.get("language"), 32),
                 "title": _text(row.get("title"), 512),
                 "shortDescription": _text(row.get("shortDescription"), 1024),
                 "fullDescription": _text(row.get("fullDescription"), 8192),
                 "video": _text(row.get("video"), 2048)}
                for row in value.get("listings", [])[:256] if type(row) is dict]

    def _images(self, package: str, edit: str, listings: list[dict]) -> list[dict]:
        result = []
        for listing in listings:
            language = listing.get("language")
            if not language:
                continue
            for image_type in IMAGE_TYPES:
                value = self._edit_read(package, edit, "/listings/" + quote(language, safe="")
                                        + "/" + quote(image_type, safe=""))
                _require(type(value) is dict and type(value.get("images", [])) is list,
                         "The Google Play image response was refused")
                for image in value.get("images", [])[:64]:
                    if type(image) is not dict:
                        continue
                    url = _text(image.get("url"), 2048)
                    result.append({"language": language, "imageType": image_type,
                                   "id": _text(image.get("id"), 256),
                                   "url": url,
                                   "urls": [url] if url else [],
                                   "sha1": _text(image.get("sha1"), 128),
                                   "sha256": _text(image.get("sha256"), 128)})
                    if len(result) >= _MAX_IMAGES:
                        return result
        return result

    def _countries(self, package: str, edit: str, tracks: list[dict]) -> list[str]:
        seen: set[str] = set()
        for track in tracks:
            name = track.get("track")
            if not name:
                continue
            value = self._edit_read(package, edit, "/countryAvailability/" + quote(name, safe=""))
            _require(type(value) is dict, "The Google Play country response was refused")
            codes = []
            for row in (value.get("countries") or [])[:512] if type(value.get("countries")) is list else []:
                if type(row) is dict and _text(row.get("countryCode"), 8):
                    codes.append(row["countryCode"])
            seen.update(codes)
            track["countryAvailability"] = {
                "countries": codes,
                "restOfWorld": bool(value.get("restOfWorld")),
                "syncWithProduction": bool(value.get("syncWithProduction")),
            }
        return sorted(seen)

    def _testers(self, package: str, edit: str, tracks: list[dict]) -> list[dict]:
        result = []
        for track in tracks:
            name = track.get("track")
            if not name:
                continue
            try:
                value = self._edit_read(package, edit, "/testers/" + quote(name, safe=""))
            except PlayApiError as error:
                if error.kind == "not-found":
                    continue
                raise
            _require(type(value) is dict, "The Google Play testers response was refused")
            groups = value.get("googleGroups", [])
            result.append({"track": name,
                           "googleGroups": [group for group in groups[:256] if type(group) is str]
                           if type(groups) is list else []})
        return result

    def _products(self, package: str) -> list[dict]:
        seen_tokens: set[str] = set()
        result, token, pages = [], None, 0
        while pages < 20:
            pages += 1
            query = {"maxResults": "100"}
            if token:
                query["token"] = token
            value = self._publisher(package, "/inappproducts", query=query)
            _require(type(value) is dict and type(value.get("inappproduct", [])) is list,
                     "The Google Play products response was refused")
            for row in value.get("inappproduct", [])[:5000]:
                if type(row) is dict:
                    product = normalize_product(row)
                    if product is not None:
                        result.append(product)
            token = _next_token(value, seen_tokens, maximum=4096, publisher=True)
            if not token:
                break
        return result

    def _subscriptions(self, package: str) -> list[dict]:
        rows: list[dict] = []
        seen_tokens: set[str] = set()
        token = None
        for _ in range(20):
            query = {"pageSize": "1000"}
            if token:
                query["pageToken"] = token
            value = self._publisher(package, "/subscriptions", query=query)
            _require(type(value) is dict and type(value.get("subscriptions", [])) is list,
                     "The Google Play subscriptions response was refused")
            rows.extend(row for row in value.get("subscriptions", [])[:1000] if type(row) is dict)
            token = _next_token(value, seen_tokens, maximum=2048)
            if not token or len(rows) >= 1000:
                break
        result = []
        for row in rows[:1000]:
            if type(row) is not dict:
                continue
            subscription = normalize_subscription(row)
            if subscription is None:
                continue
            product = subscription["productId"]
            for plan in subscription["basePlans"]:
                offers_value = self._publisher(package, "/subscriptions/" + quote(product, safe="")
                                               + "/basePlans/" + quote(plan["basePlanId"], safe="")
                                               + "/offers")
                _require(type(offers_value) is dict
                         and type(offers_value.get("subscriptionOffers", [])) is list,
                         "The Google Play offers response was refused")
                plan["offers"] = [offer for offer in (normalize_offer(item)
                                                      for item in offers_value.get("subscriptionOffers", [])[:256]
                                                      if type(item) is dict) if offer is not None]
                plan["offersAvailable"] = True
                plan["offersError"] = None
            result.append(subscription)
        return result

    def _vitals(self, package: str, now: date) -> dict:
        start = now - timedelta(days=28)
        end = now
        timeline = {
            "aggregationPeriod": "DAILY",
            "startTime": {"year": start.year, "month": start.month, "day": start.day},
            "endTime": {"year": end.year, "month": end.month, "day": end.day},
        }
        result = {}
        for name, definition in REPORTING_METRIC_SETS.items():
            body = {"timelineSpec": timeline, "metrics": list(definition["metrics"]),
                    "dimensions": []}
            try:
                value = self._request("POST", REPORTING_ORIGIN + "/v1beta1/apps/"
                                      + quote(package, safe="") + "/" + definition["resource"] + ":query",
                                      scopes=(REPORTING_SCOPE,), body=body)
                _require(type(value) is dict and type(value.get("rows", [])) is list,
                         "The Google Play vitals response was refused")
            except PlayApiError as error:
                result[name] = {"available": False, "rows": [], "error": error.safe()}
                continue
            rows = normalize_metric_rows(value.get("rows"))
            display_value = None
            for row in sorted(rows, key=lambda r: r.get("startTime") or "", reverse=True):
                for metric in row.get("metrics", []):
                    if metric.get("metric") != "distinctUsers" and metric.get("value") is not None:
                        display_value = _number(metric["value"])
                        break
                if display_value is not None:
                    break
            result[name] = {"available": True, "rows": rows, "value": display_value,
                            "unit": "percent", "error": None}
        return result

    def _anomalies(self, package: str) -> list[dict]:
        value = self._request("GET", REPORTING_ORIGIN + "/v1beta1/apps/"
                              + quote(package, safe="") + "/anomalies",
                              scopes=(REPORTING_SCOPE,))
        _require(type(value) is dict and type(value.get("anomalies", [])) is list,
                 "The Google Play anomalies response was refused")
        result = []
        for row in value.get("anomalies", [])[:1000]:
            if type(row) is not dict:
                continue
            anomaly = normalize_anomaly(row)
            if anomaly is not None:
                result.append(anomaly)
        return result

    def _error_issues(self, package: str) -> list[dict]:
        query = {"orderBy": "errorReportCount desc", "sampleErrorReportLimit": "1"}
        value = self._request("GET", REPORTING_ORIGIN + "/v1beta1/apps/"
                              + quote(package, safe="") + "/errorIssues:search",
                              scopes=(REPORTING_SCOPE,), query=query)
        _require(type(value) is dict and type(value.get("errorIssues", [])) is list,
                 "The Google Play error issues response was refused")
        result = []
        for row in value.get("errorIssues", [])[:1000]:
            if type(row) is not dict:
                continue
            issue = normalize_error_issue(row)
            if issue is not None:
                result.append(issue)
        result.sort(key=lambda item: (item.get("errorReportCount") or 0,
                                      item.get("distinctUsers") or 0), reverse=True)
        return result

    def filter_reviews(self, reviews: list[dict], **filters) -> list[dict]:
        return filter_reviews(reviews, **filters)

    def sort_reviews(self, reviews: list[dict], sort: str = "newest") -> list[dict]:
        return sort_reviews(reviews, sort)

    def review_summary(self, reviews: list[dict]) -> dict:
        return review_summary(reviews)

    def review_page(self, reviews: list[dict], **options) -> dict:
        return review_page(reviews, **options)

    def capability_matrix(self, package_name: str | None = None) -> dict:
        return capability_matrix(package_name)

    def bulk_reports_status(self, bucket: object = None) -> dict:
        return bulk_reports_status(bucket)

    def console_links(self, package_name: str | None = None) -> dict:
        return console_links(package_name)

    def list_products(self, package_name: str, *, max_results: int = 1000,
                      **_) -> list[dict]:
        _require(type(max_results) is int and 0 <= max_results <= 5000,
                 "The product limit was refused")
        return self._products(_package(package_name))[:max_results]

    def list_subscriptions(self, package_name: str, *, max_results: int = 1000,
                           **_) -> list[dict]:
        _require(type(max_results) is int and 0 <= max_results <= 2000,
                 "The subscription limit was refused")
        return self._subscriptions(_package(package_name))[:max_results]

    def vitals(self, package_name: str, *, now: date | None = None, **_) -> dict:
        package = _package(package_name)
        current = now or self._today()
        if isinstance(current, datetime):
            current = current.astimezone(timezone.utc).date() if current.tzinfo else current.date()
        if type(current) is not date:
            raise PlayDashboardError("The Google Play snapshot date was refused")
        return self._vitals(package, current)

    def anomalies(self, package_name: str, **_) -> list[dict]:
        return self._anomalies(_package(package_name))

    def error_issues(self, package_name: str, **_) -> list[dict]:
        return self._error_issues(_package(package_name))

    def snapshot(self, package_name: str, *, now: date | None = None,
                 review_filters: dict | None = None, review_sort: str | None = None,
                 edit_consent: bool = False) -> dict:
        package = _package(package_name)
        current = now or self._today()
        if isinstance(current, datetime):
            current = current.astimezone(timezone.utc).date() if current.tzinfo else current.date()
        if type(current) is not date:
            raise PlayDashboardError("The Google Play snapshot date was refused")
        _require(type(edit_consent) is bool, "The Google Play edit consent was refused")
        review_filters = review_filters or {}
        _require(type(review_filters) is dict, "The review filter was refused")
        warnings: list[str] = []
        edit = None
        if review_filters:
            try:
                filter_reviews([], **review_filters)
            except (PlayDashboardError, ValueError, TypeError) as error:
                _require(False, str(error))
        if review_sort is not None:
            try:
                sort_reviews([], review_sort)
            except (PlayDashboardError, ValueError, TypeError) as error:
                _require(False, str(error))
        temporary = {"created": False, "deleted": False, "consented": edit_consent}
        base = {
            "packageName": package,
            "details": {"available": False, "error": {"kind": "not-run"}},
            "tracks": [], "bundles": [], "apks": [], "listings": [], "images": [],
            "countries": [], "testers": [], "reviews": [],
            "reviewSummary": {"available": False, "error": {"kind": "not-run"}},
            "products": [], "subscriptions": [], "vitals": {},
            "anomalies": [], "errorIssues": [], "warnings": [],
        }
        try:
            if edit_consent:
                try:
                    edit = self._create_edit(package)
                    temporary = {"created": True, "deleted": False, "consented": True}
                except PlayApiError as error:
                    if error.kind in ("auth-unavailable", "transport-unavailable",
                                      "invalid-response", "response-too-large",
                                      "deadline-exceeded"):
                        raise
                    warnings.append("temporary edit: " + error.kind)
            else:
                warnings.append("temporary edit: explicit edit consent was not provided")
            if edit is not None:
                for name, reader, default in (
                    ("details", lambda: self._details(package, edit),
                     {"available": False, "error": {"kind": "unavailable"}}),
                    ("tracks", lambda: self._tracks(package, edit), []),
                    ("bundles", lambda: self._bundles(package, edit), []),
                    ("apks", lambda: self._apks(package, edit), []),
                    ("listings", lambda: self._listings(package, edit), []),
                ):
                    try:
                        base[name] = reader()
                    except PlayApiError as error:
                        base[name] = default
                        if name == "details":
                            base[name] = {"available": False, "error": error.safe()}
                        warnings.append(name + ": " + error.kind)
                try:
                    base["images"] = self._images(package, edit, base["listings"])
                except PlayApiError as error:
                    base["images"] = []
                    warnings.append("images: " + error.kind)
                try:
                    base["countries"] = self._countries(package, edit, base["tracks"])
                except PlayApiError as error:
                    base["countries"] = []
                    warnings.append("countries: " + error.kind)
                try:
                    base["testers"] = self._testers(package, edit, base["tracks"])
                except PlayApiError as error:
                    base["testers"] = []
                    warnings.append("testers: " + error.kind)
                if base["details"].get("available") and base["listings"]:
                    default_language = base["details"].get("defaultLanguage")
                    listing = next((item for item in base["listings"]
                                    if item.get("language") == default_language), base["listings"][0])
                    if type(listing) is dict:
                        base["details"]["title"] = listing.get("title") or package
        finally:
            if edit is not None:
                try:
                    self._delete_edit(package, edit)
                    temporary["deleted"] = True
                except PlayApiError as error:
                    temporary["cleanupError"] = error.safe()
                    warnings.append("Play temporary edit cleanup failed")
        base["reviews"] = []
        try:
            base["reviews"], complete = self._reviews(package)
            if not complete:
                warnings.append("Reviews limited to the first 20 pages returned by Google Play.")
        except PlayApiError as error:
            warnings.append("reviews: " + error.kind)
            base["reviewSummary"] = {"available": False, "error": error.safe()}
        else:
            try:
                selected = filter_reviews(base["reviews"], **(review_filters or {}))
                if review_sort is not None:
                    selected = sort_reviews(selected, review_sort)
                base["reviews"] = selected
                summary = review_summary(selected)
                summary["available"] = True
                summary["complete"] = complete
                base["reviewSummary"] = summary
            except (PlayDashboardError, ValueError) as error:
                _require(False, str(error))
        try:
            base["products"] = self._products(package)
        except PlayApiError as error:
            base["products"] = []
            warnings.append("products: " + error.kind)
        try:
            base["subscriptions"] = self._subscriptions(package)
        except PlayApiError as error:
            base["subscriptions"] = []
            warnings.append("subscriptions: " + error.kind)
        vitals, available, unavailable = {}, [], []
        try:
            vitals = self._vitals(package, current)
        except PlayApiError as error:
            warnings.append("vitals: " + error.kind)
        for name in METRIC_SET_NAMES:
            entry = vitals.get(name)
            if entry is None:
                entry = {"available": False, "rows": [],
                         "error": {"kind": "unavailable"}}
                unavailable.append(name)
            elif not entry.get("available"):
                unavailable.append(name)
                warnings.append(name + ": " + str(entry.get("error", {}).get("kind")
                                                   or "unavailable"))
            else:
                available.append(name)
            base["vitals"][name] = entry
        try:
            base["anomalies"] = self._anomalies(package)
        except PlayApiError as error:
            base["anomalies"] = []
            warnings.append("anomalies: " + error.kind)
        try:
            base["errorIssues"] = self._error_issues(package)
        except PlayApiError as error:
            base["errorIssues"] = []
            warnings.append("errorIssues: " + error.kind)
        base["warnings"] = warnings
        capabilities = capability_matrix(package)
        capabilities["runtime"] = {
            "publisher": {"temporaryEdit": temporary},
            "reporting": {"availableMetrics": available,
                          "unavailableMetrics": unavailable,
                          "partial": bool(unavailable)},
            "partial": bool(warnings),
        }
        capabilities["editSafety"] = {"commitUsed": False, "cleanup": "delete-in-finally"}
        base["capabilities"] = capabilities
        try:
            encoded = json.dumps(base, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            raise PlayApiError("invalid-response", "The Google Play snapshot was refused") from None
        if len(encoded.encode("ascii")) > 8 * 1024 * 1024:
            raise PlayApiError("response-too-large", "The Google Play snapshot was refused")
        return base
