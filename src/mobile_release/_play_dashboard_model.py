"""Small, closed normalizers for Google Play dashboard payloads.

Provider payloads are untrusted DATA.  Every helper accepts only the fields the
dashboard renders, caps strings/collections, and ignores unknown fields instead
of reflecting a whole provider object into the UI or logs.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone

MAX_TEXT = 20_000
MAX_SHORT_TEXT = 2_000
MAX_ID = 512
MAX_COLLECTION = 1_000
MAX_NESTED_COLLECTION = 200
MAX_IMAGE_TYPES = 20
IMAGE_TYPES = ("icon", "featureGraphic", "phoneScreenshots", "sevenInchScreenshots",
               "tenInchScreenshots", "tvScreenshots", "tvBanner", "wearScreenshots")
_REVIEW_TEXT = 20_000


def text(value: object, limit: int = MAX_TEXT) -> str | None:
    if type(value) is not str:
        return None
    return value[:max(0, limit)]


def short(value: object, limit: int = MAX_SHORT_TEXT) -> str | None:
    return text(value, limit)


def identifier(value: object) -> str | None:
    value = text(value, MAX_ID)
    return value or None


def integer(value: object) -> int | None:
    if type(value) is int and not isinstance(value, bool):
        return value
    if type(value) is str and value and len(value) <= 24:
        try:
            return int(value, 10)
        except ValueError:
            return None
    return None


def boolean(value: object) -> bool | None:
    return value if type(value) is bool else None


def sequence(value: object, limit: int = MAX_COLLECTION) -> list:
    return list(value[:limit]) if type(value) is list else []


def mapping(value: object) -> dict:
    return value if type(value) is dict else {}


def _items(value: object) -> list[dict]:
    return [item for item in sequence(value) if type(item) is dict]


def _strings(value: object, limit: int = MAX_NESTED_COLLECTION) -> list[str]:
    return [item[:MAX_TEXT] for item in sequence(value, limit) if type(item) is str]


def format_timestamp(value: object) -> str | None:
    """Normalize a Google Timestamp or RFC3339-like string for display."""
    if type(value) is dict:
        seconds = integer(value.get("seconds"))
        if seconds is None:
            return None
        try:
            moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        nanos = integer(value.get("nanos")) or 0
        fraction = f".{nanos:09d}".rstrip("0") if 0 < nanos < 1_000_000_000 else ""
        return moment.strftime("%Y-%m-%dT%H:%M:%S") + fraction + "Z"
    if type(value) is str and 0 < len(value) <= 80:
        candidate = value.strip()
        try:
            datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        except ValueError:
            return candidate
        return candidate
    return None


def format_google_datetime(value: object) -> str | None:
    """Format the civil DateTime object used by Play Reporting queries."""
    if type(value) is not dict:
        return format_timestamp(value)
    year, month, day = integer(value.get("year")), integer(value.get("month")), integer(value.get("day"))
    if not all((year, month, day)):
        return None
    hour, minute, second = (integer(value.get("hours")) or 0, integer(value.get("minutes")) or 0,
                            integer(value.get("seconds")) or 0)
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError):
        return None


def normalize_price(value: object) -> dict | None:
    row = mapping(value)
    if not row:
        return None
    price_micros = text(row.get("priceMicros"), 64)
    currency = text(row.get("currency"), 8)
    if price_micros is None and currency is None:
        return None
    return {"priceMicros": price_micros, "currency": currency}


def normalize_product(value: object) -> dict | None:
    row = mapping(value)
    sku = identifier(row.get("sku"))
    if not sku:
        return None
    listings = {}
    raw_listings = mapping(row.get("listings"))
    for language, item in list(raw_listings.items())[:MAX_NESTED_COLLECTION]:
        if type(language) is not str or type(item) is not dict:
            continue
        listings[language[:64]] = {
            "title": short(item.get("title"), 500),
            "description": text(item.get("description")),
            "benefits": _strings(item.get("benefits"), 20),
        }
    prices = {}
    raw_prices = mapping(row.get("prices"))
    for region, item in list(raw_prices.items())[:MAX_NESTED_COLLECTION]:
        if type(region) is str:
            price = normalize_price(item)
            if price is not None:
                prices[region[:8]] = price
    default_price = normalize_price(row.get("defaultPrice"))
    default_language = short(row.get("defaultLanguage"), 64)
    title = None
    for language, listing in listings.items():
        if default_language is None or language == default_language:
            title = listing.get("title")
            break
    if title is None and listings:
        title = next(iter(listings.values())).get("title")
    display_price = None
    if default_price and default_price.get("priceMicros") is not None:
        try:
            micros = int(default_price["priceMicros"])
            display_price = f"{micros / 1_000_000:.2f}"
        except (TypeError, ValueError):
            display_price = None
    return {
        "sku": sku,
        "productId": sku,
        "packageName": short(row.get("packageName"), 255),
        "title": title or sku,
        "status": short(row.get("status"), 64),
        "purchaseType": short(row.get("purchaseType"), 64),
        "defaultLanguage": default_language,
        "defaultPrice": default_price,
        "price": display_price,
        "currency": default_price.get("currency") if default_price else None,
        "prices": prices,
        "listings": listings,
    }


def normalize_offer(value: object) -> dict | None:
    row = mapping(value)
    offer_id = identifier(row.get("offerId"))
    if not offer_id:
        return None
    phases = []
    for item in _items(row.get("phases"))[:8]:
        phase = {
            "duration": short(item.get("duration"), 64),
            "recurrenceCount": integer(item.get("recurrenceCount")),
            "regionalConfigs": [],
        }
        for config in _items(item.get("regionalConfigs"))[:MAX_NESTED_COLLECTION]:
            phase["regionalConfigs"].append({
                "regionCode": short(config.get("regionCode"), 8),
                "newSubscriberAvailability": boolean(config.get("newSubscriberAvailability")),
            })
        phases.append(phase)
    tags = []
    for item in _items(row.get("offerTags"))[:20]:
        tag = short(item.get("tag"), 50)
        if tag:
            tags.append(tag)
    regional = []
    for item in _items(row.get("regionalConfigs"))[:MAX_NESTED_COLLECTION]:
        regional.append({
            "regionCode": short(item.get("regionCode"), 8),
            "newSubscriberAvailability": boolean(item.get("newSubscriberAvailability")),
        })
    return {
        "offerId": offer_id,
        "productId": identifier(row.get("productId")),
        "basePlanId": identifier(row.get("basePlanId")),
        "state": short(row.get("state"), 64),
        "startTime": format_timestamp(row.get("startTime")),
        "endTime": format_timestamp(row.get("endTime")),
        "offerTags": tags,
        "regionalConfigs": regional,
        "phases": phases,
    }


def normalize_base_plan(value: object) -> dict | None:
    row = mapping(value)
    base_plan_id = identifier(row.get("basePlanId"))
    if not base_plan_id:
        return None
    regional = []
    for item in _items(row.get("regionalConfigs"))[:MAX_NESTED_COLLECTION]:
        regional.append({
            "regionCode": short(item.get("regionCode"), 8),
            "newSubscriberAvailability": boolean(item.get("newSubscriberAvailability")),
        })
    return {
        "basePlanId": base_plan_id,
        "id": base_plan_id,
        "name": base_plan_id,
        "state": short(row.get("state"), 64),
        "regionalConfigs": regional,
        "installmentsBasePlanType": mapping(row.get("installmentsBasePlanType")) or None,
        "autoRenewingBasePlanType": mapping(row.get("autoRenewingBasePlanType")) or None,
        "prepaidBasePlanType": mapping(row.get("prepaidBasePlanType")) or None,
        "offers": [],
    }


def normalize_subscription(value: object) -> dict | None:
    row = mapping(value)
    product_id = identifier(row.get("productId"))
    if not product_id:
        return None
    listings = []
    for item in _items(row.get("listings"))[:MAX_NESTED_COLLECTION]:
        listings.append({
            "languageCode": short(item.get("languageCode"), 64),
            "title": short(item.get("title"), 500),
            "description": text(item.get("description"), 500),
            "benefits": _strings(item.get("benefits"), 20),
        })
    plans = [plan for plan in (normalize_base_plan(item) for item in _items(row.get("basePlans")))
             if plan is not None]
    title = next((listing.get("title") for listing in listings if listing.get("title")), None)
    states = [plan.get("state") for plan in plans if plan.get("state")]
    return {
        "productId": product_id,
        "packageName": short(row.get("packageName"), 255),
        "title": title or product_id,
        "status": states[0] if states else None,
        "listings": listings,
        "basePlanIds": [plan["basePlanId"] for plan in plans],
        "basePlans": plans,
    }


def normalize_metric_value(value: object) -> dict | None:
    row = mapping(value)
    metric = short(row.get("metric"), 200)
    if not metric:
        return None
    decimal = mapping(row.get("decimalValue"))
    return {
        "metric": metric,
        "value": short(decimal.get("value"), 200),
        "confidenceInterval": mapping(row.get("decimalValueConfidenceInterval")) or None,
    }


def normalize_dimension(value: object) -> dict | None:
    row = mapping(value)
    dimension = short(row.get("dimension"), 100)
    if not dimension:
        return None
    raw = (row.get("stringValue") if row.get("stringValue") is not None
           else row.get("int64Value"))
    return {
        "dimension": dimension,
        "value": short(raw, 200),
        "label": short(row.get("valueLabel"), 300),
    }


def normalize_metric_rows(value: object) -> list[dict]:
    rows = []
    for item in _items(value)[:MAX_COLLECTION]:
        rows.append({
            "startTime": format_google_datetime(item.get("startTime")),
            "aggregationPeriod": short(item.get("aggregationPeriod"), 64),
            "dimensions": [dimension for dimension in (normalize_dimension(entry)
                                                       for entry in _items(item.get("dimensions")))
                           if dimension is not None],
            "metrics": [metric for metric in (normalize_metric_value(entry)
                                              for entry in _items(item.get("metrics")))
                        if metric is not None],
        })
    return rows


def normalize_anomaly(value: object) -> dict | None:
    row = mapping(value)
    name = identifier(row.get("name"))
    if not name:
        return None
    timeline = mapping(row.get("timelineSpec"))
    metric = normalize_metric_value(row.get("metric"))
    metric_set = short(row.get("metricSet"), 300)
    start = format_google_datetime(timeline.get("startTime"))
    title = metric["metric"] if metric else (metric_set.rsplit("/", 1)[-1] if metric_set else "Anomaly")
    description = (f"{title} reported {metric['value']}" if metric and metric.get("value")
                   else "A quality metric moved outside its expected range.")
    return {
        "name": name,
        "id": name.rsplit("/", 1)[-1],
        "title": title,
        "description": description,
        "severity": "warning",
        "status": "reported",
        "detectedAt": start,
        "metricSet": metric_set,
        "metric": metric,
        "timelineSpec": {
            "aggregationPeriod": short(timeline.get("aggregationPeriod"), 64),
            "startTime": start,
            "endTime": format_google_datetime(timeline.get("endTime")),
        },
        "dimensions": [dimension for dimension in (normalize_dimension(entry)
                                                   for entry in _items(row.get("dimensions")))
                       if dimension is not None],
    }


def _version(value: object) -> dict | None:
    row = mapping(value)
    code = integer(row.get("versionCode"))
    return {"versionCode": code} if code is not None else None


def _os_version(value: object) -> dict | None:
    row = mapping(value)
    level = integer(row.get("apiLevel"))
    return {"apiLevel": level} if level is not None else None


def normalize_error_issue(value: object) -> dict | None:
    row = mapping(value)
    name = identifier(row.get("name"))
    if not name:
        return None
    annotations = []
    for item in _items(row.get("annotations"))[:20]:
        annotations.append({
            "title": short(item.get("title"), 500),
            "body": text(item.get("body")),
            "category": short(item.get("category"), 200),
        })
    issue_type = short(row.get("type"), 64)
    cause = short(row.get("cause"), 2_000)
    location = short(row.get("location"), 2_000)
    detected = format_timestamp(row.get("lastErrorReportTime"))
    severity = "critical" if issue_type in {"CRASH", "APPLICATION_NOT_RESPONDING"} else "warning"
    return {
        "name": name,
        "id": name.rsplit("/", 1)[-1],
        "title": cause or issue_type or "Error issue",
        "description": location or cause or "",
        "severity": severity,
        "status": "reported",
        "detectedAt": detected,
        "type": issue_type,
        "cause": cause,
        "location": location,
        "errorReportCount": integer(row.get("errorReportCount")),
        "distinctUsers": integer(row.get("distinctUsers")),
        "distinctUsersPercent": short(mapping(row.get("distinctUsersPercent")).get("value"), 100),
        "firstAppVersion": _version(row.get("firstAppVersion")),
        "lastAppVersion": _version(row.get("lastAppVersion")),
        "firstOsVersion": _os_version(row.get("firstOsVersion")),
        "lastOsVersion": _os_version(row.get("lastOsVersion")),
        "lastErrorReportTime": detected,
        "issueUri": short(row.get("issueUri"), 2_000),
        "sampleErrorReports": _strings(row.get("sampleErrorReports"), 20),
        "annotations": annotations,
    }
