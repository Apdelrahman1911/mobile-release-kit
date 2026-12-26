"""Verify the Store package identity or make one read-only Partner Center query."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
IDENTITY = json.loads((ROOT / "identity.json").read_text(encoding="utf-8"))
STORE = "https://manage.devcenter.microsoft.com"
AUDIENCE = "api://AzureADTokenExchange"
FOUNDATION = "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
UAP = "http://schemas.microsoft.com/appx/manifest/uap/windows10"
UAP5 = "http://schemas.microsoft.com/appx/manifest/uap/windows10/5"
RESCAP = FOUNDATION + "/restrictedcapabilities"


class NoRedirect(HTTPRedirectHandler):
    """Keep credentials on the documented issuer and API hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_json(stage, url, *, bearer=None, form=None):
    headers = {"Accept": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    data = None if form is None else urlencode(form).encode("ascii")
    try:
        with build_opener(NoRedirect()).open(Request(url, data, headers), timeout=20) as reply:
            body = reply.read(1_048_577)
        if len(body) > 1_048_576:
            raise ValueError("response is too large")
        result = json.loads(body)
        if not isinstance(result, dict):
            raise ValueError("response is not a JSON object")
        return result
    except HTTPError as error:
        raise SystemExit(f"{stage} rejected the request (HTTP {error.code}).") from None
    except (URLError, OSError, ValueError):
        raise SystemExit(f"{stage} did not return a usable response.") from None


def required_value(name):
    value = os.environ.get(name, "")
    if not value:
        raise SystemExit(f"Required configuration is missing: {name}.")
    return value


def required_uuid(name):
    try:
        return str(UUID(required_value(name)))
    except ValueError:
        raise SystemExit(f"{name} must contain an Entra GUID.") from None


def require_equal(actual, expected, field):
    if actual != expected:
        raise SystemExit(f"Microsoft Store {field} mismatch.")


def check_manifest(path):
    ns = {"m": FOUNDATION}
    manifest = ET.parse(path).getroot()
    package = manifest.find("m:Identity", ns)
    properties = manifest.find("m:Properties", ns)
    apps = manifest.findall("m:Applications/m:Application", ns)
    if package is None or properties is None or not apps:
        raise SystemExit("MSIX manifest is missing a required element.")
    require_equal(package.get("Name"), IDENTITY["package_name"], "package identity name")
    require_equal(package.get("Publisher"), IDENTITY["publisher"], "publisher")
    require_equal(package.get("ProcessorArchitecture"), "x64", "architecture")
    version = package.get("Version", "")
    if (not re.fullmatch(r"[1-9][0-9]{0,4}(?:\.[0-9]{1,5}){2}\.0", version)
            or any(int(part) > 65535 for part in version.split("."))):
        raise SystemExit("MSIX version must fit Store version limits and end in .0.")
    publisher = IDENTITY["publisher"].encode("utf-16le")
    digest_bits = int.from_bytes(hashlib.sha256(publisher).digest()[:8], "big") << 1
    alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
    publisher_id = "".join(alphabet[(digest_bits >> shift) & 31] for shift in range(60, -1, -5))
    require_equal(f"{package.get('Name')}_{publisher_id}", IDENTITY["package_family_name"], "package family")
    require_equal(properties.findtext("m:PublisherDisplayName", namespaces=ns),
                  IDENTITY["publisher_display_name"], "publisher display name")
    require_equal(properties.findtext("m:DisplayName", namespaces=ns),
                  IDENTITY["display_name"], "display name")
    expected_apps = [
        ("MobileReleaseKit", "MobileReleaseKit.exe", None),
        ("MrkCli", "mrk.exe", "none"),
    ]
    if len(apps) != len(expected_apps):
        raise SystemExit("Microsoft Store manifest must declare only MobileReleaseKit and MrkCli applications.")
    seen_aliases = []
    for app_elem, (expected_id, expected_exe, expected_list_entry) in zip(apps, expected_apps):
        require_equal(app_elem.get("Id"), expected_id, f"{expected_id} application id")
        require_equal(app_elem.get("Executable"), expected_exe, f"{expected_id} entry executable")
        require_equal(app_elem.get("EntryPoint"), "Windows.FullTrustApplication", f"{expected_id} entry point")
        visual = app_elem.find(f"{{{UAP}}}VisualElements")
        if visual is None:
            raise SystemExit(f"MSIX application {expected_id} is missing VisualElements.")
        require_equal(visual.get("AppListEntry"), expected_list_entry, f"{expected_id} AppListEntry")
        app_ext_groups = app_elem.findall("m:Extensions", ns)
        if len(app_ext_groups) != 1 or len(list(app_ext_groups[0])) != 1:
            raise SystemExit(f"MSIX application {expected_id} must declare exactly one execution alias extension.")
        ext = list(app_ext_groups[0])[0]
        require_equal(ext.tag, f"{{{UAP5}}}Extension", f"{expected_id} desktop extension tag")
        require_equal(ext.get("Category"), "windows.appExecutionAlias", f"{expected_id} desktop extension category")
        require_equal(ext.get("Executable"), expected_exe, f"{expected_id} alias executable")
        require_equal(ext.get("EntryPoint"), "Windows.FullTrustApplication", f"{expected_id} alias entry point")
        aliases = ext.findall(f"{{{UAP5}}}AppExecutionAlias/{{{UAP5}}}ExecutionAlias")
        require_equal([a.get("Alias") for a in aliases], [expected_exe], f"{expected_id} execution alias")
        seen_aliases.append((expected_exe, aliases[0].get("Alias")))
    require_equal(seen_aliases, [("MobileReleaseKit.exe", "MobileReleaseKit.exe"), ("mrk.exe", "mrk.exe")], "desktop execution aliases")
    if len(manifest.findall(".//m:Extensions", ns)) != len(expected_apps):
        raise SystemExit("Unexpected package-level Extensions element in MSIX manifest.")
    capabilities = manifest.find("m:Capabilities", ns)
    declarations = [] if capabilities is None else [
        (item.tag, item.get("Name")) for item in capabilities
    ]
    require_equal(declarations, [(f"{{{RESCAP}}}Capability", "runFullTrust")], "capabilities")
    print("Microsoft Store manifest identity verified.")


def check_listing(path):
    listing = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(listing, dict):
        raise SystemExit("Store listing draft must be a JSON object.")
    require_equal(listing.get("schema_version"), 1, "listing schema version")
    require_equal(listing.get("submission_enabled"), False, "submission gate")
    require_equal(listing.get("product_id"), IDENTITY["product_id"], "listing product ID")
    require_equal(listing.get("package_name"), IDENTITY["package_name"], "listing package name")
    require_equal(listing.get("title"), IDENTITY["display_name"], "listing title")
    short_description = listing.get("short_description", "")
    if not isinstance(short_description, str) or not (1 <= len(short_description) <= 200):
        raise SystemExit("Store listing short_description must be 1..200 characters.")
    description = listing.get("description", "")
    if not isinstance(description, str) or not (20 <= len(description) <= 10_000):
        raise SystemExit("Store listing description must be 20..10000 characters.")
    features = listing.get("features")
    if (not isinstance(features, list) or not (1 <= len(features) <= 20)
            or not all(isinstance(item, str) and 1 <= len(item) <= 200 for item in features)):
        raise SystemExit("Store listing features must contain 1..20 items of 1..200 characters.")
    for field in ("support_url", "privacy_policy_url"):
        value = listing.get(field, "")
        if not isinstance(value, str) or urlsplit(value).scheme != "https" or not urlsplit(value).netloc:
            raise SystemExit(f"Store listing {field} must be an HTTPS URL.")
    disclosures = listing.get("platform_disclosures")
    if not isinstance(disclosures, list) or not disclosures or not all(isinstance(d, str) and d.strip() for d in disclosures):
        raise SystemExit("Store listing platform_disclosures must be a non-empty string list.")
    checklist = listing.get("pre_submission_checklist")
    if not isinstance(checklist, list) or not checklist or not all(isinstance(c, str) and c.strip() for c in checklist):
        raise SystemExit("Store listing pre_submission_checklist must be a non-empty string list.")
    print("Microsoft Store listing draft verified (submission disabled).")


def github_assertion():
    url = required_value("ACTIONS_ID_TOKEN_REQUEST_URL")
    if urlsplit(url).scheme != "https":
        raise SystemExit("GitHub OIDC endpoint must use HTTPS.")
    separator = "&" if urlsplit(url).query else "?"
    result = request_json("GitHub OIDC", url + separator + urlencode({"audience": AUDIENCE}),
                          bearer=required_value("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
    assertion = result.get("value")
    if not isinstance(assertion, str) or not assertion:
        raise SystemExit("GitHub OIDC returned no assertion.")
    return assertion


def verify_cli(executable, product_id, tenant, client, assertion):
    seller_id = required_value("MICROSOFT_SELLER_ID")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", seller_id) or int(seller_id) > 2_147_483_647:
        raise SystemExit("MICROSOFT_SELLER_ID must contain a valid numeric seller ID.")
    env = os.environ.copy()
    for name in ("MICROSOFT_CLIENT_SECRET", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
                 "ACTIONS_ID_TOKEN_REQUEST_URL", "MSSTORE_CLIENT_ASSERTION",
                 "MSSTORE_CLIENT_ASSERTION_FILE"):
        env.pop(name, None)
    env["MSSTORE_CLIENT_ASSERTION"] = assertion

    def invoke(*arguments):
        # CLI diagnostics can include account metadata. Record only the exit status.
        try:
            return subprocess.run([str(executable), *arguments], env=env, timeout=60,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, check=False).returncode
        except (OSError, subprocess.TimeoutExpired):
            return -1

    if invoke("settings", "--enableTelemetry", "false") != 0:
        raise SystemExit("Microsoft Store CLI telemetry configuration failed.")
    if invoke("reconfigure", "--tenantId", tenant, "--clientId", client,
              "--sellerId", seller_id, "--clientAssertion") != 0:
        raise SystemExit("Microsoft Store CLI authentication failed.")
    if invoke("apps", "get", product_id) != 0:
        raise SystemExit("Microsoft Store CLI could not read the application.")
    print("Microsoft Store CLI read-only application check passed.")


def check_access(cli):
    product_id = required_value("MICROSOFT_STORE_PRODUCT_ID")
    require_equal(product_id, IDENTITY["product_id"], "configured product ID")
    tenant = required_uuid("MICROSOFT_TENANT_ID")
    client = required_uuid("MICROSOFT_CLIENT_ID")
    auth_mode = os.environ.get("MICROSOFT_AUTH_MODE", "") or "oidc"
    if cli and (auth_mode != "oidc" or os.environ.get("GITHUB_ACTIONS") != "true"):
        raise SystemExit("The CLI check requires OIDC on a disposable GitHub Actions runner.")
    form = {"client_id": client, "grant_type": "client_credentials"}
    assertion = None
    if auth_mode == "oidc":
        assertion = github_assertion()
        form.update(scope=STORE + "/.default", client_assertion=assertion,
                    client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        endpoint = "v2.0/token"
    elif auth_mode == "client-secret":
        form.update(resource=STORE, client_secret=required_value("MICROSOFT_CLIENT_SECRET"))
        endpoint = "token"
    else:
        raise SystemExit("MICROSOFT_AUTH_MODE must be oidc or client-secret.")
    token = request_json("Entra token exchange",
                         f"https://login.microsoftonline.com/{tenant}/oauth2/{endpoint}", form=form)
    access_token = token.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise SystemExit("Entra did not return an access token.")
    app = request_json("Microsoft Store application read",
                       f"{STORE}/v1.0/my/applications/{product_id}", bearer=access_token)
    for api_field, identity_field in (
        ("id", "product_id"),
        ("packageIdentityName", "package_name"),
        ("packageFamilyName", "package_family_name"),
        ("publisherName", "publisher"),
    ):
        require_equal(app.get(api_field), IDENTITY[identity_field], api_field)
    print("Partner Center access and registered application identity verified (read-only).")
    if cli:
        verify_cli(cli, product_id, tenant, client, assertion)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    manifest = commands.add_parser("manifest")
    manifest.add_argument("path", nargs="?", type=Path, default=ROOT / "AppxManifest.xml")
    listing = commands.add_parser("listing")
    listing.add_argument("path", nargs="?", type=Path, default=ROOT / "listing-draft.json")
    access = commands.add_parser("access")
    access.add_argument("--cli", type=Path, help="Pinned Microsoft Store CLI on a disposable runner")
    options = parser.parse_args()
    if options.command == "manifest":
        check_manifest(options.path)
    elif options.command == "listing":
        check_listing(options.path)
    else:
        check_access(options.cli)
