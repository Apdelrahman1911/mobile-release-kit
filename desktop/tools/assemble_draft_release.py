"""Collect frozen desktop packages and resume an exact, private GitHub draft."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode

import macos_release_media as mac

REPO = mac.REPOSITORY
API = f"repos/{REPO}"
WORKFLOWS = {
    "macos": "macos-release-linux.yml",
    "linux": "desktop-linux-installer-candidate.yml",
    "windows": "windows-production-qualification.yml",
}
PROTECTED_DRAFT = 460076477


def require(ok, message):
    if not ok:
        raise ValueError(message)


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True, timeout=120)


def api(path, *options):
    return json.loads(gh("api", f"{API}/{path}", *options))


def source():
    sha = os.environ["TARGET_SHA"]
    require(re.fullmatch("[0-9a-f]{40}", sha) and sha == os.environ["GITHUB_SHA"],
            "Dispatch at the target protected main commit")
    version = json.loads(Path("desktop/package.json").read_bytes())["version"]
    mac.image_names(version)
    require(os.environ["TAG"] == f"desktop-v{version}", "Tag must match desktop version")
    return sha, version


def admit_run(platform, run_id, sha):
    require(re.fullmatch("[1-9][0-9]{0,19}", run_id), "Invalid platform run ID")
    run = api(f"actions/runs/{run_id}")
    require(str(run["id"]) == run_id and run["conclusion"] == "success" and run["status"] == "completed"
            and run["head_sha"] == sha and run["head_branch"] == "main"
            and run["event"] in ("push", "workflow_dispatch")
            and run["head_repository"]["full_name"] == REPO and run["repository"]["full_name"] == REPO
            and run["path"] == ".github/workflows/" + WORKFLOWS[platform], f"Unverified {platform} run")
    return str(run["run_attempt"])


def attested(path, workflow, sha):
    gh("attestation", "verify", str(path), "-R", REPO, "--signer-workflow",
       f"{REPO}/.github/workflows/{workflow}", "--source-ref", "refs/heads/main",
       "--source-digest", sha, "--deny-self-hosted-runners")


def packages(platform, root, version, sha, tree, run_id, attempt):
    if platform == "macos":
        manifest = mac.json_data(root / mac.MANIFEST)
        mac.verify_frozen(root, sha, tree, manifest["buildRun"], run_id)
        require(manifest["version"] == version and manifest["carrierAttempt"] == attempt, "Wrong macOS carrier")
        return [root / name for name in (*mac.image_names(version), mac.MANIFEST)]
    if platform == "linux":
        directory = root / "candidate/assembly"
        receipt = mac.json_data(directory / "assembly.json")
        name = f"mobile-release-kit-desktop_{version}-1_amd64.deb"
        require(receipt["artifact"] == name and receipt["sourceCommit"] == sha and receipt["sourceTree"] == tree,
                "Wrong Debian package or source")
        file = directory / name
        require(mac.record(file) == {"bytes": receipt["size"], "sha256": receipt["sha256"]}, "Debian digest mismatch")
        files = [file]
        for meta_name, expected_name in (
            ("rpm-assembly.json", f"mobile-release-kit-desktop-{version}-1.x86_64.rpm"),
            ("portable-assembly.json", f"mobile-release-kit-desktop-{version}-linux-x86_64.tar.gz"),
        ):
            meta_path = directory / meta_name
            if meta_path.is_file():
                meta = mac.json_data(meta_path)
                pkg = directory / expected_name
                require(meta["artifact"] == expected_name and mac.record(pkg) == {"bytes": meta["size"], "sha256": meta["sha256"]},
                        f"Linux secondary package mismatch: {expected_name}")
                files.append(pkg)
        return files
    msi_dir = root / "mrk-msi-build/msi" if (root / "mrk-msi-build/msi").is_dir() else root / "msi"
    binding_path = next(
        (p for p in (root / "mrk-msi-build/binding.json", msi_dir / "binding.json", root / "binding.json") if p.is_file()),
        root / "binding.json",
    )
    binding = mac.json_data(binding_path, 2**20)
    receipt = mac.json_data(msi_dir / "native-build-result.json")
    name = f"MobileReleaseKit-{version}-windows-x64.msi"
    shipping_ok = (
        receipt.get("shippingGate") is True
        or (receipt.get("launchCondition0Removed") is True
            and receipt.get("transformRequired") is False
            and receipt.get("shippingGate") is not False)
    )
    require(binding["sourceCommit"] == sha and binding["sourceTree"] == tree
            and binding["version"] == version and binding["target"] == "x86_64-pc-windows-msvc"
            and shipping_ok, "MSI is not a shipping build of this source")
    file = msi_dir / name
    require(mac.record(file)["sha256"] == receipt["artifacts"][name], "MSI digest mismatch")
    files = [file]
    msix_name = f"MobileReleaseKit-{version}-windows-x64.msix"
    msix_candidates = [root / "msix" / msix_name, root / msix_name]
    for msix_file in msix_candidates:
        if msix_file.is_file():
            report_path = msix_file.parent / "msix-qualification-report.json"
            if report_path.is_file():
                msix_report = mac.json_data(report_path, 256 * 1024)
                known_gaps = msix_report.get("knownGaps")
                if isinstance(known_gaps, list) and len(known_gaps) > 0:
                    # Never attach a non-runnable MSIX with open knownGaps to a release draft.
                    break
            files.append(msix_file)
            break
    return files


def collect(work):
    sha, version = source()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True, timeout=120).strip()
    out = work / "assets"
    out.mkdir(parents=True)
    runs = {}
    for platform, workflow in WORKFLOWS.items():
        run_id = os.environ[platform.upper() + "_RUN"]
        attempt = admit_run(platform, run_id, sha)
        name = {"macos": f"macos-release-frozen-{sha}-{run_id}-{attempt}",
                "linux": f"linux-candidate-{run_id}-attempt-{attempt}",
                "windows": f"windows-real-msi-qualification-{run_id}"}[platform]
        # The Windows producer's artifact name omits the attempt.
        require(platform != "windows" or attempt == "1", "Ambiguous MSI artifact attempt")
        root = work / platform
        gh("run", "download", run_id, "-R", REPO, "-n", name, "-D", str(root))
        if platform == "windows":
            try:
                gh("run", "download", run_id, "-R", REPO, "-n", f"windows-real-msix-{run_id}", "-D", str(root / "msix"))
            except subprocess.CalledProcessError:
                pass
        for file in packages(platform, root, version, sha, tree, run_id, attempt):
            attested(file, workflow, sha)
            file.rename(out / file.name)
        runs[platform] = f"{run_id}/attempts/{attempt}"
    sums = "".join(f"{mac.record(p)['sha256']}  {p.name}\n" for p in sorted(out.iterdir()))
    (out / "SHA256SUMS").write_text(sums)
    template = Path("docs/guides/RELEASE-NOTES-TEMPLATE.md").read_text()
    for key, value in dict(version=version, source=sha, checksums=sums.rstrip(), **runs).items():
        template = template.replace("{{" + key + "}}", value)
    (work / "notes.md").write_text(template)


def inspect_draft(release, tag, sha, body, expected):
    require(release["id"] != PROTECTED_DRAFT and release["draft"] is True and release["tag_name"] == tag
            and release["prerelease"] is True and release["published_at"] is None
            and release["target_commitish"] == sha and release["body"] == body,
            "Existing release differs from the requested draft")
    found = set()
    for asset in release["assets"]:
        name = asset["name"]
        require(name in expected and name not in found and asset["state"] == "uploaded"
                and asset["digest"] == "sha256:" + expected[name], "Existing draft assets differ")
        found.add(name)
    return found


def upload(release_id, file):
    connection = http.client.HTTPSConnection("uploads.github.com", timeout=180)
    try:
        with file.open("rb") as data:
            connection.request("POST", f"/{API}/releases/{release_id}/assets?" + urlencode({"name": file.name}),
                               body=data, headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                               "Content-Type": "application/octet-stream", "Content-Length": str(file.stat().st_size),
                               "User-Agent": "desktop-draft-release"})
            response = connection.getresponse()
            require(response.status == 201, f"Asset upload failed ({response.status})")
    finally:
        connection.close()


def draft(work):
    sha, version = source()
    tag = f"desktop-v{version}"
    require(not any(ref["ref"] == "refs/tags/" + tag for ref in api("git/matching-refs/tags/" + tag)),
            "Target tag already exists")
    out = work / "assets"
    body = (work / "notes.md").read_text()
    expected = {p.name: mac.record(p)["sha256"] for p in out.iterdir()}
    pages = api("releases?per_page=100", "--paginate", "--slurp")
    matches = [r for page in pages for r in page if r["tag_name"] == tag]
    require(len(matches) <= 1, "Ambiguous draft tag")
    if matches:
        release = matches[0]
    else:
        release = api("releases", "-f", f"tag_name={tag}", "-f", f"target_commitish={sha}",
                      "-f", f"name=Mobile Release Kit {version}", "-F", "draft=true",
                      "-F", "prerelease=true", "-f", "make_latest=false", "-f", f"body={body}")
    inspect_draft(release, tag, sha, body, expected)
    path = f"releases/{release['id']}"
    for name in sorted(expected):
        if name not in inspect_draft(api(path), tag, sha, body, expected):
            upload(release["id"], out / name)
    require(inspect_draft(api(path), tag, sha, body, expected) == set(expected), "Incomplete draft upload")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["collect", "draft"])
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    {"collect": collect, "draft": draft}[args.operation](args.work)
