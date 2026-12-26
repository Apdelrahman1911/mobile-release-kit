"""Exercise real descendant lifetime through every synchronous preflight caller."""
from __future__ import annotations

import base64
import json
import os
import plistlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import mobile_release
from mobile_release import android, credentials, discovery, ios, local_signing as signing
from mobile_release import preflight as preflight_module
from mobile_release import owned_process as owned
from mobile_release import _command_process as command
from mobile_release.credentials import _run_private
from mobile_release.ios import _run_checked
from mobile_release.owned_process import ProcessError, run_owned
from mobile_release.config import load_config
from mobile_release.errors import ValidationError
from .helpers import ios_config, android_config, write_project
from .ios_entitlement_helpers import profile
from .local_signing_helpers import NativeSigningModel, fictional_signing_profile
from .test_owned_process import original_command_outcomes, all_original_commands_final


@contextmanager
def bounded_commands(mode, heartbeat=None):
    """Real common deadline; never advance cleanup's clock past its endpoint."""
    check = command._Context.check
    issued = []
    def checked(context):
        if (mode == "cancel" and context.role == "O" and heartbeat is not None
                and heartbeat.is_file() and not issued):
            issued.append(True)
            os.kill(os.getpid(), signal.SIGINT)
        return check(context)
    with original_command_outcomes() as outcomes:
        original = command.run_command
        def run(*args, **kwargs):
            kwargs["timeout"] = min(kwargs["timeout"], 10 if mode == "timeout" else 25)
            return original(*args, **kwargs)
        with patch.object(command, "run_command", new=run), patch.object(command._Context, "check", new=checked):
            yield outcomes


@contextmanager
def settled_native_fixture(prefix):
    """Preserve failed/UNKNOWN account and command fixtures for the case owner."""
    root = Path(tempfile.mkdtemp(prefix=prefix)).resolve()
    with original_command_outcomes() as outcomes:
        try:
            yield root
        except BaseException as error:
            if hasattr(error, "add_note"):
                error.add_note(f"preserving native fixture {root}")
            raise
        else:
            if not all_original_commands_final(outcomes):
                raise AssertionError(f"original finality unconfirmed; preserving native fixture {root}")
            shutil.rmtree(root)


class OwnedCallerTests(unittest.TestCase):
    def run_case(self, caller, mode):
        name = tempfile.mkdtemp(prefix="mrk-caller-lifetime-")
        root=Path(name); bin_dir=root/'bin';bin_dir.mkdir()
        ready, heartbeat, stop = (root/name for name in ('ready','heartbeat','stop'))
        code=(f'import os,time;from pathlib import Path;Path({str(ready)!r}).write_text(str(os.getpid()));'
              f'\nhb=Path({str(heartbeat)!r});tmp=Path({str(heartbeat)!r}+".tmp");end=time.monotonic()+30\n'
              f'while not Path({str(stop)!r}).exists() and time.monotonic()<end: tmp.write_text(str(time.monotonic()));os.replace(tmp,hb);time.sleep(.05)')
        child=[sys.executable,'-I','-S','-B','-c',code]
        client=(f'import subprocess,sys,time;from pathlib import Path;subprocess.Popen({child!r},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);'
                f'\nwhile not Path({str(heartbeat)!r}).exists(): time.sleep(.01)\n'
                + ('time.sleep(35)' if mode=='timeout' else f'sys.exit({7 if mode=="failure" else 0})'))
        executable=bin_dir/'xcodebuild';executable.write_text('#!'+sys.executable+'\n'+client);executable.chmod(0o700)
        # Consumer configuration deliberately rejects shell/control bytes.
        # Invoke the real on-disk client, not a multiline -c argument that
        # is invalid before the process-lifetime boundary is reached.
        args=[sys.executable,'-I','-S','-B',str(executable)]
        env={'PATH':str(bin_dir)+':/usr/bin:/bin', 'HOME':str(root), 'LC_ALL':'C'}
        def bounded(argv, **kwargs):
            kwargs['timeout']=15
            return run_owned(argv, **kwargs)
        outcomes = []
        try:
            with patch.dict(os.environ,env,clear=True),patch.object(preflight_module,'run_owned',side_effect=bounded), \
                 bounded_commands(mode, heartbeat) as outcomes:
                if caller=='private':
                    try: result=_run_private(args,environ=env,timeout=15)
                    except ProcessError: self.assertEqual(mode,'timeout')
                    else: self.assertEqual(result.returncode,7 if mode=='failure' else 0)
                elif caller=='ios-build':
                    if mode=='success': _run_checked(args,root,15)
                    else:
                        from mobile_release.errors import ValidationError
                        with self.assertRaises(ValidationError): _run_checked(args,root,15)
                elif caller=='xcode-version':
                    with patch.object(preflight_module, "sys", SimpleNamespace(platform="darwin")):
                        preflight_module._xcode_toolchain_finding()
                elif caller=='xcode-identities':
                    config=load_config(write_project(root/'project',ios_config(),platform='ios'))
                    preflight_module._xcode_application_identities(config,configuration='Debug')
                elif caller=='ios-first-prepare':
                    value=ios_config();value['ios']['prepareCommand']=args
                    config=load_config(write_project(root/'project',value,platform='ios'))
                    # The actual first prepare uses the owned runner. Suppress
                    # only subsequent identity queries to isolate this client.
                    with patch.object(preflight_module, "sys", SimpleNamespace(platform="darwin")),patch.object(preflight_module,'_xcode_application_identities',return_value=(set(),'fixture-stop')):
                        preflight_module._effective_ios_identity_finding(config)
                elif caller=='gradle-identity':
                    config=load_config(write_project(root/'project',android_config()))
                    wrapper=config.root/'gradlew';wrapper.write_text('#!'+sys.executable+'\n'+client);wrapper.chmod(0o700)
                    preflight_module._effective_android_identity_finding(config)
                elif caller=='project-check':
                    value=android_config();value['projectChecks']['preflight']=[args]
                    config=load_config(write_project(root/'project',value))
                    preflight_module.run_project_checks(config,'preflight',environ=env)
                else: self.fail('unknown caller')
            self.assertTrue(ready.is_file() and heartbeat.is_file(),'real descendant never acknowledged startup')
            before=heartbeat.read_text();time.sleep(.12)
            self.assertEqual(heartbeat.read_text(),before)
            self.assertTrue(all_original_commands_final(outcomes))
        finally:
            stop.touch()  # Cooperative fixture only; not a PID/group route.
            if all_original_commands_final(outcomes):
                shutil.rmtree(root)
            else:
                raise AssertionError(f"original command finality unconfirmed; preserving {root}")

    def test_every_entry_reaps_started_descendants_on_success_nonzero_and_timeout(self):
        for caller in ('private','ios-build','xcode-version','xcode-identities','ios-first-prepare','gradle-identity','project-check'):
            for mode in ('success','failure','timeout'):
                with self.subTest(caller=caller,mode=mode): self.run_case(caller,mode)

    # Active-command original-O death is deliberately exercised by the
    # persistent matrix's native-effect before/after crash73 cases: genuine
    # case-worker receipts plus original C fence and fresh account recovery.
    # Do not reintroduce a parallel Popen+marker-PID cleanup authority here.


class BuildDiscoveryCallerTests(unittest.TestCase):
    """Real Git/fictional tool executables, original owners and real descendants."""

    def monitored(self, root, executable, mode, *, before="", after=""):
        ready, heartbeat, stop, cancel_ready = (root / name for name in ("ready", "heartbeat", "stop", "cancel-ready"))
        child = (
            "import os,time\nfrom pathlib import Path\n"
            f"Path({str(ready)!r}).write_text(str(os.getpid()))\n"
            f"hb=Path({str(heartbeat)!r});tmp=Path({str(heartbeat)!r}+'.tmp');end=time.monotonic()+30\n"
            f"while not Path({str(stop)!r}).exists() and time.monotonic()<end:\n"
            " tmp.write_text(str(time.monotonic()));os.replace(tmp,hb);time.sleep(.05)\n"
        )
        script = (
            "#!" + sys.executable + "\nimport os,sys,subprocess,time,json\nfrom pathlib import Path\n"
            + before + "\n"
            + f"worker=subprocess.Popen({[sys.executable, '-I', '-S', '-B', '-c', child]!r},"
            "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
            + f"while not Path({str(heartbeat)!r}).exists(): time.sleep(.01)\n"
            + (f"Path({str(cancel_ready)!r}).write_text('1')\nworker.wait(timeout=35)\n" if mode in {"timeout", "cancel"} else "")
            + ("sys.exit(7)\n" if mode == "failure" else after + "\n")
        )
        executable.write_text(script)
        executable.chmod(0o700)
        return ready, heartbeat, stop

    def observed_absent(self, ready, heartbeat, outcomes):
        self.assertTrue(ready.is_file() and heartbeat.is_file(), "descendant never acknowledged startup")
        observed = heartbeat.read_text()
        time.sleep(.12)
        self.assertEqual(heartbeat.read_text(), observed)
        self.assertTrue(all_original_commands_final(outcomes))

    def finish(self, root, stop, outcomes):
        stop.touch()
        if not all_original_commands_final(outcomes):
            self.fail(f"original command finality unconfirmed; preserving fictional fixture {root}")
        shutil.rmtree(root)

    def test_real_git_discovery_suppresses_hooks_and_explicit_commands_reap_descendants(self):
        for mode in ("success", "failure", "timeout", "cancel"):
            with self.subTest(mode=mode):
                root = Path(tempfile.mkdtemp(prefix="mrk-owned-git-")).resolve()
                home, project = root / "home", root / "project"
                home.mkdir(mode=0o700)
                config = load_config(write_project(project, android_config()))
                hook = root / "fsmonitor"
                ready, heartbeat, stop = self.monitored(root, hook, mode, after="sys.stdout.write('fictional-token\\0')")
                environment = {"PATH": "/opt/homebrew/bin:/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C",
                               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
                outcomes = []
                try:
                    with patch.dict(os.environ, environment, clear=True):
                        with original_command_outcomes() as setup_outcomes:
                            for args in (("init", "-q"), ("add", "."),
                                         ("-c", "user.name=Fictional", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture")):
                                self.assertEqual(run_owned(["git", *args], cwd=project, environ=environment, timeout=20).returncode, 0)
                            baseline = run_owned(["git", "rev-parse", "HEAD", "HEAD^{tree}"],
                                                 cwd=project, environ=environment, capture=True, timeout=20)
                            self.assertEqual(baseline.returncode, 0)
                            head, tree = baseline.stdout.splitlines()
                            self.assertEqual(run_owned(["git", "config", "core.fsmonitor", str(hook)],
                                                       cwd=project, environ=environment, timeout=20).returncode, 0)
                            # Source discovery must suppress even a genuine executable
                            # repository hook, not merely contain it after execution.
                            result = discovery.discover_project(config.root)
                            self.assertEqual((result["git"]["commit"], result["git"]["tree"]), (head, tree))
                            self.assertIs(result["git"]["dirty"], False)
                            self.assertFalse(os.path.lexists(ready))
                            self.assertFalse(os.path.lexists(heartbeat))
                        outcomes.extend(setup_outcomes)

                        # Deliberately opt only this fixture command into the
                        # hook to retain real Git descendant-lifecycle coverage.
                        argv = ["git", "--no-pager", "-c", "core.fsmonitor=" + str(hook),
                                "-c", "core.fsmonitorHookVersion=2", "status", "--porcelain=v1"]
                        with bounded_commands(mode, root / "cancel-ready" if mode == "cancel" else heartbeat) as target_outcomes:
                            if mode == "cancel":
                                with self.assertRaises(KeyboardInterrupt):
                                    run_owned(argv, cwd=project, environ=environment, timeout=25)
                            elif mode == "timeout":
                                with self.assertRaises(ProcessError) as caught:
                                    run_owned(argv, cwd=project, environ=environment, timeout=25)
                                self.assertTrue(caught.exception.dispatched)
                                self.assertTrue(caught.exception.contained)
                                self.assertTrue(caught.exception.cleanup_complete)
                                self.assertFalse(caught.exception.fatal)
                            else:
                                # Git can fall back successfully when its fsmonitor
                                # hook exits7; that is not a Git command exit7.
                                command_result = run_owned(argv, cwd=project, environ=environment, timeout=25)
                                self.assertEqual(command_result.returncode, 0)
                        outcomes.extend(target_outcomes)
                    self.observed_absent(ready, heartbeat, outcomes)
                finally:
                    self.finish(root, stop, outcomes)

    def test_discovery_optional_missing_tool_bounds_and_capability_scrubbing(self):
        with settled_native_fixture("mrk-discovery-inputs-") as root:
            self.assertIsNone(discovery._run(root, [str(root / "absent")]))
            self.assertIsNone(discovery._run(root, [sys.executable, "-I", "-S", "-B", "-c", "raise SystemExit(7)"]))
            with patch.object(discovery, "OUTPUT_LIMIT", 64):
                self.assertIsNone(discovery._run(root, [sys.executable, "-I", "-S", "-B", "-c", 'print("x"*1000)']))
            secrets = {"MOBILE_RELEASE_APPLE_API_KEY_P8_BASE64": "fictional", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fictional",
                       "GOOGLE_APPLICATION_CREDENTIALS": "/fictional/adc", "MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD": "fictional"}
            code = f"import os,json;print(json.dumps([key for key in {list(secrets)!r} if key in os.environ]))"
            with patch.dict(os.environ, secrets, clear=False):
                self.assertEqual(json.loads(discovery._run(root, [sys.executable, "-I", "-S", "-B", "-c", code])), [])

    def test_actual_gradle_and_final_copy_signer_reap_descendants_on_all_outcomes(self):
        for caller in ("gradle", "signer"):
            for mode in ("success", "failure", "timeout", "cancel"):
                with self.subTest(caller=caller, mode=mode):
                    root = Path(tempfile.mkdtemp(prefix="mrk-owned-android-")).resolve()
                    config = load_config(write_project(root / "project", android_config()))
                    binary = root / "bin"
                    binary.mkdir()
                    source = config.root / "app/build/outputs/bundle/release/original.aab"
                    source.parent.mkdir(parents=True)
                    source.write_bytes(b"fictional-unsigned-bundle")
                    copied = config.root / ".mobile-release/build/android/app-release.aab"
                    keystore = root / "fictional-keystore"
                    keystore.write_bytes(b"fictional-keystore")
                    keystore.chmod(0o600)
                    original_key = keystore.stat()
                    original_keystore = (original_key.st_dev, original_key.st_ino,
                                         original_key.st_mode, keystore.read_bytes())
                    signing_values = {"MOBILE_RELEASE_ANDROID_KEYSTORE_PATH": str(keystore),
                                      "MOBILE_RELEASE_ANDROID_KEYSTORE_PASSWORD": "fixture-password",
                                      "MOBILE_RELEASE_ANDROID_KEY_ALIAS": "fixture-alias",
                                      "MOBILE_RELEASE_ANDROID_KEY_PASSWORD": "fixture-key-password"}
                    environment = {"PATH": str(binary) + ":/usr/bin:/bin", "HOME": str(root),
                                   "TMPDIR": str(root), "LC_ALL": "C",
                                   "MOBILE_RELEASE_VERSION_NAME": "9.9.9", "MOBILE_RELEASE_BUILD_NUMBER": "999", **signing_values}
                    wrapper = config.root / "gradlew"
                    if caller == "gradle":
                        before = ("assert sys.argv[1:]==['--no-daemon','--stacktrace',':app:bundleRelease']\n"
                                  "assert os.environ['MOBILE_RELEASE_VERSION_NAME']=='1.2.3'\n"
                                  "assert os.environ['MOBILE_RELEASE_BUILD_NUMBER']=='42'\n"
                                  "assert os.environ['MOBILE_RELEASE_REQUIRE_SIGNING']=='false'")
                        ready, heartbeat, stop = self.monitored(root, wrapper, mode, before=before)
                    else:
                        wrapper.write_text("#!/bin/sh\nexit 0\n")
                        wrapper.chmod(0o700)
                        before = (f"assert Path(sys.argv[-2])==Path({str(copied)!r})\n"
                                  f"assert Path({str(copied)!r}).read_bytes()==Path({str(source)!r}).read_bytes()\n"
                                  "assert sys.argv[1]=='-keystore'\n"
                                  "selected=Path(sys.argv[2])\n"
                                  f"assert selected!=Path({str(keystore)!r})\n"
                                  f"assert selected.parent.parent==Path({str(root)!r})\n"
                                  "assert selected.name=='android-keystore'\n"
                                  "assert selected.is_file() and not selected.is_symlink()\n"
                                  "assert selected.stat().st_mode & 0o777 == 0o600\n"
                                  "assert selected.parent.stat().st_mode & 0o777 == 0o700\n"
                                  f"assert selected.read_bytes()==Path({str(keystore)!r}).read_bytes()==b'fictional-keystore'\n"
                                  "assert '-storepass:env' in sys.argv and '-keypass:env' in sys.argv\n"
                                  "assert 'MOBILE_RELEASE_APPLE_API_KEY_P8_BASE64' not in os.environ\n"
                                  "assert 'ACTIONS_ID_TOKEN_REQUEST_TOKEN' not in os.environ\n"
                                  "assert 'MOBILE_RELEASE_ANDROID_KEYSTORE_PATH' not in os.environ\n"
                                  "assert os.environ['MOBILE_RELEASE_ANDROID_KEY_PASSWORD']=='fixture-key-password'")
                        ready, heartbeat, stop = self.monitored(root, binary / "jarsigner", mode, before=before,
                                                                     after="Path(sys.argv[-2]).write_bytes(b'fictional-final-copy')")
                    calls = []

                    def bounded(argv, **kwargs):
                        calls.append((list(argv), kwargs["timeout"], kwargs["capture"]))
                        self.assertEqual(kwargs["timeout"], 120 if argv[0] == "jarsigner" else 45 * 60)
                        kwargs["timeout"] = 15
                        return run_owned(argv, **kwargs)

                    outcomes = []
                    try:
                        with patch.dict(os.environ, environment, clear=True), patch.object(android, "run_owned", new=bounded), \
                             bounded_commands(mode, root / "cancel-ready" if mode == "cancel" else heartbeat) as outcomes:
                            if mode == "success":
                                result = android.run_android_build(config, signed=caller == "signer")
                                self.assertEqual(result["android-aab"], copied)
                                self.assertEqual(copied.read_bytes(), b"fictional-final-copy" if caller == "signer" else source.read_bytes())
                            else:
                                with self.assertRaises(KeyboardInterrupt if mode == "cancel" else ValidationError):
                                    android.run_android_build(config, signed=caller == "signer")
                        self.observed_absent(ready, heartbeat, outcomes)
                        self.assertEqual(source.read_bytes(), b"fictional-unsigned-bundle")
                        current_key = keystore.stat()
                        self.assertEqual((current_key.st_dev, current_key.st_ino, current_key.st_mode,
                                          keystore.read_bytes()), original_keystore)
                        self.assertEqual(len(calls), 1 if caller == "gradle" else 2)
                        self.assertFalse(calls[0][2])
                        if caller == "signer":
                            self.assertTrue(calls[-1][2])
                            selected = Path(calls[-1][0][2])
                            self.assertFalse(os.path.lexists(selected))
                            self.assertFalse(os.path.lexists(selected.parent))
                    finally:
                        self.finish(root, stop, outcomes)

    def test_actual_ios_prepare_archive_export_discovery_never_executes_git(self):
        for explicit in (False, True):
            with self.subTest(explicit=explicit), settled_native_fixture("mrk-static-ios-discovery-") as root:
                home, private = root / "home", root / "private"
                home.mkdir(mode=0o700)
                private.mkdir(mode=0o700)
                value = ios_config()
                if not explicit:
                    value["ios"].pop("project")
                    value["ios"].pop("scheme")
                value["ios"]["prepareCommand"] = ["fictional-prepare"]
                config = load_config(write_project(root / "project", value, platform="ios"))
                original = config.root / "iosApp/Reader.xcodeproj"
                if explicit:
                    shutil.rmtree(original)  # Configured preparation must create the absent container.
                p12, source = private / "p12", private / "profile"
                p12.write_bytes(b"fictional-p12")
                source.write_bytes(b"fictional-profile")
                p12.chmod(0o600); source.chmod(0o600)
                model = NativeSigningModel(home)
                native_calls = []

                def runner(argv, **kwargs):
                    if Path(argv[0]).name not in {"fictional-prepare", "xcodebuild"}:
                        return model(argv, **kwargs)
                    # The production C/A/W owner still supplies the genuine
                    # scope outcome/fence. Only fictional artifact contents are
                    # projected after that command, never a synthetic receipt.
                    revision = model.revisions
                    result = model(["build"], **kwargs)
                    self.assertEqual(model.revisions, revision + 1)
                    native_calls.append(list(argv))
                    if argv[0] == "fictional-prepare":
                        original.mkdir(parents=True, exist_ok=True)
                        (original / "project.pbxproj").write_text("PRODUCT_BUNDLE_IDENTIFIER = com.example.reader;\n")
                        shared = original / "xcshareddata/xcschemes/Reader.xcscheme"
                        shared.parent.mkdir(parents=True, exist_ok=True)
                        shared.write_text("<Scheme/>")
                    elif "-exportArchive" in argv:
                        export = Path(argv[argv.index("-exportPath") + 1])
                        options = plistlib.loads(Path(argv[argv.index("-exportOptionsPlist") + 1]).read_bytes())
                        self.assertFalse(options["uploadSymbols"])
                        self.assertEqual(options["provisioningProfiles"], {"com.example.reader": profile()["UUID"]})
                        export.mkdir()
                        (export / "fixture.ipa").write_bytes(b"fictional-unvalidated-ipa")
                    else:
                        self.assertIn("MARKETING_VERSION=1.2.3", argv)
                        self.assertIn("CURRENT_PROJECT_VERSION=42", argv)
                        self.assertEqual(kwargs["environ"]["MOBILE_RELEASE_DEFER_EXTERNAL_UPLOADS"], "1")
                        archive = Path(argv[argv.index("-archivePath") + 1])
                        (archive / "dSYMs").mkdir(parents=True)
                        (archive / "dSYMs/fictional").write_bytes(b"fictional-unvalidated-symbols")
                    return result

                with patch.object(ios, "sys", SimpleNamespace(platform="darwin")), \
                     patch.object(credentials, "_run_private", new=runner), \
                     patch.object(credentials, "_authenticated_signing_profile", new=fictional_signing_profile), \
                     patch.object(discovery, "run_owned", side_effect=AssertionError("static discovery executed Git")) as git:
                    with signing.local_signing_lease(home=home) as lease:
                        with credentials._temporary_apple_signing_environment(p12=p12, password="fictional", profile=source,
                                                                            directory=private, lease=lease,
                                                                            project_root=config.root) as env:
                            with patch.dict(os.environ, {"MOBILE_RELEASE_IOS_PROFILE_SPECIFIER": env["MOBILE_RELEASE_IOS_PROFILE_SPECIFIER"]}):
                                result = ios.run_ios_build(config, signed=True, signing_session=lease.active)
                            self.assertEqual(result["ios-ipa"].read_bytes(), b"fictional-unvalidated-ipa")
                            self.assertEqual((result["ios-dsyms"] / "fictional").read_bytes(), b"fictional-unvalidated-symbols")
                            self.assertIsNone(lease.active.state["inflight"])
                git.assert_not_called()
                self.assertEqual(len(native_calls), 3)
                self.assertEqual(model.preferences, model.original)
                self.assertEqual(signing.signing_status(home=home)["status"], "idle")


def _exercise_owned_readback(root: Path, mode: str) -> dict:
    """Real owner/output integration with an inert, exclusive synthetic writer.

    Bundler/Store behavior and P8 authentication are not the subject of this
    fixture. The original command, result, slot, finality, selected bytes, reader
    and cleanup are real and never replaced. Fatal scenarios run in a separate
    original owned interpreter, never poison another test's warm parent.
    """
    from mobile_release import build_inputs as inputs, stores
    from mobile_release.reporting import Finding, Status

    assert mode in {"success", "collision", "reader-close"}
    value = android_config()
    value["ios"] = ios_config()["ios"]
    value["metadata"]["iosLocales"] = ["en-US"]
    config = load_config(write_project(root / "project", value))
    source = root / "adc.json"
    adc = b'{"type":"external_account"}'
    source.write_bytes(adc); source.chmod(0o600)
    p8 = b"fictional selected bytes; not an authentication fixture"
    values = {"GOOGLE_APPLICATION_CREDENTIALS": str(source),
              "MOBILE_RELEASE_ASC_PRIVATE_KEY_P8_BASE64": base64.b64encode(p8).decode("ascii"),
              "MOBILE_RELEASE_ASC_KEY_ID": "ABCDEFGHIJ",
              "MOBILE_RELEASE_ASC_ISSUER_ID": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
    tools = root / "tools"
    (tools / "fastlane").mkdir(parents=True)
    runner = tools / "fastlane/run_lane.rb"
    runner.write_text("# Synthetic writer admission only; never a Store lane.\n")
    (tools / "Gemfile").write_text("# No dependencies are loaded by this fixture.\n")
    bin_dir = root / "bin"; bin_dir.mkdir(mode=0o700)
    script = bin_dir / "bundle"
    # The fixture interpreter and writer use the same Python and user. A macOS
    # framework build can add this encoding hint during interpreter startup.
    encoding_hint = os.environ.get("__CF_USER_TEXT_ENCODING") if sys.platform == "darwin" else None
    script.write_text("#!" + sys.executable + "\n" +
        "import json,os,sys\nfrom pathlib import Path\n"
        "expected=json.loads((Path(__file__).parent/'request.json').read_bytes())\n"
        "assert sys.argv[1:]==expected['argv'][1:]\n"
        "environment=expected['environment']\n"
        "if expected['encoding_hint'] is not None and '__CF_USER_TEXT_ENCODING' in os.environ:\n"
        " environment['__CF_USER_TEXT_ENCODING']=expected['encoding_hint']\n"
        "assert os.getcwd()==expected['cwd'] and dict(os.environ)==environment\n"
        "path=os.environ['MOBILE_RELEASE_PREFLIGHT_READBACK_PATH']\n"
        "try: fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)\n"
        "except FileExistsError: raise SystemExit(23)\n"
        "data=json.dumps(expected['readback'],separators=(',',':')).encode('utf-8')\n"
        "try:\n assert os.write(fd,data)==len(data)\n os.fsync(fd)\n"
        "finally: os.close(fd)\n", encoding="utf-8")
    script.chmod(0o700)
    outputs, calls, reads, read_scopes, injected = [], [], [], [], []
    original_call, original_read, original_close = stores.run_owned, inputs.FiniteScratch.read_output, inputs._FD.close

    def observed_call(argv, **kwargs):
        environment, cwd = kwargs["environ"], kwargs["cwd"]
        assert "__CF_USER_TEXT_ENCODING" not in environment
        platform = argv[-1].removesuffix("_online_preflight")
        assert argv == ("bundle", "exec", "ruby", str(runner), platform + "_online_preflight")
        assert kwargs["capture"] is False and kwargs["timeout"] == 900
        if platform == "android":
            selected = Path(environment["GOOGLE_APPLICATION_CREDENTIALS"])
            assert selected != source and selected.read_bytes() == adc
        else:
            assert base64.b64decode(environment["MOBILE_RELEASE_ASC_PRIVATE_KEY_P8_BASE64"], validate=True) == p8
        path = Path(environment["MOBILE_RELEASE_PREFLIGHT_READBACK_PATH"])
        assert not path.exists() and not path.is_symlink()
        readback = {"schemaVersion": 1, "platform": platform, "appIdentity": "com.example.reader",
                    "buildNumber": 42, "buildUnused": True, "observedAt": "2026-01-01T00:00:00Z"}
        readback.update({"requiredTracks": ["internal", "closed-testing"], "closedTesterAssignmentVerified": True}
            if platform == "android" else {"appStoreAppId": "1234567890", "externalGroup": "External Testers"})
        request = bin_dir / "request.json"
        request.write_text(json.dumps({"argv": list(argv), "cwd": str(cwd), "environment": environment,
                                       "readback": readback, "encoding_hint": encoding_hint}), encoding="utf-8")
        request.chmod(0o600)
        if mode == "collision":
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as target:
                target.write(b"foreign synthetic occupant")
        outputs.append((path, cwd, path.stat() if mode == "collision" else None))
        result = original_call(argv, **kwargs)
        evidence = kwargs["_evidence"]
        outcome = evidence._slot.read()
        assert outcome.original_finality is not None and outcome._engine.phase == "CLOSED"
        assert outcome.run_tool.attempted and outcome.run_tool.retired
        assert outcome.create_w.attempted and outcome.create_w.retired
        assert outcome.result_integrity == "complete" and outcome.termination == "normal-exit"
        assert result.returncode == outcome.returncode == (23 if mode == "collision" else 0)
        calls.append((platform, outcome))
        return result

    def read_output(scratch, role):
        read_scopes.append((scratch, role))
        data = original_read(scratch, role)
        reads.append((role, data))
        return data

    def close(slot):
        selected = False
        if mode == "reader-close" and not injected and outputs and slot.number is not None:
            before, named = os.fstat(slot.number), outputs[0][0].stat()
            selected = (before.st_dev, before.st_ino) == (named.st_dev, named.st_ino)
        original_close(slot)
        if selected:
            injected.append(slot)
            assert slot.number is None
            raise OSError("synthetic original reader close returned then failed")

    with original_command_outcomes() as outcomes, ExitStack() as patches:
        patches.enter_context(patch.dict(os.environ, {"PATH": str(bin_dir) + ":/usr/bin:/bin",
            "HOME": str(root), "TMPDIR": str(root), "LC_ALL": "C", "LANG": "C"}, clear=True))
        patches.enter_context(patch.object(stores, "resolve_tooling_root", return_value=tools))
        patches.enter_context(patch.object(stores, "_complete_tooling_root", return_value=True))
        patches.enter_context(patch.object(stores, "_require_fastlane_bundle", return_value=None))
        # Only cryptographic policy is inert. Selection/custody and outbound
        # bytes remain the real original material, not a fabricated owner.
        patches.enter_context(patch.object(credentials, "_validate_selected_p8",
            return_value=Finding("fixture.p8-policy", Status.PASS, "synthetic policy boundary")))
        patches.enter_context(patch.object(stores, "run_owned", new=observed_call))
        patches.enter_context(patch.object(inputs.FiniteScratch, "read_output", new=read_output))
        patches.enter_context(patch.object(inputs._FD, "close", new=close))
        failure, findings = None, None
        try:
            with inputs.invocation_custody(config.root, mode="online") as invocation:
                with credentials._selected_store_material(config, values=values,
                        platforms=("android", "ios"), invocation=invocation) as material:
                    assert all(item.status is Status.PASS for item in material.validate())
                    source.write_bytes(b"external source changed after selection")
                    findings = stores.online_preflight_findings(config=config, release=config.release_version(),
                        platforms=("android", "ios"), material=material, invocation=invocation)
        except ProcessError as error:
            failure = error
        assert outcomes and all_original_commands_final(outcomes)
        if mode == "success":
            assert failure is None and [item.status for item in findings] == [Status.PASS, Status.PASS]
            assert [platform for platform, _outcome in calls] == ["android", "ios"]
            assert [role for role, _data in reads] == ["android", "ios"]
            assert all(not path.parent.exists() and not cwd.exists() for path, cwd, _old in outputs)
        else:
            assert failure is not None and failure.fatal and findings is None
            assert [platform for platform, _outcome in calls] == ["android"] and not reads
            path, cwd, before = outputs[0]
            assert path.is_file() and not cwd.exists()
            if mode == "collision":
                now = path.stat()
                assert (now.st_dev, now.st_ino, now.st_mode) == (before.st_dev, before.st_ino, before.st_mode)
                assert path.read_bytes() == b"foreign synthetic occupant" and not read_scopes
            else:
                assert len(injected) == len(read_scopes) == 1
                scratch, role = read_scopes[0]
                assert scratch.records[role]["binding_attempted"] and scratch.records[role]["binding"] is None
                # Teardown may not adopt/retry the lost reader result.
                assert json.loads(path.read_bytes())["platform"] == "android"
        assert source.read_bytes() == b"external source changed after selection"
        assert (config.root / ".mobile-release/store").is_dir()
    return {"case": mode, "writers": len(calls), "originalCommandsFinal": True}


class OwnedReadbackNativeTests(unittest.TestCase):
    def exercise(self, mode):
        with settled_native_fixture("mrk-readback-owner-") as root:
            code = ("import json,sys;from pathlib import Path;sys.path[:0]=sys.argv[1:3];"
                    "from unit.test_owned_process_callers import _exercise_owned_readback;"
                    "print(json.dumps(_exercise_owned_readback(Path(sys.argv[3]),sys.argv[4])))")
            result = run_owned([sys.executable, "-I", "-S", "-B", "-c", code,
                str(Path(mobile_release.__file__).resolve().parent.parent), str(Path(__file__).parents[1]), str(root), mode],
                cwd=root, environ={"PATH": "/usr/bin:/bin", "HOME": str(root), "TMPDIR": str(root),
                                   "LC_ALL": "C", "LANG": "C"}, timeout=60, output_limit=64 * 1024)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(json.loads(result.stdout), {"case": mode, "writers": 2 if mode == "success" else 1,
                                                       "originalCommandsFinal": True})

    def test_actual_online_writer_binds_selected_bytes_and_disposes_each_platform(self):
        self.exercise("success")

    def test_actual_exclusive_writer_collision_is_not_adopted_and_stops_next_platform(self):
        self.exercise("collision")

    def test_late_original_read_close_failure_cannot_publish_or_retry_an_output(self):
        self.exercise("reader-close")


if __name__=='__main__':unittest.main()
