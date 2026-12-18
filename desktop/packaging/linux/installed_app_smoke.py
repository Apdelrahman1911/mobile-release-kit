"""Disposable hosted-VM observation of the ACTUAL installed Desktop app (DEB).

Installs the exact built DEB, launches /usr/bin/mobile-release-kit-desktop as
the ordinary runner account under Xvfb + a private D-Bus session, records the
window, a screenshot and bounded logs, requests a normal close with
WM_DELETE_WINDOW, answers the app's quit confirmation with OK, reopens, closes again, then removes the package.
Observation only: never edits the DEB, never qualifies shipping.
"""
import argparse, hashlib, json, os, shutil, signal, subprocess, sys, tempfile, time, zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
from linux_package_metadata import deb_filename, require_ubuntu_candidate_host

APP = '/usr/bin/mobile-release-kit-desktop'
result = {'schema': 1, 'steps': [], 'shippingQualified': False, 'firstFailure': None}


def step(name, **data):
    result['steps'].append({'name': name, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), **data})


def sh(argv, timeout=600, **kw):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **kw)
    return p.returncode, p.stdout[-20000:], p.stderr[-20000:]


def as_user(user, argv):
    return ['runuser', '-u', user, '--', *argv]


def windows_for(display, pid):
    from Xlib import display as xd, X
    d = xd.Display(display); root = d.screen().root
    pid_atom = d.intern_atom('_NET_WM_PID'); found = []
    def walk(w):
        try:
            prop = w.get_full_property(pid_atom, X.AnyPropertyType)
            if prop and prop.value and int(prop.value[0]) == pid:
                attrs = w.get_attributes()
                if attrs.map_state == X.IsViewable:
                    found.append((w.id, w.get_wm_name() or ''))
            for c in w.query_tree().children: walk(c)
        except Exception:
            pass
    walk(root); d.close(); return found


def close_window(display, wid):
    from Xlib import display as xd, X
    from Xlib.protocol import event
    d = xd.Display(display); w = d.create_resource_object('window', wid)
    try:
        w.set_input_focus(X.RevertToParent, X.CurrentTime)
    except Exception:
        pass
    proto = d.intern_atom('WM_PROTOCOLS'); delete = d.intern_atom('WM_DELETE_WINDOW')
    ev = event.ClientMessage(window=w, client_type=proto, data=(32, [delete, X.CurrentTime, 0, 0, 0]))
    w.send_event(ev, event_mask=X.NoEventMask); d.sync(); d.close()


def send_quit_key(display, wid):
    """Send Ctrl+Q to the app window on bare Xvfb as a fallback if WM_DELETE_WINDOW was missed."""
    from Xlib import display as xd, X, XK
    from Xlib.ext import xtest
    d = xd.Display(display); w = d.create_resource_object('window', wid)
    try:
        w.set_input_focus(X.RevertToParent, X.CurrentTime)
        d.sync()
    except Exception:
        pass
    ctrl = d.keysym_to_keycode(XK.XK_Control_L)
    q_key = d.keysym_to_keycode(XK.XK_q)
    if ctrl and q_key:
        xtest.fake_input(d, X.KeyPress, ctrl); d.sync()
        xtest.fake_input(d, X.KeyPress, q_key); d.sync()
        xtest.fake_input(d, X.KeyRelease, q_key); d.sync()
        xtest.fake_input(d, X.KeyRelease, ctrl); d.sync()
    d.close()


QUIT_TITLE = 'Quit and discard unsaved drafts?'


def click_ok(display, wid):
    """Click the dialog's right-hand OK button (GTK OK/Cancel, no WM on Xvfb)."""
    from Xlib import display as xd, X
    from Xlib.ext import xtest
    d = xd.Display(display); root = d.screen().root
    w = d.create_resource_object('window', wid); g = w.get_geometry()
    pos = w.translate_coords(root, 0, 0)
    x, y = -pos.x + int(g.width * 0.75), -pos.y + g.height - 17
    xtest.fake_input(d, X.MotionNotify, x=x, y=y); d.sync(); time.sleep(0.3)
    xtest.fake_input(d, X.ButtonPress, 1); d.sync(); time.sleep(0.1)
    xtest.fake_input(d, X.ButtonRelease, 1); d.sync(); d.close()
    return {'x': x, 'y': y, 'width': g.width, 'height': g.height}


def _proc_rss_kib(pid):
    try:
        for line in Path(f'/proc/{pid}/status').read_text().splitlines():
            if line.startswith('VmRSS:'):
                return int(line.split()[1])
    except Exception:
        return None
    return None


def session(label, user, home, display, evidence):
    log = open(evidence / f'{label}-app.log', 'wb')
    env = {'PATH': '/usr/bin:/bin', 'HOME': home, 'DISPLAY': display, 'LANG': 'C.UTF-8',
           'XDG_RUNTIME_DIR': f'/tmp/mrk-xdg-{user}', 'WEBKIT_DISABLE_COMPOSITING_MODE': '1'}
    os.makedirs(env['XDG_RUNTIME_DIR'], mode=0o700, exist_ok=True); sh(['chown', user, env['XDG_RUNTIME_DIR']])
    argv = ['runuser', '-u', user, '--', 'env', '-i', *[f'{k}={v}' for k, v in env.items()], 'dbus-run-session', '--', APP]
    t0 = time.monotonic()
    p = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    deadline = time.time() + 60; wins = []
    while time.time() < deadline and p.poll() is None:
        time.sleep(0.4)
        rc, out, _ = sh(['pgrep', '-u', user, '-f', '-x', APP])
        for pid in [int(x) for x in out.split()]:
            wins = windows_for(display, pid)
            if wins: break
        if wins: break
    first_window_ms = round((time.monotonic() - t0) * 1000.0, 1)
    if p.poll() is not None:
        step(f'{label}-launch', exited=True, exitCode=p.returncode); raise RuntimeError(f'{label}: app exited before showing a window')
    if not wins:
        sh(['import', '-display', display, '-window', 'root', str(evidence / f'{label}-no-window.png')])
        raise RuntimeError(f'{label}: no window within 60 s')
    time.sleep(25)
    if p.poll() is not None:
        step(f'{label}-after-start', exitCode=p.returncode); raise RuntimeError(f'{label}: app exited during startup')
    sh(['import', '-display', display, '-window', 'root', str(evidence / f'{label}-running.png')])
    app_pid = int(sh(['pgrep', '-u', user, '-f', '-x', APP])[1].split()[0])
    live_wins = windows_for(display, app_pid) or wins
    rss_kib = _proc_rss_kib(app_pid)
    step(f'{label}-running', windows=[{'id': w, 'title': t} for w, t in live_wins],
         firstWindowMs=first_window_ms, rssKiB=rss_kib,
         rssMiB=(round(rss_kib / 1024.0, 2) if rss_kib is not None else None))
    # The shipped app always asks before quitting. Refresh active windows and retry
    # WM_DELETE_WINDOW every 5 s (with Ctrl+Q fallback after 15 s) in case bare Xvfb drops a ClientMessage.
    dialog = None
    started_close = time.time()
    deadline = started_close + 45
    last_close_at = 0.0
    while dialog is None and time.time() < deadline and p.poll() is None:
        now = time.time()
        if now - last_close_at >= 5.0:
            targets = [w for w, t in (windows_for(display, app_pid) or live_wins) if t != QUIT_TITLE]
            for wid in targets:
                close_window(display, wid)
                if now - started_close >= 15.0:
                    send_quit_key(display, wid)
            last_close_at = now
        time.sleep(0.5)
        dialog = next(((w, t) for w, t in windows_for(display, app_pid) if t == QUIT_TITLE), None)
    clicked = None
    if dialog:
        time.sleep(1)
        sh(['import', '-display', display, '-window', 'root', str(evidence / f'{label}-quit-confirmation.png')])
        clicked = click_ok(display, dialog[0])
    step(f'{label}-quit-confirmation', shown=dialog is not None, clickedOk=clicked)
    exited = False
    for attempt in range(2):
        try:
            p.wait(timeout=30)
            exited = True
            break
        except subprocess.TimeoutExpired:
            if attempt == 0:
                still_dialog = next(((w, t) for w, t in windows_for(display, app_pid) if t == QUIT_TITLE), None)
                if still_dialog:
                    click_ok(display, still_dialog[0])
    if not exited:
        sh(['import', '-display', display, '-window', 'root', str(evidence / f'{label}-close-pending.png')])
    rc, out, _ = sh(['pgrep', '-u', user, '-f', '-x', APP])
    step(f'{label}-close', exitedWithin60s=exited, exitCode=p.returncode if exited else None, remainingAppProcesses=len(out.split()))
    if not exited:
        os.killpg(p.pid, 9); raise RuntimeError(f'{label}: did not exit within 60 s after close and OK')
    if p.returncode != 0:
        raise RuntimeError(f'{label}: app exited with {p.returncode} after quit')
    log.close()


def run_linux_installed_e2e(user, home, display, evidence):
    """Exercise bundled Python engine, Android signing, Secret Service keyring, and crash recovery (#42, #43, #62, #65, #78, #79)."""
    versions_root = Path('/var/lib/mobile-release-kit/versions')
    py_candidates = sorted(p for p in versions_root.rglob('python3') if p.is_file() and os.access(p, os.X_OK))
    zip_candidates = sorted(versions_root.rglob('core.zip'))
    if not py_candidates or not zip_candidates:
        raise RuntimeError(f'Published bundled Python runtime or core.zip missing under {versions_root}')
    py_exe = str(py_candidates[-1])
    core_zip = str(zip_candidates[-1])

    fixture = Path(tempfile.mkdtemp(prefix='mrk-linux-e2e-'))
    sh(['chown', '-R', user, str(fixture)])
    try:
        (fixture / 'android/app/src/main').mkdir(parents=True)
        (fixture / 'release/metadata/android/en-US').mkdir(parents=True)
        (fixture / 'android/app/build.gradle.kts').write_text(
            'plugins { id("com.android.application") }\n'
            'android {\n'
            '    namespace = "com.example.mrklinux"\n'
            '    compileSdk = 35\n'
            '    defaultConfig { applicationId = "com.example.mrklinux"; minSdk = 24; targetSdk = 35; versionCode = 14; versionName = "1.2.14" }\n'
            '}\n', encoding='utf-8'
        )
        (fixture / 'android/settings.gradle.kts').write_text('rootProject.name = "mrklinux"\n', encoding='utf-8')
        (fixture / 'release/version.properties').write_text('VERSION_NAME=1.2.14\nVERSION_CODE=14\n', encoding='utf-8')
        (fixture / 'release/metadata/android/en-US/title.txt').write_text('Northstar Linux E2E\n', encoding='utf-8')
        (fixture / 'release/metadata/android/en-US/short_description.txt').write_text('Compact Linux validation fixture.\n', encoding='utf-8')
        (fixture / 'release/metadata/android/en-US/full_description.txt').write_text('Full description for Linux installed E2E.\n', encoding='utf-8')
        cfg_path = fixture / 'release/mobile-release.json'
        cfg_path.write_text(json.dumps({
            'schemaVersion': 1,
            'version': {'source': 'release/version.properties', 'nameKey': 'VERSION_NAME', 'buildKey': 'VERSION_CODE'},
            'source': {'candidateBranch': 'main', 'productionBranch': 'main'},
            'android': {'enabled': True, 'applicationId': 'com.example.mrklinux', 'identityStatus': 'unverified', 'module': ':android:app', 'variant': 'release'},
            'ios': {'enabled': False},
            'metadata': {'root': 'release/metadata', 'androidLocales': ['en-US'], 'iosLocales': []},
            'services': {'androidFirebase': 'disabled', 'iosFirebase': 'disabled'},
            'projectChecks': {'preflight': [], 'androidArtifact': [], 'iosArtifact': []},
        }, indent=2) + '\n', encoding='utf-8')
        sh(['chown', '-R', user, str(fixture)])
        subprocess.run(as_user(user, ['git', 'init', '-q', str(fixture)]), check=True)
        subprocess.run(as_user(user, ['git', '-C', str(fixture), 'config', 'user.email', 'e2e@example.invalid']), check=True)
        subprocess.run(as_user(user, ['git', '-C', str(fixture), 'config', 'user.name', 'MRK Linux E2E']), check=True)
        subprocess.run(as_user(user, ['git', '-C', str(fixture), 'add', '-A']), check=True)
        subprocess.run(as_user(user, ['git', '-C', str(fixture), 'commit', '-q', '-m', 'fixture initial commit']), check=True)

        driver = fixture / 'run_e2e.py'
        driver.write_text(
            'import json, sys\n'
            'from pathlib import Path\n'
            'sys.path.insert(0, sys.argv[1])\n'
            'root = Path(sys.argv[2])\n'
            'from mobile_release import api\n'
            'from mobile_release.config import parse_key_value_text, release_version_from_values\n'
            'from mobile_release.discovery import discover_project, discover_version_source\n'
            'from mobile_release.direct_store_delivery import CapabilityContext, PlayDirectDelivery\n'
            'caps = api.execute("capabilities", {})\n'
            'assert caps["apiVersion"] == 1 and caps["hostPlatform"] == "linux", caps\n'
            'cat = api.execute("catalog", {})\n'
            'assert isinstance(cat, dict) and cat, "catalog empty"\n'
            'disc = discover_project(root)\n'
            'assert disc.get("android", {}).get("applicationId") == "com.example.mrklinux", disc\n'
            'vs = discover_version_source(root)\n'
            'assert vs.get("versionSource") == "release/version.properties", vs\n'
            'ver = release_version_from_values(parse_key_value_text((root / vs["versionSource"]).read_text("utf-8")),\n'
            '    name_key=vs["versionNameKey"], build_key=vs["versionBuildKey"], ios_enabled=False, source_label="release/version.properties")\n'
            'assert ver.name == "1.2.14" and ver.build == 14, ver\n'
            'cfg = json.loads((root / "release/mobile-release.json").read_text("utf-8"))\n'
            'val = api.execute("config.validate", {"draft": cfg})\n'
            'assert val["valid"] is True, val\n'
            'prev = api.execute("config.preview", {"base": cfg, "draft": cfg})\n'
            'assert isinstance(prev, dict), prev\n'
            'env_req = api.execute("environment.requirements", {"draft": cfg, "platform": "android", "operation": "build"})\n'
            'assert isinstance(env_req, dict) and "requirements" in env_req, env_req\n'
            'play = PlayDirectDelivery(token_provider=lambda: "unused-in-preflight")\n'
            'pf_ok = play.preflight(capability=CapabilityContext(store_uploads_enabled=True, platform_os="linux"), package_name="com.example.mrklinux", track="internal", release_status="draft")\n'
            'assert pf_ok.ready is True, pf_ok\n'
            'pf_prod = play.preflight(capability=CapabilityContext(store_uploads_enabled=True, platform_os="linux"), package_name="com.example.mrklinux", track="production", release_status="completed")\n'
            'assert pf_prod.ready is False and "production-requires-draft-only" in pf_prod.blockers, pf_prod\n'
            'print(json.dumps({"ok": True, "apiVersion": caps["apiVersion"], "versionName": ver.name, "versionCode": ver.build, "configValid": val["valid"], "directDeliveryPreflight": pf_ok.ready}))\n',
            encoding='utf-8'
        )
        sh(['chown', user, str(driver)])
        out = subprocess.run(
            as_user(user, ['env', '-i', 'PATH=/usr/bin:/bin', f'HOME={home}', py_exe, '-I', '-S', '-B', str(driver), core_zip, str(fixture)]),
            check=True, capture_output=True, text=True, timeout=60,
        ).stdout.strip()
        step('installed-engine-e2e', **json.loads(out))

        # Android keystore generation, bundle signing, and jarsigner verification on Linux (#62, #78)
        keytool = shutil.which('keytool')
        jarsigner = shutil.which('jarsigner')
        if keytool and jarsigner:
            ks_path = fixture / 'upload-keystore.jks'
            aab_path = fixture / 'app-release.aab'
            ks_pass = 'MrkLinuxE2ePass123!'
            subprocess.run(as_user(user, [
                keytool, '-genkeypair', '-keystore', str(ks_path), '-storepass', ks_pass, '-keypass', ks_pass,
                '-alias', 'upload', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '365',
                '-dname', 'CN=MRK Linux E2E, O=MRK, C=US',
            ]), check=True, capture_output=True, text=True, timeout=60)
            with zipfile.ZipFile(aab_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr('base/manifest/AndroidManifest.xml', '<manifest package="com.example.mrklinux"/>')
            sh(['chown', user, str(aab_path)])
            subprocess.run(as_user(user, [
                jarsigner, '-keystore', str(ks_path), '-storepass', ks_pass, '-keypass', ks_pass,
                '-sigalg', 'SHA256withRSA', '-digestalg', 'SHA-256', str(aab_path), 'upload',
            ]), check=True, capture_output=True, text=True, timeout=60)
            verify = subprocess.run(as_user(user, [jarsigner, '-verify', '-certs', '-keystore', str(ks_path), str(aab_path)]), check=True, capture_output=True, text=True, timeout=60)
            if 'jar verified' not in (verify.stdout + verify.stderr):
                raise RuntimeError(f'jarsigner verify missing confirmation: {verify.stdout} {verify.stderr}')
            step('linux-android-signing-e2e', keytool=True, jarsignerVerified=True, aabSha256=hashlib.sha256(aab_path.read_bytes()).hexdigest())
        else:
            step('linux-android-signing-e2e', keytool=bool(keytool), jarsigner=bool(jarsigner), skipped=True)

        # Live D-Bus Secret Service check via gnome-keyring-daemon (#43)
        if shutil.which('gnome-keyring-daemon') and shutil.which('dbus-send'):
            kr_script = (
                'gnome-keyring-daemon --replace --foreground --components=secrets >/dev/null 2>&1 &\n'
                'GKD_PID=$!\n'
                'trap "kill $GKD_PID 2>/dev/null || true; wait $GKD_PID 2>/dev/null || true" EXIT\n'
                'OWNER=""\n'
                'for _ in $(seq 1 50); do\n'
                '  if OWNER=$(dbus-send --session --dest=org.freedesktop.DBus --type=method_call --print-reply '
                '/org/freedesktop/DBus org.freedesktop.DBus.GetNameOwner string:org.freedesktop.secrets 2>/dev/null | awk -F\\\" "/string/ {print \\$2}"); then\n'
                '    [ -n "$OWNER" ] && break\n'
                '  fi\n'
                '  sleep 0.1\n'
                'done\n'
                'test -n "$OWNER"\n'
                'dbus-send --session --dest=org.freedesktop.secrets --type=method_call --print-reply '
                '/org/freedesktop/secrets org.freedesktop.Secret.Service.OpenSession string:plain variant:string:"" | grep -q "/org/freedesktop/secrets/session/"\n'
                'echo "SECRET_SERVICE_OK"\n'
            )
            kr_env = ['env', '-i', 'PATH=/usr/bin:/bin', f'HOME={home}', f'XDG_RUNTIME_DIR=/tmp/mrk-xdg-{user}']
            kr_res = subprocess.run(
                as_user(user, [*kr_env, 'dbus-run-session', '--', 'bash', '-euo', 'pipefail', '-c', kr_script]),
                capture_output=True, text=True, timeout=30,
            )
            step('linux-secret-service-e2e', exitCode=kr_res.returncode, verified=('SECRET_SERVICE_OK' in kr_res.stdout))
        else:
            step('linux-secret-service-e2e', skipped=True)

        # Abrupt SIGKILL crash recovery (#65)
        crash_log = open(evidence / 'crash-recovery-app.log', 'wb')
        crash_env = {'PATH': '/usr/bin:/bin', 'HOME': home, 'DISPLAY': display, 'LANG': 'C.UTF-8',
                     'XDG_RUNTIME_DIR': f'/tmp/mrk-xdg-{user}', 'WEBKIT_DISABLE_COMPOSITING_MODE': '1'}
        kp = subprocess.Popen(
            ['runuser', '-u', user, '--', 'env', '-i', *[f'{k}={v}' for k, v in crash_env.items()], 'dbus-run-session', '--', APP],
            stdout=crash_log, stderr=subprocess.STDOUT, start_new_session=True,
        )
        dl = time.time() + 45; wins = []
        while time.time() < dl and kp.poll() is None:
            time.sleep(0.4)
            _, out, _ = sh(['pgrep', '-u', user, '-f', '-x', APP])
            for pid in [int(x) for x in out.split()]:
                wins = windows_for(display, pid)
                if wins: break
            if wins: break
        if not wins:
            raise RuntimeError('crash-recovery: window did not appear before simulated SIGKILL')
        time.sleep(5)
        sh(['pkill', '-9', '-u', user, '-f', '-x', APP])
        try:
            os.killpg(kp.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        kp.wait(timeout=15)
        wait_gone = time.time() + 15
        while time.time() < wait_gone:
            _, out, _ = sh(['pgrep', '-u', user, '-f', '-x', APP])
            if not out.strip():
                break
            time.sleep(0.25)
        crash_log.close()
        session('post-crash-relaunch', user, home, display, evidence)
        step('crash-recovery-e2e', abruptKillRecovered=True, fixtureIntact=cfg_path.exists())
    finally:
        shutil.rmtree(fixture, ignore_errors=True)


def main():
    a = argparse.ArgumentParser(); a.add_argument('--download', type=Path, required=True); a.add_argument('--evidence', type=Path, required=True)
    a = a.parse_args(); assert os.geteuid() == 0 and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
    user = os.environ['SUDO_USER']; home = f'/home/{user}'; ev = a.evidence; ev.mkdir(mode=0o755)
    try:
        require_ubuntu_candidate_host()
        debs = list(a.download.rglob(deb_filename())); assert len(debs) == 1, 'exactly one DEB'
        deb = debs[0]; step('inputs', debSha256=hashlib.sha256(deb.read_bytes()).hexdigest(), bytes=deb.stat().st_size)
        step('host', kernel=os.uname().release, machine=os.uname().machine, osRelease=Path('/etc/os-release').read_text()[:600])
        env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
        sh(['apt-get', 'update'], env=env)
        env['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
        rc, out, err = sh(['apt-get', 'install', '-y', '--no-install-recommends', str(deb.resolve()), 'xvfb', 'python3-xlib', 'imagemagick', 'dbus', 'gnome-keyring', 'libsecret-tools'], timeout=900, env=env)
        (ev / 'install.log').write_text(out + '\n' + err); step('install', exitCode=rc)
        if rc: raise RuntimeError(f'apt-get install of the DEB returned {rc}')
        step('installed', appSha256=hashlib.sha256(Path(APP).read_bytes()).hexdigest())
        cli_env = ['env', '-i', 'PATH=/usr/bin:/bin', f'HOME={home}']
        def cli(*args):
            return subprocess.run(as_user(user, [*cli_env, 'mrk', *args]), check=True,
                                  capture_output=True, text=True, timeout=30).stdout
        if cli('--version').strip() != 'mrk application-observation protocol 1':
            raise RuntimeError('Installed CLI protocol version differs')
        capabilities_text = cli('capabilities', '--json'); (ev / 'capabilities.json').write_text(capabilities_text)
        capabilities = json.loads(capabilities_text)
        if capabilities['protocolVersion'] != 1 or capabilities['serviceTransportImplemented'] is not True:
            raise RuntimeError('Installed CLI transport capability differs')
        step('installed-cli', path='/usr/bin/mrk', protocolVersion=capabilities['protocolVersion'])
        display = ':99'; xvfb = subprocess.Popen(['runuser', '-u', user, '--', 'Xvfb', display, '-screen', '0', '1440x900x24', '-nolisten', 'tcp'])
        time.sleep(3)
        try:
            session('first-launch', user, home, display, ev)
            session('reopen', user, home, display, ev)
            run_linux_installed_e2e(user, home, display, ev)
        finally:
            xvfb.terminate()
        rc, out, err = sh(['apt-get', 'remove', '-y', 'mobile-release-kit-desktop'], env=env)
        (ev / 'remove.log').write_text(out + '\n' + err); step('remove', exitCode=rc, appRemains=Path(APP).exists())
        if rc or Path(APP).exists() or os.path.lexists('/usr/bin/mrk'):
            raise RuntimeError(f"apt-get remove returned {rc}, launcher present={Path(APP).exists()}, CLI present={os.path.lexists('/usr/bin/mrk')}")
    except Exception as e:
        result['firstFailure'] = f'{type(e).__name__}: {e}'
    (ev / 'result.json').write_text(json.dumps(result, indent=2) + '\n'); sh(['chmod', '-R', 'a+rX', str(ev)])
    sys.exit(1 if result['firstFailure'] else 0)


if __name__ == '__main__':
    main()
