"""Disposable hosted-VM upgrade, remove and purge of the ACTUAL built DEB (#41 groundwork).

No earlier Linux package has been published, so the "prior" package is the exact
built DEB repackaged byte-for-byte at a LOWER Debian revision (control Version only;
data and maintainer scripts unchanged). That exercises the real apt upgrade path
(prerm/postrm "upgrade", new postinst configure revalidating the existing runtime
publication) into the actual shipped artifact, but not a change of runtime between
two releases; the first published Linux DEB becomes the real N-1 for #41.

Sequence, as the ordinary runner account under Xvfb for every GUI step:
  1. apt install the prior package; launch, close (quit confirmation OK).
  2. Seed a preservation marker in the app's real data folder; hash all user data.
  3. apt install the built DEB (upgrade); verify version, CLI, user data, runtime record.
  4. Launch the upgraded app, close; marker still intact.
  5. apt remove: launcher and CLI gone, user data kept, runtime record retained.
  6. apt purge: package unknown to dpkg, user data kept, runtime record retained
     (published versions are never reclaimed by maintainer scripts; see debian/README.md).
Observation only: never edits the built DEB, never qualifies shipping.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parents[1] / 'tools'))
import installed_app_smoke as A  # noqa: E402
from linux_package_metadata import PACKAGE, deb_filename, deb_version, require_ubuntu_candidate_host  # noqa: E402
from smoke_ubuntu_candidate import snapshot  # noqa: E402

RUNTIME = Path('/var/lib/mobile-release-kit')
IDENTIFIER = 'dev.mobile-release-kit.desktop'
MARKER = 'ci-upgrade-preservation-marker.json'


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def tree_hashes(root):
    if not root.exists():
        return {}
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob('*')) if p.is_file() and not p.is_symlink()}


def package_state():
    rc, out, _ = A.sh(['dpkg-query', '-W', '-f=${db:Status-Abbrev}|${Version}', PACKAGE])
    return out.strip() if rc == 0 else None


def apt(ev, label, args, env):
    rc, out, err = A.sh(['apt-get', '-y', *args], timeout=900, env=env)
    (ev / f'{label}.log').write_text(out + '\n' + err)
    A.step(label, exitCode=rc, packageState=package_state())
    need(rc == 0, f'{label}: apt-get returned {rc}')


def main():
    a = argparse.ArgumentParser(); a.add_argument('--download', type=Path, required=True); a.add_argument('--evidence', type=Path, required=True)
    a = a.parse_args(); need(os.geteuid() == 0 and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted', 'disposable hosted runner as root required')
    user = os.environ['SUDO_USER']; home = Path(f'/home/{user}'); ev = a.evidence; ev.mkdir(mode=0o755)
    data_dirs = [home / '.local/share' / IDENTIFIER, home / '.config' / IDENTIFIER]
    A.result.update(scope='upgrade-remove-purge', priorIsRepackagedBuiltDeb=True)
    xvfb = None
    try:
        require_ubuntu_candidate_host()
        debs = list(a.download.rglob(deb_filename())); need(len(debs) == 1, 'exactly one DEB')
        deb = debs[0].resolve(); current = deb_version(); prior = current.rsplit('-', 1)[0] + '-0~ciprior1'
        rc, _, _ = A.sh(['dpkg', '--compare-versions', prior, 'lt', current]); need(rc == 0, 'prior version must sort lower')
        work = Path(os.environ.get('RUNNER_TEMP', '/tmp')) / 'mrk-upgrade-work'; work.mkdir(mode=0o700)
        tree = work / 'prior-root'
        need(A.sh(['dpkg-deb', '-R', str(deb), str(tree)])[0] == 0, 'dpkg-deb -R failed')
        control = (tree / 'DEBIAN/control').read_text()
        need(f'\nVersion: {current}\n' in control, 'control Version differs from the built version')
        (tree / 'DEBIAN/control').write_text(control.replace(f'\nVersion: {current}\n', f'\nVersion: {prior}\n'))
        prior_deb = work / f'{PACKAGE}_{prior}_amd64.deb'
        rc, out, err = A.sh(['dpkg-deb', '--root-owner-group', '-b', str(tree), str(prior_deb)])
        need(rc == 0, f'dpkg-deb -b failed: {err[-400:]}')
        shutil.rmtree(tree)
        digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        def members(p):
            # mode, owner/group, size, path of every data member (timestamps excluded)
            proc = subprocess.run(['dpkg-deb', '-c', str(p)], capture_output=True, text=True, timeout=120)
            need(proc.returncode == 0, 'dpkg-deb -c failed')
            return sorted((f[0], f[1], f[2], f[5]) for f in (line.split(None, 5) for line in proc.stdout.splitlines() if line.strip()))
        same = members(deb) == members(prior_deb)
        A.step('inputs', builtDeb=deb.name, builtSha256=digest(deb), builtVersion=current,
               priorDeb=prior_deb.name, priorSha256=digest(prior_deb), priorVersion=prior, dataMembersIdentical=same)
        need(same, 'repackaged prior differs from the built DEB beyond its version')
        A.step('host', kernel=os.uname().release, machine=os.uname().machine)
        env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', PATH='/usr/sbin:/usr/bin:/sbin:/bin')
        A.sh(['apt-get', 'update'], env=env)
        need(not RUNTIME.exists() and package_state() is None, 'runner must start without the package')

        # 1. Prior package, first launch.
        apt(ev, 'install-prior', ['install', '--no-install-recommends', str(prior_deb), 'xvfb', 'python3-xlib', 'imagemagick', 'dbus'], env)
        need(package_state() == f'ii |{prior}', 'prior package not installed')
        display = ':99'; xvfb = subprocess.Popen(['runuser', '-u', user, '--', 'Xvfb', display, '-screen', '0', '1440x900x24', '-nolisten', 'tcp'])
        time.sleep(3)
        A.session('prior-launch', user, str(home), display, ev)
        runtime_prior = snapshot(RUNTIME); need(runtime_prior, 'no runtime publication after prior install')

        # 2. Seed user data the way a user would leave it: a file in the app's own data folder.
        data = data_dirs[0]
        A.sh(['runuser', '-u', user, '--', 'mkdir', '-p', str(data)])
        A.sh(['runuser', '-u', user, '--', 'sh', '-c', f'printf %s \'{{"marker":"mrk-deb-upgrade-preservation","schema":1}}\' > "{data / MARKER}"'])
        need((data / MARKER).is_file(), 'marker not written')
        seeded = {str(d): tree_hashes(d) for d in data_dirs}
        (ev / 'user-data-seeded.json').write_text(json.dumps(seeded, indent=2) + '\n')
        A.step('user-data-seeded', files=sum(len(v) for v in seeded.values()), markerSha256=seeded[str(data)][MARKER])

        # 3. Upgrade to the actual built DEB.
        apt(ev, 'upgrade', ['install', '--no-install-recommends', str(deb)], env)
        need(package_state() == f'ii |{current}', 'upgrade did not install the built version')
        after = {str(d): tree_hashes(d) for d in data_dirs}
        (ev / 'user-data-after-upgrade.json').write_text(json.dumps(after, indent=2) + '\n')
        need(after == seeded, 'user data changed by the upgrade')
        runtime_upgraded = snapshot(RUNTIME)
        (ev / 'runtime-prior.json').write_text(json.dumps(runtime_prior, indent=2) + '\n')
        (ev / 'runtime-after-upgrade.json').write_text(json.dumps(runtime_upgraded, indent=2) + '\n')
        same_leaves = all(runtime_upgraded.get(k) == v for k, v in runtime_prior.items() if v['sha256'] is not None)
        need(same_leaves and set(runtime_prior) <= set(runtime_upgraded), 'runtime publication not revalidated unchanged')
        A.step('upgraded', userDataUnchanged=True, runtimeRecordsRetained=len(runtime_prior), runtimeLeavesIdentical=same_leaves,
               appSha256=hashlib.sha256(Path(A.APP).read_bytes()).hexdigest())
        cli_env = ['env', '-i', 'PATH=/usr/bin:/bin', f'HOME={home}']
        def cli(*args):
            p = subprocess.run(A.as_user(user, [*cli_env, 'mrk', *args]), capture_output=True, text=True, timeout=30)
            return p.returncode, p.stdout
        rc, version = cli('--version'); need(rc == 0 and version.strip() == 'mrk application-observation protocol 1', 'upgraded CLI version differs')
        rc, caps = cli('capabilities', '--json'); need(rc == 0, 'capabilities failed')
        (ev / 'capabilities-after-upgrade.json').write_text(caps)
        status_rc, status = cli('status', '--json')
        (ev / 'status-after-upgrade.json').write_text(status)
        A.step('upgraded-cli', version=version.strip(), statusExitCode=status_rc)
        need(status_rc == 3, f'mrk status --json expected default-deny exit 3, got {status_rc}')

        # 4. Launch the upgraded app.
        A.session('upgraded-launch', user, str(home), display, ev)
        xvfb.terminate(); xvfb = None
        need(tree_hashes(data).get(MARKER) == seeded[str(data)][MARKER], 'marker changed by the upgraded app')

        # 5. Remove.
        apt(ev, 'remove', ['remove', PACKAGE], env)
        need(not Path(A.APP).exists() and not os.path.lexists('/usr/bin/mrk'), 'launcher or CLI left after remove')
        need(tree_hashes(data).get(MARKER) == seeded[str(data)][MARKER], 'marker changed by remove')
        runtime_removed = snapshot(RUNTIME)
        need(set(runtime_upgraded) <= set(runtime_removed), 'remove reclaimed runtime records')
        A.step('removed', packageState=package_state(), userDataMarkerKept=True, runtimeRecordsRetained=len(runtime_removed))

        # 6. Purge.
        apt(ev, 'purge', ['purge', PACKAGE], env)
        need(package_state() is None or package_state().startswith('un'), 'package still known after purge')
        need(not Path('/usr/lib/mobile-release-kit').exists() or not any(Path('/usr/lib/mobile-release-kit').rglob('*')), 'package files left after purge')
        need(tree_hashes(data).get(MARKER) == seeded[str(data)][MARKER], 'marker changed by purge')
        runtime_purged = snapshot(RUNTIME)
        (ev / 'runtime-after-purge.json').write_text(json.dumps(runtime_purged, indent=2) + '\n')
        need(set(runtime_upgraded) <= set(runtime_purged), 'purge reclaimed runtime records')
        A.step('purged', packageState=package_state(), userDataFilesKept=len(tree_hashes(data)),
               runtimeRecordsRetained=len(runtime_purged), note='published runtimes are retained by design (debian/README.md)')
    except Exception as e:
        A.result['firstFailure'] = f'{type(e).__name__}: {e}'
    finally:
        if xvfb is not None:
            xvfb.terminate()
    (ev / 'result.json').write_text(json.dumps(A.result, indent=2) + '\n'); A.sh(['chmod', '-R', 'a+rX', str(ev)])
    sys.exit(1 if A.result['firstFailure'] else 0)


if __name__ == '__main__':
    main()
