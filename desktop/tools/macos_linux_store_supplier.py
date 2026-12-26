#!/usr/bin/env python3
"""Cross-build, sign, probe and receipt the macOS Store runtime (Ruby 3.3.14 + Fastlane) on ubuntu-24.04.

Produces the same private, offline, relocatable Store runtime component as
`build_macos_store_runtime.sh` + `macos_store_signing.py`, using `ios-on-linux`
clang-18/lld against the Apple CLT SDK and `rcodesign` (Developer ID Application)
on ubuntu-24.04. The `macos-26` runner only runs strict `/usr/bin/codesign --verify`
and the unchanged `verify_macos_store_runtime.rb` runtime probes.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "desktop/tools"
TARGET = "aarch64-apple-darwin"
ARCH = "arm64"
RUBY_API = "3.3.0"
RUBY_VERSION = "3.3.14"
BUNDLER_VERSION = "4.0.16"
MACOS_PLATFORM = "arm64-darwin-25"
DARWIN_HOST = "aarch64-apple-darwin25"
TARGET_SPECS = {
    "aarch64-apple-darwin": {
        "target": "aarch64-apple-darwin",
        "arch": "arm64",
        "clang_arch": "arm64",
        "macos_platform": "arm64-darwin-25",
        "darwin_host": "aarch64-apple-darwin25",
        "cross_compiling": "arm64-darwin25",
        "openssl_target": "darwin64-arm64-cc",
        "coroutine": "arm64",
        "cpu_re": r'CONFIG\["(?:target|host)_cpu"\]\s*=\s*"(?:arm64|aarch64)"',
    },
    "x86_64-apple-darwin": {
        "target": "x86_64-apple-darwin",
        "arch": "x86_64",
        "clang_arch": "x86_64",
        "macos_platform": "x86_64-darwin-25",
        "darwin_host": "x86_64-apple-darwin25",
        "cross_compiling": "x86_64-darwin25",
        "openssl_target": "darwin64-x86_64-cc",
        "coroutine": "amd64",
        "cpu_re": r'CONFIG\["(?:target|host)_cpu"\]\s*=\s*"x86_64"',
    },
}
LINUX_WORKFLOW = "Apdelrahman1911/mobile-release-kit/.github/workflows/macos-release-linux.yml"
MAGICS = {
    b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
}


def need(ok: bool, code: str) -> None:
    if not ok:
        raise SystemExit("refused: " + code)


def sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def load(name: str, filename: str):
    path = TOOLS / filename
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_modules():
    signing = load("_mrk_linux_store_signing", "macos_store_signing.py")
    stager = load("_mrk_linux_store_stager", "stage_macos_installed.py")
    matcher = load("_mrk_linux_store_matcher", "macos_cpython_orchestrator.py")
    helper = load("_mrk_linux_store_helper", "macos_android_helper_package.py")
    return signing, stager, matcher, helper


def identity_files(stager):
    producer = (ROOT / "desktop/packaging/macos-install-producer-signing.profile").read_bytes()
    service = (ROOT / "desktop/packaging/macos-android-service-signing.profile").read_bytes()
    entitlements = (ROOT / "desktop/packaging/macos-empty-entitlements.plist").read_bytes()
    selection = stager.packaging_signing_data(producer, service)
    need(sha(entitlements) == stager.SIGNED_ENTITLEMENTS_SHA256, "empty-entitlements-pin")
    return selection, producer, service, entitlements


def run_checked(argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
                timeout: int = 1800, label: str = "cmd") -> subprocess.CompletedProcess[bytes]:
    done = subprocess.run(argv, cwd=str(cwd) if cwd else None, env=env,
                          capture_output=True, timeout=timeout, check=False)
    if done.returncode != 0:
        sys.stderr.write(f"=== {label} failed (rc={done.returncode}) ===\n")
        sys.stderr.write((done.stdout + done.stderr).decode("utf-8", "replace")[-8000:] + "\n")
        raise SystemExit("refused: " + label)
    return done


def is_macho(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    with path.open("rb") as f:
        return f.read(4) in MAGICS


def pack_runtime_tar(runtime_dir: Path, archive_path: Path) -> list[dict]:
    """Pack runtime/ deterministically with sorted paths, ordinary files/dirs only."""
    rows: list[dict] = []
    entries = [runtime_dir, *sorted(runtime_dir.rglob("*"))]
    with tarfile.open(archive_path, "w:gz", dereference=False) as tf:
        for path in entries:
            info = path.lstat()
            need(not path.is_symlink() and (path.is_dir() or path.is_file()),
                 f"nonordinary-entry:{path}")
            rel = "runtime" if path == runtime_dir else "runtime/" + path.relative_to(runtime_dir).as_posix()
            mode = stat.S_IMODE(info.st_mode) & ~0o022
            if path.is_dir():
                mode = 0o755
            else:
                mode = 0o755 if (mode & 0o111) else 0o644
            ti = tarfile.TarInfo(name=rel)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            if path.is_dir():
                ti.type = tarfile.DIRTYPE
                ti.size = 0
                tf.addfile(ti)
                rows.append({"path": rel, "directory": True, "mode": mode, "bytes": 0,
                             "sha256": sha(b""), "native": False})
            else:
                data = path.read_bytes()
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
                rows.append({"path": rel, "directory": False, "mode": mode, "bytes": len(data),
                             "sha256": sha(data), "native": data[:4] in MAGICS})
    return rows


CROSS_GEM_INSTALLER_RB = r'''
# frozen_string_literal: true
require "fileutils"
require "rubygems"
require "rubygems/package"
require "open3"

prefix = ARGV.fetch(0)
gems_cache = ARGV.fetch(1)
shim_dir = ARGV.fetch(2)
host_ruby = ARGV.fetch(3)
sdkroot = ARGV.fetch(4)
macos_min = ARGV.fetch(5)
platform_dir = ARGV.fetch(6)
ruby_api = ARGV.fetch(7)

gem_home = File.join(prefix, "lib/ruby/gems", ruby_api)
bundle_base = File.join(prefix, "bundle/ruby", ruby_api)
# Static libruby (--disable-shared) sets Gem.extension_api_version to "<api>-static".
ext_base = File.join(bundle_base, "extensions", platform_dir, "#{ruby_api}-static")

[
  File.join(gem_home, "gems"),
  File.join(gem_home, "specifications"),
  File.join(bundle_base, "gems"),
  File.join(bundle_base, "specifications"),
  ext_base,
].each { |d| FileUtils.mkdir_p(d) }

def unpack_gem(gem_path, target_base)
  pkg = Gem::Package.new(gem_path)
  spec = pkg.spec
  gem_dir = File.join(target_base, "gems", spec.full_name)
  FileUtils.rm_rf(gem_dir)
  FileUtils.mkdir_p(gem_dir)
  pkg.extract_files(gem_dir)
  spec_path = File.join(target_base, "specifications", "#{spec.full_name}.gemspec")
  File.write(spec_path, spec.to_ruby)
  [spec, gem_dir]
end

def run_cmd(cmd, env:, chdir:)
  out, status = Open3.capture2e(env, *cmd, chdir: chdir)
  unless status.success?
    warn "FAILED #{cmd.inspect} in #{chdir}:\n#{out}"
    exit 1
  end
  out
end

def build_extconf(extconf, host_ruby:, env:, ext_dst:, extra_args: [], in_place: false)
  dir = File.dirname(extconf)
  file = File.basename(extconf)
  run_cmd([host_ruby, file, *extra_args], env: env, chdir: dir)
  run_cmd(["make", "-j4"], env: env, chdir: dir)
  unless in_place
    run_cmd(["make", "install", "sitearchdir=#{ext_dst}", "sitelibdir=#{ext_dst}"], env: env, chdir: dir)
  end
  # Clean intermediate build objects and Makefiles (keep .bundle when building in place, e.g. digest-crc).
  Dir.glob(File.join(dir, "**", "*")).each do |p|
    next unless File.file?(p)
    base = File.basename(p)
    remove_bin = !in_place && base.end_with?(".bundle", ".so")
    if base.end_with?(".o") || remove_bin || %w[Makefile mkmf.log].include?(base) || base.start_with?("siteconf")
      File.delete(p)
    end
  end
end

# 1. Install Bundler into GEM_HOME (matching build_macos_store_runtime.sh)
bundler_gem = File.join(gems_cache, "bundler-4.0.16.gem")
abort "Missing bundler-4.0.16.gem" unless File.file?(bundler_gem)
unpack_gem(bundler_gem, gem_home)

# 2. Install all locked gems from Gemfile.lock CHECKSUMS into bundle/ruby/3.3.0
lock_text = File.read(File.join(prefix, "tooling/Gemfile.lock"))
checksum_section = lock_text.split(/^CHECKSUMS\n/, 2)[1]
abort "Missing CHECKSUMS in Gemfile.lock" unless checksum_section
locked = checksum_section.lines.take_while { |l| l.start_with?("  ") }.map do |line|
  m = line.strip.match(/\A(\S+)\s+\(([^)]+)\)\s+sha256=([0-9a-f]{64})\z/)
  abort "Unparseable lock checksum: #{line}" unless m
  [m[1], m[2]]
end

licenses = []
ext_env = ENV.to_h.merge(
  "RUBYLIB" => shim_dir,
  "RUBYOPT" => "-rrbconfig",
  "MACOSX_DEPLOYMENT_TARGET" => macos_min,
  "SDKROOT" => sdkroot,
  "CC" => "/usr/bin/clang-18",
  "AR" => "llvm-ar-18",
  "RANLIB" => "llvm-ranlib-18",
)

locked.each do |name, version|
  gem_path = File.join(gems_cache, "#{name}-#{version}.gem")
  abort "Missing locked gem #{gem_path}" unless File.file?(gem_path)
  spec, gem_dir = unpack_gem(gem_path, bundle_base)
  licenses << "#{spec.name} #{spec.version}: #{spec.licenses.join(', ')}"
  next if spec.extensions.empty?

  ext_dst = File.join(ext_base, spec.full_name)
  FileUtils.mkdir_p(ext_dst)
  puts "Cross-compiling native extension(s) for #{spec.full_name}: #{spec.extensions.inspect}"

  extra = []
  if spec.name == "fiddle"
    extra += ["--with-libffi-include=#{sdkroot}/usr/include/ffi", "--with-libffi-lib=#{sdkroot}/usr/lib"]
  end

  in_place_ext = false
  spec.extensions.each do |ext_rel|
    ext_path = File.join(gem_dir, ext_rel)
    if ext_rel.end_with?("extconf.rb")
      build_extconf(ext_path, host_ruby: host_ruby, env: ext_env, ext_dst: ext_dst, extra_args: extra)
    else
      # e.g. digest-crc uses ext/digest/Rakefile with require_paths=["ext","lib"] and loads ext/digest/crc*/crc*_ext.bundle in place.
      in_place_ext = true
      sub_extconfs = Dir.glob(File.join(File.dirname(ext_path), "**", "extconf.rb")).sort
      abort "No extconf.rb found for #{spec.full_name} (#{ext_rel})" if sub_extconfs.empty?
      sub_extconfs.each do |sub_ec|
        build_extconf(sub_ec, host_ruby: host_ruby, env: ext_env, ext_dst: ext_dst, extra_args: extra, in_place: true)
      end
    end
  end

  bundles = if in_place_ext
    Dir.glob(File.join(gem_dir, "ext", "**", "*.bundle"))
  else
    Dir.glob(File.join(ext_dst, "**", "*.bundle"))
  end
  abort "No .bundle produced for #{spec.full_name}" if bundles.empty?
  File.write(File.join(ext_dst, "gem.build_complete"), "")
  puts "  installed #{bundles.length} bundle(s) for #{spec.full_name}"
end

# 3. Trim optional terminal-notifier.app (exact same exclusion as verify_macos_store_runtime.rb)
notifier_app = File.join(bundle_base, "gems/terminal-notifier-2.0.0/vendor/terminal-notifier/terminal-notifier.app")
abort "Expected terminal-notifier.app to trim" unless File.directory?(notifier_app)
FileUtils.rm_rf(notifier_app)

# 4. Write locked-gem-licenses.txt
FileUtils.mkdir_p(File.join(prefix, "licenses"))
File.write(File.join(prefix, "licenses/locked-gem-licenses.txt"), licenses.sort.join("\n") + "\n")
puts "Installed #{locked.length} locked gems cleanly."
'''


def write_cross_rbconfig_shim(
    shim_dir: Path,
    target_rbconfig: Path,
    prefix: Path,
    host_ruby: Path,
    sdk: str,
    macos_min: str,
    spec: dict[str, str],
) -> None:
    """Create an rbconfig.rb shim loaded by host Ruby to cross-compile Darwin gem C extensions."""
    shim_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    clang_arch = spec["clang_arch"]
    cross_compiling = spec["cross_compiling"]
    cc_cmd = f"/usr/bin/clang-18 --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min}"
    cxx_cmd = f"/usr/bin/clang++-18 --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min}"
    cfl = f"-O2 -fPIC --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min}"
    lfl = f"--target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min} -fuse-ld=lld"
    ldshared = f"/usr/bin/clang-18 -dynamic -bundle -Wl,-undefined,dynamic_lookup {lfl}"
    ldsharedxx = f"/usr/bin/clang++-18 -dynamic -bundle -Wl,-undefined,dynamic_lookup {lfl}"
    rb = f'''# frozen_string_literal: false
# Cross-compilation RbConfig shim for building macOS {clang_arch} Ruby C extensions on Linux.
CROSS_COMPILING = {cross_compiling!r} unless defined? CROSS_COMPILING
original = File.read({str(target_rbconfig)!r})
# Point TOPDIR at the staged cross-built Ruby prefix rather than host Ruby's location.
patched = original.sub(/TOPDIR = .*$/, "TOPDIR = " + {str(prefix)!r}.inspect + ".freeze")
eval(patched, TOPLEVEL_BINDING, {str(target_rbconfig)!r}, 1)

overrides = {{
  "CC" => {cc_cmd!r},
  "CXX" => {cxx_cmd!r},
  "CPP" => "/usr/bin/clang-18 -E --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk}",
  "AR" => "llvm-ar-18",
  "RANLIB" => "llvm-ranlib-18",
  "NM" => "llvm-nm-18",
  "STRIP" => "llvm-strip-18",
  "CFLAGS" => {cfl!r},
  "CXXFLAGS" => {cfl!r},
  "CPPFLAGS" => "-isysroot {sdk}",
  "LDFLAGS" => {lfl!r},
  "DLDFLAGS" => "-Wl,-undefined,dynamic_lookup {lfl}",
  "LDSHARED" => {ldshared!r},
  "LDSHAREDXX" => {ldsharedxx!r},
  "optflags" => "-O2",
  "debugflags" => "",
  "warnflags" => "",
  "CCDLFLAGS" => "-fPIC",
}}
overrides.each do |k, v|
  RbConfig::CONFIG[k] = v.dup
  RbConfig::MAKEFILE_CONFIG[k] = v.dup
end

module RbConfig
  def self.ruby
    {str(host_ruby)!r}
  end
end
'''
    (shim_dir / "rbconfig.rb").write_text(rb)


def cmd_build(args: argparse.Namespace) -> None:
    signing, stager, matcher, _helper = load_modules()
    target = getattr(args, "target", TARGET)
    need(target in TARGET_SPECS, "store-build-target")
    spec = TARGET_SPECS[target]
    arch = spec["arch"]
    clang_arch = spec["clang_arch"]
    sdk = os.environ["SDKROOT"]
    macos_min = os.environ.get("MACOS_MIN", "26.0")
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)

    work = Path(tempfile.mkdtemp(prefix="mrk-store-build-", dir=os.environ.get("RUNNER_TEMP", "/tmp")))
    try:
        # 1. Fetch & SHA-256 verify all public sources and locked gems via existing prepare_macos_store_inputs.py
        inputs_dir = work / "inputs"
        run_checked([sys.executable, "-I", "-B", str(TOOLS / "prepare_macos_store_inputs.py"), str(inputs_dir)],
                    timeout=600, label="prepare-store-inputs")

        ruby_src = inputs_dir / f"ruby-{RUBY_VERSION}"
        openssl_src = inputs_dir / "openssl-3.5.9"
        yaml_src = inputs_dir / "yaml-0.2.5"
        ca_pem = inputs_dir / "ca.pem"
        gems_cache = inputs_dir / "gems"
        for p in (ruby_src, openssl_src, yaml_src, ca_pem, gems_cache):
            need(p.exists(), f"missing-input:{p.name}")

        # Remove Ruby's internal C test-only extensions (never installed or shipped)
        # so Apple macOS 26 libc++ C++23 headers are not compiled by ext/-test-/cxxanyargs.
        test_exts = ruby_src / "ext/-test-"
        if test_exts.is_dir():
            shutil.rmtree(test_exts)

        # 2. Build matching host Ruby 3.3.14 on Linux (required as --with-baseruby & for gem installation)
        host_build = work / "host-ruby-build"
        host_prefix = work / "host-ruby"
        host_build.mkdir(mode=0o700)
        host_env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": str(work),
            "TMPDIR": str(work),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        run_checked([
            str(ruby_src / "configure"),
            f"--prefix={host_prefix}",
            "--disable-install-doc",
            "--disable-yjit",
            "--disable-rjit",
            "--without-git",
        ], cwd=host_build, env=host_env, timeout=600, label="host-ruby-configure")
        run_checked(["make", "-j4"], cwd=host_build, env=host_env, timeout=900, label="host-ruby-make")
        run_checked(["make", "install"], cwd=host_build, env=host_env, timeout=300, label="host-ruby-install")
        host_ruby = host_prefix / "bin/ruby"
        need(host_ruby.is_file(), "host-ruby-missing")
        print("Built host Ruby:", run_checked([str(host_ruby), "--version"], env=host_env).stdout.decode().strip())

        # 3. Cross-compile static OpenSSL 3.5.9 & static libyaml 0.2.5
        deps = work / "deps"
        deps.mkdir(mode=0o700)
        cc_target = f"/usr/bin/clang-18 --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min}"
        cxx_target = f"/usr/bin/clang++-18 --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min}"
        cflags = f"-O2 -g0 -fPIC --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min}"
        ldflags = f"--target={clang_arch}-apple-macos{macos_min} -isysroot {sdk} -mmacosx-version-min={macos_min} -fuse-ld=lld"
        cross_env = dict(host_env)
        cross_env.update({
            "SDKROOT": sdk,
            "MACOSX_DEPLOYMENT_TARGET": macos_min,
            "CC": "/usr/bin/clang-18",
            "CXX": "/usr/bin/clang++-18",
            "CPP": f"/usr/bin/clang-18 -E --target={clang_arch}-apple-macos{macos_min} -isysroot {sdk}",
            "AR": "llvm-ar-18",
            "RANLIB": "llvm-ranlib-18",
            "NM": "llvm-nm-18",
            "OBJDUMP": "llvm-objdump-18",
            "STRIP": "llvm-strip-18",
            "CFLAGS": cflags,
            "ASFLAGS": cflags,
            "LDFLAGS": ldflags,
            "CONFIG_SITE": "/dev/null",
        })

        openssl_build = work / "openssl-build"
        openssl_build.mkdir(mode=0o700)
        run_checked([
            "perl", str(openssl_src / "Configure"), spec["openssl_target"],
            "no-shared", "no-module", "no-tests",
            f"--prefix={deps}", "--openssldir=/mrk-no-system-openssl-config",
        ], cwd=openssl_build, env=cross_env, timeout=300, label="openssl-configure")
        run_checked(["make", "-j4", "build_libs"], cwd=openssl_build, env=cross_env, timeout=600, label="openssl-make")
        run_checked(["make", "install_dev"], cwd=openssl_build, env=cross_env, timeout=180, label="openssl-install")

        yaml_build = work / "yaml-build"
        yaml_build.mkdir(mode=0o700)
        run_checked([
            str(yaml_src / "configure"),
            "--build=x86_64-pc-linux-gnu",
            f"--host={target}",
            f"--prefix={deps}",
            "--disable-shared",
            "--enable-static",
        ], cwd=yaml_build, env=cross_env, timeout=300, label="libyaml-configure")
        run_checked(["make", "-j4"], cwd=yaml_build, env=cross_env, timeout=300, label="libyaml-make")
        run_checked(["make", "install"], cwd=yaml_build, env=cross_env, timeout=120, label="libyaml-install")

        # 4. Cross-compile Ruby 3.3.14 (static libruby, load-relative)
        runtime_dir = work / "runtime"
        ruby_build = work / "target-ruby-build"
        ruby_build.mkdir(mode=0o700)
        ruby_env = dict(cross_env)
        ruby_env.update({
            "CC": cc_target,
            "CXX": cxx_target,
            "CPPFLAGS": f"-I{sdk}/usr/include/ffi",
            "DLDFLAGS": f"-Wl,-undefined,dynamic_lookup {ldflags}",
            "ac_cv_func_getpgrp_void": "yes",
            "ac_cv_func_setpgrp_void": "yes",
            "rb_cv_pri_prefix_long_long": "ll",
        })
        run_checked([
            str(ruby_src / "configure"),
            "--build=x86_64-pc-linux-gnu",
            f"--host={spec['darwin_host']}",
            f"--with-baseruby={host_ruby}",
            f"--with-coroutine={spec['coroutine']}",
            f"--prefix={runtime_dir}",
            "--enable-load-relative",
            "--disable-shared",
            "--disable-install-doc",
            "--disable-yjit",
            "--disable-rjit",
            "--without-git",
            "--with-out-ext=-test-/*,-test-",
            f"--with-openssl-dir={deps}",
            f"--with-libyaml-dir={deps}",
            f"--with-zlib-dir={sdk}/usr",
            f"--with-libffi-dir={sdk}/usr",
        ], cwd=ruby_build, env=ruby_env, timeout=600, label="target-ruby-configure")
        run_checked(["make", "-j4"], cwd=ruby_build, env=ruby_env, timeout=900, label="target-ruby-make")
        run_checked([
            "make", "install-bin", "install-lib", "install-ext",
            "INSTRUBY_OPTS=--exclude=bundled-gems",
        ], cwd=ruby_build, env=ruby_env, timeout=300, label="target-ruby-install")

        # Install common Ruby headers (matching StoreRuntimeComponent.install_headers in build_macos_store_runtime.sh)
        hdr_dst = runtime_dir / f"include/ruby-{RUBY_API}"
        hdr_src = ruby_src / "include"
        for src_hdr in sorted(hdr_src.rglob("*")):
            if src_hdr.is_dir():
                (hdr_dst / src_hdr.relative_to(hdr_src)).mkdir(mode=0o755, parents=True, exist_ok=True)
            elif src_hdr.is_file() and src_hdr.suffix in (".h", ".hpp"):
                dst_hdr = hdr_dst / src_hdr.relative_to(hdr_src)
                dst_hdr.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                if not dst_hdr.exists():
                    shutil.copyfile(src_hdr, dst_hdr)
                    dst_hdr.chmod(0o644)
        need((hdr_dst / "ruby.h").is_file() and (hdr_dst / "ruby/version.h").is_file(), "common-ruby-headers")

        # Locate cross-built rbconfig.rb and verify target_cpu and target_os
        rbconfigs = list(runtime_dir.glob(f"lib/ruby/{RUBY_API}/*/rbconfig.rb"))
        need(len(rbconfigs) == 1, f"target-rbconfig-count:{len(rbconfigs)}")
        target_rbconfig = rbconfigs[0]
        rbc_text = target_rbconfig.read_text()
        need(
            re.search(spec["cpu_re"], rbc_text) is not None,
            "target-rbconfig-cpu",
        )
        if arch == "arm64":
            updated_rbc = rbc_text.replace('CONFIG["target_cpu"] = "aarch64"', 'CONFIG["target_cpu"] = "arm64"')
            updated_rbc = updated_rbc.replace('CONFIG["host_cpu"] = "aarch64"', 'CONFIG["host_cpu"] = "arm64"')
            if updated_rbc != rbc_text:
                target_rbconfig.write_text(updated_rbc)
                rbc_text = updated_rbc
        need(
            re.search(r'CONFIG\["(?:target|host)_os"\]\s*=\s*"darwin', rbc_text) is not None,
            "target-rbconfig-os",
        )

        # 5. Copy first-party tooling, CA bundle, licenses, and relocatable bundle wrappers
        run_checked([
            sys.executable, "-I", "-B", str(TOOLS / "prepare_macos_store_inputs.py"),
            "--tooling-only", str(runtime_dir / "tooling"),
        ], timeout=120, label="copy-tooling")
        shutil.copyfile(ca_pem, runtime_dir / "ca.pem")
        (runtime_dir / "ca.pem").chmod(0o644)
        lic_dir = runtime_dir / "licenses"
        lic_dir.mkdir(mode=0o755, exist_ok=True)
        for src, dst_name in (
            (ruby_src / "COPYING", "Ruby-COPYING"),
            (ruby_src / "BSDL", "Ruby-BSDL"),
            (ruby_src / "LEGAL", "Ruby-LEGAL"),
            (openssl_src / "LICENSE.txt", "OpenSSL-LICENSE.txt"),
            (yaml_src / "License", "LibYAML-License"),
        ):
            shutil.copyfile(src, lic_dir / dst_name)
            (lic_dir / dst_name).chmod(0o644)

        shutil.copyfile(TOOLS / "macos_store_bundle.sh", runtime_dir / "bin/bundle")
        (runtime_dir / "bin/bundle").chmod(0o755)
        shutil.copyfile(TOOLS / "macos_store_bundle_setup.rb", runtime_dir / "bin/mrk_bundle_setup.rb")
        (runtime_dir / "bin/mrk_bundle_setup.rb").chmod(0o644)

        # 6. Cross-install Bundler 4.0.16 and all locked gems (cross-compiling the 5 native C gem extensions)
        shim_dir = work / "rbconfig-shim"
        write_cross_rbconfig_shim(shim_dir, target_rbconfig, runtime_dir, host_ruby, sdk, macos_min, spec)
        installer_rb = work / "cross_install_gems.rb"
        installer_rb.write_text(CROSS_GEM_INSTALLER_RB)
        run_checked([
            str(host_ruby), str(installer_rb),
            str(runtime_dir), str(gems_cache), str(shim_dir), str(host_ruby),
            sdk, macos_min, spec["macos_platform"], RUBY_API,
        ], env=host_env, timeout=900, label="cross-install-gems")

        # 7. Strip any symlinks (there should be none) and verify every single Mach-O against native_policy
        current = SimpleNamespace(stager=stager, target=target, arch=arch)
        machos = []
        for path in sorted(runtime_dir.rglob("*")):
            need(not path.is_symlink(), f"symlink-in-runtime:{path.relative_to(runtime_dir)}")
            if not path.is_file():
                continue
            data = path.read_bytes()
            rel = "runtime/" + path.relative_to(runtime_dir).as_posix()
            need(not data.startswith((b"\x7fELF", b"MZ")), f"non-darwin-binary:{rel}")
            if data[:4] in MAGICS:
                signing.native_policy(data, rel, current, matcher)
                machos.append(rel)
        need("runtime/bin/ruby" in machos and len(machos) >= 50, f"macho-count:{len(machos)}")

        # 8. Pack unsigned archive, verify with archive_scan, and record build state
        archive_path = out / "store-unsigned.tar.gz"
        rows = pack_runtime_tar(runtime_dir, archive_path)
        archive_bytes = archive_path.read_bytes()
        scanned = signing.archive_scan(
            archive_bytes,
            lambda body, name: signing.native_policy(body, name, current, matcher),
            native_count=None,
        )
        need(scanned == rows, "archive-scan-mismatch")
        state = {
            "schemaVersion": 1,
            "target": target,
            "arch": arch,
            "rubyVersion": RUBY_VERSION,
            "bundlerVersion": BUNDLER_VERSION,
            "sourceCommit": os.environ["GITHUB_SHA"],
            "runId": os.environ["GITHUB_RUN_ID"],
            "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
            "unsignedArchiveSha256": sha(archive_bytes),
            "unsignedArchiveBytes": len(archive_bytes),
            "unsignedInventorySha256": sha(canonical(rows)),
            "memberCount": len(rows),
            "nativeCount": len(machos),
            "nativePaths": machos,
        }
        (out / "store-build-state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
        print(json.dumps({
            "memberCount": len(rows),
            "nativeCount": len(machos),
            "unsignedArchiveBytes": len(archive_bytes),
            "unsignedArchiveSha256": sha(archive_bytes),
        }, indent=1))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cmd_sign(args: argparse.Namespace) -> None:
    signing, stager, matcher, helper = load_modules()
    selection, producer, service, entitlements = identity_files(stager)
    need((os.environ["MRK_TEAM"], os.environ["MRK_LEAF_SHA1"]) == (selection.team, selection.leaf_sha1),
         "signing-identity-profile")

    inp = args.input.resolve()
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    build_state = json.loads((inp / "store-build-state.json").read_text())
    unsigned_archive = inp / "store-unsigned.tar.gz"
    unsigned_bytes = unsigned_archive.read_bytes()
    need(sha(unsigned_bytes) == build_state["unsignedArchiveSha256"]
         and len(unsigned_bytes) == build_state["unsignedArchiveBytes"], "unsigned-archive-pin")

    p12 = os.environ["MRK_P12_FILE"]
    p12_pw = os.environ["MRK_P12_PASSWORD_FILE"]
    ent_path = str(ROOT / "desktop/packaging/macos-empty-entitlements.plist")
    rcodesign_ver = run_checked(["rcodesign", "--version"], label="rcodesign-version").stdout.decode().strip()

    work = Path(tempfile.mkdtemp(prefix="mrk-store-sign-", dir=os.environ.get("RUNNER_TEMP", "/tmp")))
    try:
        with tarfile.open(fileobj=io.BytesIO(unsigned_bytes), mode="r:gz") as tf:
            tf.extractall(work, filter="data")
        runtime_dir = work / "runtime"
        need(runtime_dir.is_dir(), "extracted-runtime-missing")

        target = getattr(args, "target", None) or build_state.get("target") or TARGET
        need(target in TARGET_SPECS, "store-sign-target")
        arch = TARGET_SPECS[target]["arch"]
        current = SimpleNamespace(stager=stager, target=target, arch=arch)
        native_members = []
        for idx, rel in enumerate(build_state["nativePaths"]):
            path = work / rel
            need(path.is_file(), f"missing-native:{rel}")
            before = path.read_bytes()
            path.chmod(0o755)
            ident = signing.identifier(rel)
            run_checked([
                "rcodesign", "sign",
                "--p12-file", p12,
                "--p12-password-file", p12_pw,
                "--binary-identifier", ident,
                "--code-signature-flags", "runtime",
                "--entitlements-xml-path", ent_path,
                str(path),
            ], timeout=120, label=f"rcodesign-sign-{idx:03d}")
            run_checked(["rcodesign", "verify", str(path)], timeout=60, label=f"rcodesign-verify-{idx:03d}")
            after = path.read_bytes()
            signing.native_policy(after, rel, current, matcher)
            flags = helper.python_code_flags(after, arch, "python-shipping", matcher)
            native_members.append({
                "path": rel,
                "identifier": ident,
                "originalBytes": len(before),
                "originalSha256": sha(before),
                "signedBytes": len(after),
                "signedSha256": sha(after),
                "codeDirectoryFlags": flags,
            })

        signed_archive = out / "store-signed.tar.gz"
        rows = pack_runtime_tar(runtime_dir, signed_archive)
        signed_bytes = signed_archive.read_bytes()
        need(sum(1 for r in rows if r["native"]) == len(native_members), "signed-native-count")

        sign_state = {
            "schemaVersion": 1,
            "target": target,
            "arch": arch,
            "signingSourceCommit": os.environ["GITHUB_SHA"],
            "signingWorkflow": os.environ["GITHUB_WORKFLOW_REF"],
            "signingRunId": os.environ["GITHUB_RUN_ID"],
            "signingRunAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
            "signingTool": rcodesign_ver,
            "signer": {
                "teamIdentifier": selection.team,
                "certificateSha1": selection.leaf_sha1,
                "producerProfileSha256": sha(producer),
                "serviceProfileSha256": sha(service),
            },
            "signedArchiveSha256": sha(signed_bytes),
            "signedArchiveBytes": len(signed_bytes),
            "signedInventorySha256": sha(canonical(rows)),
            "memberCount": len(rows),
            "nativeCount": len(native_members),
            "nativeMembers": native_members,
        }
        (out / "store-sign-state.json").write_text(json.dumps(sign_state, indent=1, sort_keys=True) + "\n")
        print(json.dumps({
            "nativeCount": len(native_members),
            "signedArchiveBytes": len(signed_bytes),
            "signedArchiveSha256": sha(signed_bytes),
        }, indent=1))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cmd_probe(args: argparse.Namespace) -> None:
    """macOS runner only: verify every signed Mach-O and execute verify_macos_store_runtime.rb."""
    signing, stager, _matcher, helper = load_modules()
    selection, _producer, _service, _entitlements = identity_files(stager)
    inp = args.input.resolve()
    sign_state = json.loads((inp / "store-sign-state.json").read_text())
    archive = inp / "store-signed.tar.gz"
    archive_bytes = archive.read_bytes()
    need(sha(archive_bytes) == sign_state["signedArchiveSha256"]
         and len(archive_bytes) == sign_state["signedArchiveBytes"], "probe-archive-pin")

    work = Path(tempfile.mkdtemp(prefix="mrk-store-probe-", dir=os.environ.get("RUNNER_TEMP", "/tmp")))
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            tf.extractall(work, filter="data")
        runtime_dir = work / "runtime"

        # 1. Strict Apple codesign verification on EVERY signed Mach-O binary
        for idx, member in enumerate(sign_state["nativeMembers"]):
            path = work / member["path"]
            body = path.read_bytes()
            need((len(body), sha(body)) == (member["signedBytes"], member["signedSha256"]),
                 f"probe-member-pin:{member['path']}")
            req = "=" + helper.signing_requirement((selection.team, selection.leaf_sha1), member["identifier"])
            done = run_checked([
                "/usr/bin/codesign", "--verify", "--strict", "--all-architectures",
                "--test-requirement", req, str(path),
            ], timeout=60, label=f"codesign-verify-{idx:03d}")
            need(not done.stdout and not done.stderr, f"codesign-clean:{member['path']}")
        print(f"Apple codesign --verify --strict passed on all {len(sign_state['nativeMembers'])} Mach-O images.")

        # 2. Run the unchanged verify_macos_store_runtime.rb probes in place AND after relocating to a path with spaces
        verifier = str(TOOLS / "verify_macos_store_runtime.rb")
        probe_outputs = {}
        for label, root in (("original", runtime_dir), ("relocated", work / "relocated Store runtime")):
            if label == "relocated":
                runtime_dir.rename(root)
            env = {
                "HOME": str(work / "home"),
                "TMPDIR": str(work / "tmp"),
                "PATH": f"{root}/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                "LANG": "en_US.UTF-8",
                "GEM_HOME": f"{root}/lib/ruby/gems/{RUBY_API}",
                "GEM_PATH": f"{root}/lib/ruby/gems/{RUBY_API}",
                "BUNDLE_IGNORE_CONFIG": "1",
                "BUNDLE_FROZEN": "true",
                "BUNDLE_AUTO_INSTALL": "false",
                "BUNDLE_FORCE_RUBY_PLATFORM": "true",
                "BUNDLE_PATH": f"{root}/bundle",
                "BUNDLE_GEMFILE": f"{root}/tooling/Gemfile",
                "BUNDLE_RETRY": "0",
                "SSL_CERT_FILE": f"{root}/ca.pem",
                "FASTLANE_OPT_OUT_USAGE": "true",
                "FASTLANE_SKIP_UPDATE_CHECK": "true",
                "FASTLANE_HIDE_CHANGELOG": "true",
                "FASTLANE_SKIP_DOCS": "true",
            }
            (work / "home").mkdir(exist_ok=True)
            (work / "tmp").mkdir(exist_ok=True)
            probe_arch = sign_state.get("arch") or ARCH
            out_default = run_checked([str(root / "bin/ruby"), "--disable=gems", verifier, str(root), probe_arch, "default"],
                                      env=env, timeout=180, label=f"probe-{label}-default")
            run_checked([str(root / "bin/bundle"), "check"], env=env, timeout=120, label=f"probe-{label}-bundle-check")
            out_bundle = run_checked([str(root / "bin/bundle"), "exec", "ruby", verifier, str(root), probe_arch, "bundle"],
                                     env=env, timeout=180, label=f"probe-{label}-bundle")
            out_smoke = run_checked([str(root / "bin/bundle"), "exec", "ruby", verifier, str(root), probe_arch, "projected-smoke"],
                                    env=env, timeout=180, label=f"probe-{label}-projected-smoke")
            probe_outputs[label] = {
                "default": out_default.stdout.decode("utf-8", "replace").strip(),
                "bundle": out_bundle.stdout.decode("utf-8", "replace").strip(),
                "projectedSmoke": out_smoke.stdout.decode("utf-8", "replace").strip(),
            }
            print(f"[{label}]", json.dumps(probe_outputs[label], indent=1))

        args.output.write_text(json.dumps({
            "schemaVersion": 1,
            "verifiedMachoCount": len(sign_state["nativeMembers"]),
            "probes": probe_outputs,
            "passed": True,
        }, indent=1, sort_keys=True) + "\n")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cmd_receipt(args: argparse.Namespace) -> None:
    signing, stager, matcher, helper = load_modules()
    inp = args.input.resolve()
    sign_state = json.loads((inp / "store-sign-state.json").read_text())
    native = json.loads(args.native.read_text())
    need(native.get("passed") is True
         and native.get("verifiedMachoCount") == sign_state["nativeCount"], "native-probe-incomplete")

    archive = inp / "store-signed.tar.gz"
    archive_bytes = archive.read_bytes()
    need(sha(archive_bytes) == sign_state["signedArchiveSha256"]
         and len(archive_bytes) == sign_state["signedArchiveBytes"], "receipt-archive-pin")

    target = getattr(args, "target", None) or sign_state.get("target") or TARGET
    need(target in TARGET_SPECS, "store-receipt-target")
    receipt = {
        "schemaVersion": 1,
        "kind": "macos-store-signed-v1",
        "producerKind": "macos-store-signed-linux-v1",
        "source": sign_state["signingSourceCommit"],
        "runId": sign_state["signingRunId"],
        "runAttempt": sign_state["signingRunAttempt"],
        "workflow": sign_state["signingWorkflow"],
        "target": target,
        "signer": sign_state["signer"],
        "signingTool": sign_state["signingTool"],
        "originalsClosed": True,
        "sourcePost": True,
        "inputPost": True,
        "nonNativeUnchanged": True,
        "nonNativeUnchangedScope": "linux-cross-built-and-signed",
        "outerExitRequired": True,
        "nativeCallCount": sign_state["nativeCount"] * 2,
        "outputNativeCount": sign_state["nativeCount"],
        "outputMemberCount": sign_state["memberCount"],
        "signedArchiveSha256": sign_state["signedArchiveSha256"],
        "signedArchiveBytes": sign_state["signedArchiveBytes"],
        "signedInventorySha256": sign_state["signedInventorySha256"],
        "nativeMembers": sign_state["nativeMembers"],
        "macosProbeVerified": True,
    }
    receipt_body = canonical(receipt) + b"\n"

    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    shutil.copyfile(archive, out / "store-signed.tar.gz")
    (out / "store-signed.tar.gz").chmod(0o444)
    (out / "store-signed-receipt.json").write_bytes(receipt_body)
    (out / "store-signed-receipt.json").chmod(0o444)

    summary = {
        "source": sign_state["signingSourceCommit"],
        "runId": sign_state["signingRunId"],
        "runAttempt": sign_state["signingRunAttempt"],
        "target": target,
        "nativeCount": sign_state["nativeCount"],
        "memberCount": sign_state["memberCount"],
        "signedArchiveSha256": sign_state["signedArchiveSha256"],
        "signedArchiveBytes": sign_state["signedArchiveBytes"],
        "receiptSha256": sha(receipt_body),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("build")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGET_SPECS), default=TARGET)
    p = sub.add_parser("sign")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGET_SPECS))
    p = sub.add_parser("probe")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGET_SPECS))
    p = sub.add_parser("receipt")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--native", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--target", choices=tuple(TARGET_SPECS))
    args = parser.parse_args(argv)
    {
        "build": cmd_build,
        "sign": cmd_sign,
        "probe": cmd_probe,
        "receipt": cmd_receipt,
    }[args.command](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
