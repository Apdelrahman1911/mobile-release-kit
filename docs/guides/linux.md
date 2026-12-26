# Mobile Release Kit on Linux

Mobile Release Kit Desktop `0.2.15` ships three attested Linux x86_64 packages built against **`glibc >= 2.39`** and verified across supported distributions: **Ubuntu 24.04+**, **Debian 13+ (Trixie)**, **Fedora 40+**, **AlmaLinux 10+**, **Arch Linux**, and **openSUSE Tumbleweed**, with portable OS-release admission, Btrfs root support, and D-Bus Secret Service (`gnome-keyring`, `oo7`, `kwallet6`) integration. Distributions with older `glibc` (such as Ubuntu 22.04 and Debian 12) cannot execute the packaged binaries.

Download the matching package for your distribution and [verify its checksum and GitHub Build Provenance attestation](verification.md) before installing.

### Debian & Ubuntu (`.deb`)

```sh
sudo apt install ./mobile-release-kit-desktop_VERSION-1_amd64.deb
```

### Fedora & RHEL-compatible (`.rpm`)

```sh
sudo dnf install ./mobile-release-kit-desktop-VERSION-1.x86_64.rpm
```

### Arch Linux, openSUSE, and other distributions (portable `.tar.gz`)

```sh
tar -xzf mobile-release-kit-desktop-VERSION-linux-x86_64.tar.gz
cd mobile-release-kit-desktop-VERSION-linux-x86_64
./install.sh ~/.local
```

> **Note on runtime publishing:** Unlike the system `.deb` (`postinst`) and `.rpm` (`%post`) packages, which run `/usr/lib/mobile-release-kit/mrk-runtime-publish` as root to publish the verified system runtime under `/var/lib/mobile-release-kit`, the portable `.tar.gz` `./install.sh` script installs into a user prefix (`~/.local` by default) without invoking the root-owned system runtime publisher. Host systems must still provide `glibc >= 2.39` and the required GTK 3 / WebKitGTK 4.1 / libsoup 3 / libsecret / D-Bus runtime libraries.

Launch **Mobile Release Kit** as your regular user from your applications menu (or run `mrk --version` / `mrk capabilities --json`). Before upgrading, save work and quit the app, then install the newer verified package.

To uninstall:
- Debian/Ubuntu: `sudo apt remove mobile-release-kit-desktop`
- Fedora/RHEL: `sudo dnf remove mobile-release-kit-desktop`
- Portable archive: `./uninstall.sh ~/.local`

Package removal preserves per-user data and previously published system runtime versions. To remove retained user data explicitly, use **Settings → Remove app data**, `mrk remove-data`, or see [Retained data](retained-data.md). The [Debian package lifecycle notes](../../desktop/packaging/debian/README.md) describe retained versions and interrupted installation.
