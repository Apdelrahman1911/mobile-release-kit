# Mobile Release Kit on Ubuntu

The Debian package targets Ubuntu 24.04 on x86_64 (amd64), kernel 6.8 or newer. The current candidate is a development package. Production metadata and release provenance await [Linux package qualification](https://github.com/Apdelrahman1911/mobile-release-kit/issues/44). Other distributions and architectures require separate qualification.

When a published desktop release lists a qualified Ubuntu package, download its DEB and [verify its checksum and provenance](verification.md). In the download directory, substitute its actual filename below.

```sh
sudo apt install ./mobile-release-kit-desktop_VERSION-1_amd64.deb
```

Launch **Mobile Release Kit** as your regular user from the applications menu. Before upgrading, save work, quit the app and check the release's supported predecessor versions. Install the new verified DEB using the same command. The package retains published runtime versions. Installing the same version again can be refused.

To uninstall, run `sudo apt remove mobile-release-kit-desktop`. Both remove and purge preserve per-user data and the previously published system runtime versions. Use [Retained data](retained-data.md) to remove your own data separately. The [package lifecycle notes](../../desktop/packaging/debian/README.md) describe retained versions and interrupted installation.
