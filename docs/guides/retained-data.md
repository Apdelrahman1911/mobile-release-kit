# Remove retained data after uninstall

Ordinary uninstall keeps your data. Optional cleanup permanently removes the app's private settings, drafts, operation history, caches and stored credentials for the signed-in account. Save any drafts you need and finish or cancel active operations before uninstalling. Keep your projects and backups outside the app's private directories.

| Platform | Private locations and credential entries |
| --- | --- |
| macOS | Under your Library, the app domains in Application Support, Caches, WebKit, HTTPStorages (including binarycookies), Saved Application State, Logs and Preferences. Domains are `dev.mobile-release-kit.desktop` and its `.entry` and `.launcher` variants. Keychain generic-password services under `dev.mobile-release-kit.desktop/` are `vault/wrapping-key/v1`, `local-release/key/v1` and `local-release/checkpoint/v1`. |
| Linux | The `dev.mobile-release-kit.desktop` subdirectory in each of the XDG data, config and cache directories (defaults under your home are `.local/share`, `.config` and `.cache`). Includes the encrypted private vault. Its GNOME Secret Service wrapping keys have application `dev.mobile-release-kit.desktop`, purpose `vault-wrapping-key-v1`, vault ID and generation ID in the login collection. |
| Windows | The `dev.mobile-release-kit.desktop` directory in the signed-in user's Local AppData known folder, including the native DPAPI-encrypted private vault (`vault/vault.dpapi`) and app-owned Windows Credential Manager entries under `MobileReleaseKit/*`. Windows also creates per-session `mrk-webview2-<random-id>` directories directly under Local AppData; the app owns their shutdown cleanup, and `retained_data_cleanup.py` leaves unauthenticated orphaned session directories in place. |

### In-app and CLI cleanup (recommended)

While the app is installed, open **Settings → Remove app data** to inspect the exact account-scoped paths and credential entries, confirm deletion, and remove retained settings, caches, operation history, and stored credentials safely without touching your project folders.

You can also run the installed CLI directly:

```sh
mrk remove-data --dry-run
mrk remove-data --confirm DELETE-MY-MOBILE-RELEASE-KIT-DATA
```

### Post-uninstall cleanup utility

On macOS, the matching signed Remove image offers **Uninstall App & Delete All Data**. For a separate cleanup after uninstall, use the [cleanup utility](../../desktop/tools/retained_data_cleanup.py) from the release's matching source checkout, with the app uninstalled. On macOS it requires the remover's protected completion record. On Linux use the desktop session with the login keyring unlocked and the system Python with `python3-secretstorage` installed. On Windows use Python 3.13 or newer and replace `python3` with `py -3`. Run as your ordinary account, from the checkout root.

```sh
python3 desktop/tools/retained_data_cleanup.py --dry-run
```

The preview lists the private directories or files present and the credential store in scope. Review the paths. To permanently delete this account's data, explicitly confirm:

```sh
python3 desktop/tools/retained_data_cleanup.py --confirm DELETE-MY-MOBILE-RELEASE-KIT-DATA
```

Add `--json` to either command for structured output. A refusal or interruption can leave a partial cleanup. Read the result, resolve the reported condition and preview again. Symlinks, Windows reparse points and profile layouts redirected outside the user's home are refused. System runtimes, projects elsewhere on disk, external signing material and other accounts are outside the cleanup scope.
