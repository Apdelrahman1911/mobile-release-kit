// Uninstall Mobile Release Kit (#83, OD-05c): native port of
// desktop/macos-installed-inputs/uninstaller/main.applescript.
//
// Removal itself is the unchanged signed Remove.pkg run by the standard macOS
// Installer. This app only asks which kind of uninstall is wanted and, after
// removal is confirmed, deletes the app's own per-user data when (and only
// when) the user explicitly chose that and confirmed it a second time.
//
// Same dialogs, buttons, defaults, paths and status handling as the AppleScript
// applet. Built with swiftc on Linux (ios-on-linux apple-clt + install_swift)
// as Contents/MacOS/applet. Nothing is written back into the bundle, which runs
// from a read-only image.
import AppKit
import Foundation

let title = "Uninstall Mobile Release Kit"

enum Icon { case stop, caution, note }

// Buttons are given left to right as in AppleScript; returns the chosen title,
// or nil for the cancel button (AppleScript's "cancel button" ends the script).
@MainActor
func dialog(_ text: String, _ buttons: [String], defaultButton: String, cancelButton: String?, icon: Icon) -> String? {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = text
    switch icon {
    case .stop: alert.alertStyle = .critical
    case .caution: alert.alertStyle = .warning
    case .note: alert.alertStyle = .informational
    }
    // NSAlert lays buttons out right to left and makes the first one default.
    let order = [defaultButton] + buttons.reversed().filter { $0 != defaultButton }
    for name in order {
        let button = alert.addButton(withTitle: name)
        if let cancelButton, name == cancelButton, name != defaultButton { button.keyEquivalent = "\u{1b}" }
    }
    NSApp.activate(ignoringOtherApps: true)
    let index = alert.runModal().rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
    let chosen = order.indices.contains(index) ? order[index] : cancelButton
    return chosen == cancelButton && cancelButton != nil ? nil : chosen
}

@MainActor
func ok(_ text: String, _ icon: Icon) { _ = dialog(text, ["OK"], defaultButton: "OK", cancelButton: nil, icon: icon) }

func regularNonLink(_ path: String) -> Bool {
    var info = stat()
    return lstat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG
}

// Resolve both paths from this executable's bundle (never by bundle ID, which
// could resolve to a different mounted copy).
func removalPaths() -> (package: String, script: String)? {
    let bundle = Bundle.main
    let package = bundle.bundleURL.deletingLastPathComponent().appendingPathComponent("Remove.pkg", isDirectory: false).path
    guard let resources = bundle.resourceURL else { return nil }
    let script = resources.appendingPathComponent("removal-data-v1.sh", isDirectory: false).path
    return regularNonLink(package) && regularNonLink(script) ? (package, script) : nil
}

func run(_ tool: String, _ arguments: [String], capture: Bool) -> (status: Int32, output: String) {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: tool)
    task.arguments = arguments
    let pipe = capture ? Pipe() : nil
    if let pipe { task.standardOutput = pipe; task.standardError = pipe }
    do { try task.run() } catch { return (-1, "") }
    let data = pipe?.fileHandleForReading.readDataToEndOfFile() ?? Data()
    task.waitUntilExit()
    let status = task.terminationReason == .exit ? task.terminationStatus : -1
    return (status, String(decoding: data, as: UTF8.self))
}

func retainedDetails(_ lines: [String]) -> String {
    var summary = ""
    var total = 0
    for detail in lines where detail.hasPrefix("kept ") || detail.hasPrefix("could not delete:") {
        total += 1
        if total <= 4 { summary += detail + "\n" }
    }
    if total > 4 { summary += "Additional items kept: \(total - 4)\n" }
    return summary + "You can run the uninstaller again."
}

@MainActor
func uninstall() {
    guard let paths = removalPaths() else {
        ok("The removal files for this app were not found. Open the complete Mobile Release Kit Remove disk image and run the uninstaller from there.", .stop)
        return
    }
    let (package, script) = paths
    let keepLabel = "Uninstall App (Keep My Data)"
    let deleteLabel = "Uninstall App & Delete All Data"
    guard let choice = dialog("How do you want to uninstall Mobile Release Kit?\n\n"
        + "Keep My Data (recommended): removes the app and keeps your settings, drafts, history and saved credentials, so a later reinstall continues where you left off.\n\n"
        + "Delete All Data: also permanently deletes that data from this Mac. Your project folders and other files are never touched.",
        ["Cancel", deleteLabel, keepLabel], defaultButton: keepLabel, cancelButton: "Cancel", icon: .caution) else { return }
    let deleteData = choice == deleteLabel
    if deleteData {
        guard dialog("Delete all Mobile Release Kit data?\n\n"
            + "After the app is removed, this permanently deletes its settings, drafts, history, caches and saved credentials (including its Keychain items) for your user account. This cannot be undone.\n\n"
            + "Your project folders, documents and other apps' files are not deleted.",
            ["Cancel", "Delete All Data"], defaultButton: "Cancel", cancelButton: "Cancel", icon: .stop) != nil else { return }
    }
    guard dialog("Installer will now open to remove Mobile Release Kit. Follow its steps and enter an administrator password when asked.\n\n"
        + "When Installer finishes, quit Installer to return here.",
        ["Cancel", "Continue"], defaultButton: "Continue", cancelButton: "Cancel", icon: .note) != nil else { return }
    _ = run("/usr/bin/open", ["-W", "-a", "Installer", package], capture: false)

    // The cleanup command checks the completion report itself. Run it once
    // and carry its real status into the result dialog after Installer exits.
    let (status, report) = run("/bin/sh", [script, deleteData ? "--delete-data" : "--check-removal"], capture: true)
    let lines = report.components(separatedBy: .newlines)
    NSApp.activate(ignoringOtherApps: true)
    if status == 65 {
        ok(deleteData
            ? "Mobile Release Kit is still installed, so none of your data was deleted.\n\nIf Installer was cancelled or reported a problem, you can run this uninstaller again."
            : "Mobile Release Kit is still installed. If Installer was cancelled or reported a problem, you can run this uninstaller again.", .caution)
        return
    }
    if status == 66 || status == 64 {
        ok("Mobile Release Kit removal could not be confirmed. Your data was kept.\n\n"
            + "Check macOS Installer for the result before trying another operation.", .caution)
        return
    }
    if status != 0 && (!deleteData || status != 1) {
        ok("Mobile Release Kit could not confirm the uninstaller result.\n\n"
            + "Check the result in macOS Installer before trying again.", .caution)
        return
    }
    if !deleteData { ok("Mobile Release Kit was removed. Your data was kept.", .note); return }
    if status == 0 { ok("Mobile Release Kit was removed and its data was deleted.", .note) }
    else { ok("Mobile Release Kit was removed, but some data was kept.\n\n" + retainedDetails(lines), .caution) }
}

// Top-level code runs on the main actor.
_ = NSApplication.shared
NSApp.setActivationPolicy(.regular)
NSApp.finishLaunching()
uninstall()
