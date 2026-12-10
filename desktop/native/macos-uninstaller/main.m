// Uninstall Mobile Release Kit (#83, OD-05c): native port of
// desktop/macos-installed-inputs/uninstaller/main.applescript.
//
// Removal itself is the unchanged signed Remove.pkg run by the standard macOS
// Installer. This app only asks which kind of uninstall is wanted and, after
// removal is confirmed, deletes the app's own per-user data when (and only
// when) the user explicitly chose that and confirmed it a second time.
//
// Same dialogs, buttons, defaults, paths and status handling as the AppleScript
// applet, compiled by clang against the Apple CLT SDK so the Remove image can be
// built on Linux (osacompile exists only on macOS). Nothing is written back into
// the bundle, which runs from a read-only image.
#import <AppKit/AppKit.h>
#include <sys/stat.h>

static NSString *const MRKTitle = @"Uninstall Mobile Release Kit";

typedef NS_ENUM(NSInteger, MRKIcon) { MRKIconStop, MRKIconCaution, MRKIconNote };

// Buttons are given left to right as in AppleScript; returns the chosen title,
// or nil for the cancel button (AppleScript's "cancel button" ends the script).
static NSString *MRKDialog(NSString *text, NSArray<NSString *> *buttons, NSString *defaultButton,
                           NSString *cancelButton, MRKIcon icon) {
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = MRKTitle;
    alert.informativeText = text;
    alert.alertStyle = icon == MRKIconStop ? NSAlertStyleCritical
                     : icon == MRKIconCaution ? NSAlertStyleWarning : NSAlertStyleInformational;
    // NSAlert lays buttons out right to left and makes the first one default.
    NSMutableArray<NSString *> *order = [NSMutableArray arrayWithObject:defaultButton];
    for (NSString *b in buttons.reverseObjectEnumerator) if (![b isEqualToString:defaultButton]) [order addObject:b];
    for (NSString *b in order) {
        NSButton *button = [alert addButtonWithTitle:b];
        if (cancelButton && [b isEqualToString:cancelButton] && ![b isEqualToString:defaultButton]) button.keyEquivalent = @"\033";
    }
    [NSApp activateIgnoringOtherApps:YES];
    NSModalResponse r = [alert runModal];
    NSInteger index = r - NSAlertFirstButtonReturn;
    NSString *chosen = (index >= 0 && index < (NSInteger)order.count) ? order[index] : cancelButton;
    return (cancelButton && [chosen isEqualToString:cancelButton]) ? nil : chosen;
}

static void MRKOk(NSString *text, MRKIcon icon) { MRKDialog(text, @[@"OK"], @"OK", nil, icon); }

static BOOL MRKRegularNonLink(NSString *path) {
    struct stat st;
    return lstat(path.fileSystemRepresentation, &st) == 0 && S_ISREG(st.st_mode);
}

// Resolve both paths from this executable's bundle (never by bundle ID, which
// could resolve to a different mounted copy).
static BOOL MRKRemovalPaths(NSString **package, NSString **script) {
    NSBundle *bundle = NSBundle.mainBundle;
    NSURL *volume = bundle.bundleURL.URLByDeletingLastPathComponent;
    *package = [volume URLByAppendingPathComponent:@"Remove.pkg" isDirectory:NO].path;
    *script = [bundle.resourceURL URLByAppendingPathComponent:@"removal-data-v1.sh" isDirectory:NO].path;
    return *package && *script && MRKRegularNonLink(*package) && MRKRegularNonLink(*script);
}

static int MRKRun(NSString *tool, NSArray<NSString *> *arguments, NSString **output) {
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:tool];
    task.arguments = arguments;
    NSPipe *pipe = nil;
    if (output) { pipe = [NSPipe pipe]; task.standardOutput = pipe; task.standardError = pipe; }
    NSError *error = nil;
    if (![task launchAndReturnError:&error]) return -1;
    NSData *data = pipe ? [pipe.fileHandleForReading readDataToEndOfFile] : nil;
    [task waitUntilExit];
    if (output) *output = [[NSString alloc] initWithData:data ?: [NSData data] encoding:NSUTF8StringEncoding] ?: @"";
    return task.terminationReason == NSTaskTerminationReasonExit ? task.terminationStatus : -1;
}

static NSString *MRKRetainedDetails(NSArray<NSString *> *lines) {
    NSMutableString *summary = [NSMutableString string];
    NSInteger total = 0;
    for (NSString *detail in lines) {
        if ([detail hasPrefix:@"kept "] || [detail hasPrefix:@"could not delete:"]) {
            total++;
            if (total <= 4) [summary appendFormat:@"%@\n", detail];
        }
    }
    if (total > 4) [summary appendFormat:@"Additional items kept: %ld\n", (long)(total - 4)];
    [summary appendString:@"You can run the uninstaller again."];
    return summary;
}

static void MRKUninstall(void) {
    NSString *package = nil, *script = nil;
    if (!MRKRemovalPaths(&package, &script)) {
        MRKOk(@"The removal files for this app were not found. Open the complete Mobile Release Kit Remove disk image and run the uninstaller from there.", MRKIconStop);
        return;
    }
    NSString *keepLabel = @"Uninstall App (Keep My Data)";
    NSString *deleteLabel = @"Uninstall App & Delete All Data";
    NSString *choice = MRKDialog(@"How do you want to uninstall Mobile Release Kit?\n\n"
        @"Keep My Data (recommended): removes the app and keeps your settings, drafts, history and saved credentials, so a later reinstall continues where you left off.\n\n"
        @"Delete All Data: also permanently deletes that data from this Mac. Your project folders and other files are never touched.",
        @[@"Cancel", deleteLabel, keepLabel], keepLabel, @"Cancel", MRKIconCaution);
    if (!choice) return;
    BOOL deleteData = [choice isEqualToString:deleteLabel];
    if (deleteData) {
        if (!MRKDialog(@"Delete all Mobile Release Kit data?\n\n"
            @"After the app is removed, this permanently deletes its settings, drafts, history, caches and saved credentials (including its Keychain items) for your user account. This cannot be undone.\n\n"
            @"Your project folders, documents and other apps' files are not deleted.",
            @[@"Cancel", @"Delete All Data"], @"Cancel", @"Cancel", MRKIconStop)) return;
    }
    if (!MRKDialog(@"Installer will now open to remove Mobile Release Kit. Follow its steps and enter an administrator password when asked.\n\n"
        @"When Installer finishes, quit Installer to return here.",
        @[@"Cancel", @"Continue"], @"Continue", @"Cancel", MRKIconNote)) return;
    MRKRun(@"/usr/bin/open", @[@"-W", @"-a", @"Installer", package], NULL);

    // The cleanup command checks the completion report itself. Run it once
    // and carry its real status into the result dialog after Installer exits.
    NSString *report = nil;
    int status = MRKRun(@"/bin/sh", @[script, deleteData ? @"--delete-data" : @"--check-removal"], &report);
    NSArray<NSString *> *lines = [report componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet] ?: @[];
    [NSApp activateIgnoringOtherApps:YES];
    if (status == 65) {
        MRKOk(deleteData
            ? @"Mobile Release Kit is still installed, so none of your data was deleted.\n\nIf Installer was cancelled or reported a problem, you can run this uninstaller again."
            : @"Mobile Release Kit is still installed. If Installer was cancelled or reported a problem, you can run this uninstaller again.", MRKIconCaution);
        return;
    }
    if (status == 66 || status == 64) {
        MRKOk(@"Mobile Release Kit removal could not be confirmed. Your data was kept.\n\n"
              @"Check macOS Installer for the result before trying another operation.", MRKIconCaution);
        return;
    }
    if (status != 0 && (!deleteData || status != 1)) {
        MRKOk(@"Mobile Release Kit could not confirm the uninstaller result.\n\n"
              @"Check the result in macOS Installer before trying again.", MRKIconCaution);
        return;
    }
    if (!deleteData) { MRKOk(@"Mobile Release Kit was removed. Your data was kept.", MRKIconNote); return; }
    if (status == 0) MRKOk(@"Mobile Release Kit was removed and its data was deleted.", MRKIconNote);
    else MRKOk([@"Mobile Release Kit was removed, but some data was kept.\n\n" stringByAppendingString:MRKRetainedDetails(lines)], MRKIconCaution);
}

int main(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        [NSApp finishLaunching];
        MRKUninstall();
    }
    return 0;
}
