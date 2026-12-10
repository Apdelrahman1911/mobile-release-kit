// A nonprivileged convenience entry, not an installation or runtime authority.
// Integrated /Applications publication is not implemented by this component.
//
// Objective-C port of main.swift with the same behaviour, so the launcher can be
// compiled by clang against the Apple CLT SDK on Linux (the CLT SDK has no Swift
// toolchain). Build: clang -fobjc-arc -framework AppKit -framework Security.
#import <AppKit/AppKit.h>
#import <Security/Security.h>
#include <unistd.h>

static NSString *const MRKInstalledPath = @"/Library/Application Support/MobileReleaseKit/Mobile Release Kit.app";
static NSString *const MRKRequirement =
    @"anchor apple generic and identifier \"dev.mobile-release-kit.desktop.entry\" "
    @"and certificate leaf[subject.OU] = \"7CGZ2343AA\" "
    @"and certificate 1[field.1.2.840.113635.100.6.2.6] exists "
    @"and certificate leaf[field.1.2.840.113635.100.6.1.13] exists";
static const NSTimeInterval MRKStartupLimit = 15;

// Security validates this fixed protected URL. The result is only a launch
// precheck, never passed to the real entry as an authorization capability.
// The entry independently reacquires its maintenance lock and clean runtime.
static BOOL MRKSignatureIsValid(void) {
    NSURL *url = [NSURL fileURLWithPath:MRKInstalledPath isDirectory:YES];
    SecStaticCodeRef code = NULL;
    SecRequirementRef rule = NULL;
    BOOL valid = NO;
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &code) == errSecSuccess && code &&
        SecRequirementCreateWithString((__bridge CFStringRef)MRKRequirement, kSecCSDefaultFlags, &rule) == errSecSuccess && rule) {
        // Use public SDK flags only; do not opt into kSecCSAllowNetworkAccess.
        // Ordinary OS certificate trust and NSWorkspace/Gatekeeper policy can
        // involve network access; absence of that opt-in is no offline guarantee.
        SecCSFlags flags = kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode;
        valid = SecStaticCodeCheckValidity(code, flags, rule) == errSecSuccess;
    }
    if (rule) CFRelease(rule);
    if (code) CFRelease(code);
    return valid;
}

@interface MRKLauncher : NSObject <NSApplicationDelegate>
@end

@implementation MRKLauncher {
    NSTimeInterval _deadline;
    BOOL _completed;
    dispatch_block_t _timeout;
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    if (getuid() == 0 || getuid() != geteuid() || getgid() != getegid() || issetugid() != 0) {
        [self finish:@"Open Mobile Release Kit from your normal macOS account, not as an administrator process."];
        return;
    }
    if (NSProcessInfo.processInfo.arguments.count != 1) {
        [self finish:@"This launcher opens only the installed Mobile Release Kit application. It does not accept files, commands or additional arguments."];
        return;
    }
    _deadline = NSProcessInfo.processInfo.systemUptime + MRKStartupLimit;
    __weak MRKLauncher *weakSelf = self;
    _timeout = dispatch_block_create(0, ^{ [weakSelf timedOut]; });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(MRKStartupLimit * NSEC_PER_SEC)), dispatch_get_main_queue(), _timeout);
    // The blocking Security API cannot stall the main run loop or renew the
    // startup deadline. A late result cannot submit a new launch request.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL valid = MRKSignatureIsValid();
        dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf signatureFinished:valid]; });
    });
}

- (void)signatureFinished:(BOOL)valid {
    if (_completed) return;
    if (NSProcessInfo.processInfo.systemUptime >= _deadline) { [self timedOut]; return; }
    if (!valid) {
        [self finish:@"The installed Mobile Release Kit application could not be verified. Install the matching signed application package first. Keep its protected app in its original location; do not replace it with a copied bundle."];
        return;
    }
    NSWorkspaceOpenConfiguration *configuration = [NSWorkspaceOpenConfiguration configuration];
    configuration.activates = YES;
    configuration.arguments = @[];
    configuration.environment = @{};
    // Do not activate a same-identifier application at some different URL.
    configuration.allowsRunningApplicationSubstitution = NO;
    configuration.createsNewApplicationInstance = NO;
    configuration.promptsUserIfNeeded = YES;
    __weak MRKLauncher *weakSelf = self;
    [NSWorkspace.sharedWorkspace openApplicationAtURL:[NSURL fileURLWithPath:MRKInstalledPath isDirectory:YES]
                                        configuration:configuration
                                    completionHandler:^(NSRunningApplication *application, NSError *error) {
        BOOL confirmed = application != nil && error == nil;
        // AppKit documents this callback on a concurrent queue. Neither
        // NSRunningApplication nor raw NSError is retained or logged.
        dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf launchFinished:confirmed]; });
    }];
}

- (void)launchFinished:(BOOL)confirmed {
    if (_completed) return;
    if (NSProcessInfo.processInfo.systemUptime >= _deadline) { [self timedOut]; return; }
    [self finish:confirmed ? nil : @"macOS did not confirm the application launch. Check whether Mobile Release Kit has opened before trying again. If it has not, check the installed application or use its matching installer."];
}

- (void)timedOut {
    [self finish:@"Opening Mobile Release Kit was not confirmed within 15 seconds. A submitted macOS launch request may still complete. Check for the application before trying again; this launcher has not stopped or modified it."];
}

- (void)finish:(NSString *)message {
    if (_completed) return;
    _completed = YES;
    if (_timeout) { dispatch_block_cancel(_timeout); _timeout = nil; }
    if (message) {
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = @"Mobile Release Kit could not be opened";
        alert.informativeText = message;
        alert.alertStyle = NSAlertStyleWarning;
        [alert addButtonWithTitle:@"OK"];
        [NSApp activateIgnoringOtherApps:YES];
        [alert runModal];
    }
    // Terminate only this convenience launcher. Never terminate or retry a
    // target app, an OS launch request, or another task's process.
    [NSApp terminate:nil];
}
@end

int main(void) {
    @autoreleasepool {
        NSApplication *application = [NSApplication sharedApplication];
        MRKLauncher *launcher = [[MRKLauncher alloc] init];
        application.delegate = launcher;
        [application setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [application run];
    }
    return 0;
}
