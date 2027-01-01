// A probe, not for main: which animations the app under UI test still runs, while XCTest waits for them to finish.
// Every two seconds the main thread lists each layer of each window that holds an animation, and what UIKit's own
// in-process animation manager says of itself. It writes to the Mac's /tmp, which an app in a simulator can reach.
#include <TargetConditionals.h>
#if TARGET_OS_SIMULATOR
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <execinfo.h>
#include <fcntl.h>
#include <os/lock.h>
#include <stdarg.h>
#include <unistd.h>

static int out = -1;
static dispatch_source_t timer;

static void say(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void say(NSString *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:arguments];
    va_end(arguments);
    NSData *data = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    (void)write(out, data.bytes, data.length);
}

// XCTest's own count of the app's animations: each start, stop and end it is told of, by whom, and what it answers.
#define EVENTS 128
static struct { double at; char kind; int balance; void *frames[14]; int depth; } events[EVENTS];
static int eventCount, balance;
static os_unfair_lock eventLock = OS_UNFAIR_LOCK_INIT;
static double installedAt;

static void record(char kind) {
    void *frames[14];
    int depth = backtrace(frames, 14);
    os_unfair_lock_lock(&eventLock);
    balance += kind == '+' ? 1 : kind == '-' ? -1 : 0;
    int at = eventCount++ % EVENTS;
    events[at].at = CACurrentMediaTime();
    events[at].kind = kind;
    events[at].balance = balance;
    events[at].depth = depth;
    memcpy(events[at].frames, frames, sizeof(frames));
    os_unfair_lock_unlock(&eventLock);
}

static int inProgress(void) {
    Class notifier = NSClassFromString(@"XCTAnimationsIdleNotifier");
    SEL selector = NSSelectorFromString(@"isAnimationInProgress");
    if (!notifier || !class_getClassMethod(notifier, selector)) return -1;
    return ((BOOL (*)(id, SEL))objc_msgSend)(notifier, selector);
}

/// An end that XCTest was told of while it counted no animation, which it can only ignore: who told it, and the next
/// events, because a start that comes after its own end is never ended again.
static _Atomic int follow;
static void odd(char kind, int before) {
    if (kind == '-' && before == 0) {
        void *frames[10];
        int depth = backtrace(frames, 10);
        char **symbols = backtrace_symbols(frames, depth);
        say(@"ORPHAN %.3f main %d", CACurrentMediaTime(), [NSThread isMainThread]);
        for (int frame = 2; symbols && frame < depth; frame++) say(@"ORPHAN   FRAME %s", symbols[frame]);
        free(symbols);
        follow = 8;
    } else if (follow > 0) {
        follow--;
        say(@"ORPHAN then %.3f %c inProgress %d main %d", CACurrentMediaTime(), kind, before, [NSThread isMainThread]);
    }
}

/// '+' an animation started, '-' one stopped, '!' XCTest took the app for idle, '?' it asked to be told.
static BOOL wrap(Class type, NSString *name, char kind, BOOL takesOne) {
    SEL selector = NSSelectorFromString(name);
    Method method = class_getInstanceMethod(type, selector);
    if (!method) return NO;
    IMP before = method_getImplementation(method);
    say(@"WRAP %@ %s", name, method_getTypeEncoding(method));
    id block = takesOne
        ? (id)^(id receiver, id argument) { record(kind); ((void (*)(id, SEL, id))before)(receiver, selector, argument); }
        : (id)^(id receiver) { odd(kind, inProgress()); record(kind); ((void (*)(id, SEL))before)(receiver, selector); };
    method_setImplementation(method, imp_implementationWithBlock(block));
    return YES;
}

/// XCTest's support is loaded into the app after it starts, so this looks for it until it is there.
static void install(int tries) {
    Class notifier = NSClassFromString(@"XCTAnimationsIdleNotifier");
    if (!notifier) {
        if (tries == 0) { say(@"WRAP none"); return; }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{ install(tries - 1); });
        return;
    }
    Class meta = object_getClass(notifier);
    wrap(meta, @"animationDidStart", '+', NO);
    wrap(meta, @"animationDidStop", '-', NO);
    wrap(meta, @"handleAnimationsIdle", '!', NO);
    wrap(meta, @"addAnimationIdleHandler:", '?', YES);
    installedAt = CACurrentMediaTime();
    say(@"WRAP done");
    NSDictionary<NSString *, NSString *> *environment = NSProcessInfo.processInfo.environment;
    // The two experiments. One start that nothing will ever end, 40 s in, and its end 200 s later: does each wait in
    // between take XCTest's whole minute? And an app that animates nothing: does XCTest still count anything?
    if (environment[@"WATCHWORD_PROBE_LOSE_AN_END"]) {
        SEL start = NSSelectorFromString(@"animationDidStart"), stop = NSSelectorFromString(@"animationDidStop");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 40 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            ((void (*)(id, SEL))objc_msgSend)(notifier, start);
            say(@"EXPERIMENT start inProgress %d", inProgress());
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 240 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            ((void (*)(id, SEL))objc_msgSend)(notifier, stop);
            say(@"EXPERIMENT end inProgress %d", inProgress());
        });
    }
    if (environment[@"WATCHWORD_PROBE_STILL"]) { [UIView setAnimationsEnabled:NO]; say(@"EXPERIMENT still"); }
}

static void history(void) {
    os_unfair_lock_lock(&eventLock);
    int count = eventCount;
    typeof(events[0]) copy[EVENTS];
    memcpy(copy, events, sizeof(events));
    os_unfair_lock_unlock(&eventLock);
    say(@"  COUNT events %d balance %d inProgress %d wrapped %.1f s ago", count, balance, inProgress(),
        CACurrentMediaTime() - installedAt);
    for (int index = MAX(0, count - EVENTS); index < count; index++) {
        int at = index % EVENTS;
        say(@"  EVENT %d %c balance %d %.2f s ago", index, copy[at].kind, copy[at].balance,
            CACurrentMediaTime() - copy[at].at);
        char **symbols = backtrace_symbols(copy[at].frames, copy[at].depth);
        for (int frame = 2; symbols && frame < copy[at].depth; frame++) say(@"    FRAME %s", symbols[frame]);
        free(symbols);
    }
}

static void walk(CALayer *layer, NSString *path, NSMutableArray<NSString *> *found) {
    id owner = layer.delegate ?: layer;
    NSString *here = [path stringByAppendingFormat:@"/%s", object_getClassName(owner)];
    for (NSString *key in layer.animationKeys) {
        CAAnimation *animation = [layer animationForKey:key];
        double begun = animation.beginTime > 0 ? CACurrentMediaTime() - animation.beginTime : -1;
        [found addObject:[NSString stringWithFormat:@"%@ key=%@ %s duration=%.2f repeat=%.0f age=%.1f removed=%d", here,
                          key, object_getClassName(animation), animation.duration, animation.repeatCount, begun,
                          animation.removedOnCompletion]];
    }
    for (CALayer *child in [layer.sublayers copy]) walk(child, here, found);
}

static void managers(void) {
    static NSArray<NSString *> *names;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSMutableArray<NSString *> *all = [NSMutableArray array];
        unsigned int count = 0;
        Class *classes = objc_copyClassList(&count);
        for (unsigned int index = 0; index < count; index++) {
            NSString *name = @(class_getName(classes[index]));
            if ([name containsString:@"InProcessAnimationManager"] || [name containsString:@"AnimationTracker"]
                || [name containsString:@"AnimationIdle"] || [name containsString:@"Quiesc"])
                [all addObject:name];
        }
        free(classes);
        names = all;
        say(@"CLASSES %@", [all componentsJoinedByString:@", "]);
    });
    for (NSString *name in names) {
        Class type = NSClassFromString(name);
        for (NSString *getter in @[ @"sharedManager", @"sharedInstance", @"shared", @"sharedTracker" ]) {
            SEL selector = NSSelectorFromString(getter);
            if (!class_getClassMethod(type, selector)) continue;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
            id shared = [type performSelector:selector];
            SEL describe = NSSelectorFromString(@"_ivarDescription");
            id text = [shared respondsToSelector:describe] ? [shared performSelector:describe] : [shared description];
#pragma clang diagnostic pop
            say(@"  MANAGER %@ %@", name, [[text description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "]);
        }
    }
}

/// Once: which code in the app answers XCTest about animations. The classes of the loaded XCTest support images, and
/// every UIKit and XCTest method whose name speaks of idling or of animations finishing.
static void names(void) {
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    for (unsigned int index = 0; index < count; index++) {
        const char *image = class_getImageName(classes[index]);
        if (!image) continue;
        BOOL test = strstr(image, "XCT") || strstr(image, "Automation");
        BOOL kit = strstr(image, "UIKitCore") != NULL;
        if (!test && !kit) continue;
        Class both[2] = { classes[index], object_getClass(classes[index]) };
        for (int side = 0; side < 2; side++) {
            unsigned int methods = 0;
            Method *list = class_copyMethodList(both[side], &methods);
            for (unsigned int at = 0; at < methods; at++) {
                const char *name = sel_getName(method_getName(list[at]));
                BOOL idle = strstr(name, "nimationsIdle") || strstr(name, "nimationsAreIdle") || strstr(name, "nimationIdle")
                    || strstr(name, "nimationsHaveFinished") || strstr(name, "uiesce") || strstr(name, "nimationsComplete")
                    || strstr(name, "AfterAnimations") || (test && strstr(name, "nimation"));
                if (idle) say(@"NAME %s %c[%s %s]", strrchr(image, '/') + 1, side ? '+' : '-',
                              class_getName(classes[index]), name);
            }
            free(list);
        }
    }
    free(classes);
}

/// What the main run loop still holds, and which ivars of the application and of XCTest's in-process objects speak of
/// animations: asked once the app has been still for 20 s, which only a wait that missed its end lets happen.
static void stuck(void) {
    say(@"STUCK");
    CFStringRef loop = CFCopyDescription(CFRunLoopGetMain());
    for (NSString *line in [(__bridge NSString *)loop componentsSeparatedByString:@"\n"])
        if ([line containsString:@"callout"] || [line containsString:@"block"] || [line containsString:@"XCT"])
            say(@"  LOOP %@", [line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]);
    CFRelease(loop);
    for (Class type = UIApplication.sharedApplication.class; type; type = class_getSuperclass(type)) {
        unsigned int count = 0;
        Ivar *ivars = class_copyIvarList(type, &count);
        for (unsigned int index = 0; index < count; index++) {
            const char *name = ivar_getName(ivars[index]);
            const char *kind = ivar_getTypeEncoding(ivars[index]);
            if (!name || !(strstr(name, "nimation") || strstr(name, "dle"))) continue;
            if (kind && kind[0] == '@')
                say(@"  IVAR %s %s %@", class_getName(type), name,
                    object_getIvar(UIApplication.sharedApplication, ivars[index]));
            else
                say(@"  IVAR %s %s (%s)", class_getName(type), name, kind ?: "?");
        }
        free(ivars);
    }
    managers();
    history();
    say(@"STUCKEND");
}

static void look(void) {
    static NSString *last;
    static int still;
    static BOOL named;
    if (!named) {
        named = YES;
        if (access("/tmp/watchword-animation-names", F_OK) != 0) {
            close(open("/tmp/watchword-animation-names", O_WRONLY | O_CREAT, 0644));
            names();
        }
    }
    static int same;
    NSMutableArray<NSString *> *found = [NSMutableArray array];
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows) walk(window.layer, @"", found);
    }
    NSDateFormatter *clock = [NSDateFormatter new];
    clock.dateFormat = @"HH:mm:ss";
    clock.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    // The ages move at each look; what is animating is compared without them.
    NSString *now = [NSString stringWithFormat:@"%lu", (unsigned long)found.count];
    same = [now isEqualToString:last] ? same + 1 : 0;
    last = now;
    say(@"LOOK %@ pid %d animations %lu areAnimationsEnabled %d events %d balance %d inProgress %d",
        [clock stringFromDate:NSDate.date], getpid(), (unsigned long)found.count, UIView.areAnimationsEnabled, eventCount, balance, inProgress());
    still = found.count == 0 ? still + 1 : 0;
    // No layer animates and XCTest still counts one: the state a lost stop leaves.
    static int held;
    held = found.count == 0 && inProgress() == 1 ? held + 1 : 0;
    if (held == 3) { say(@"STUCK held"); history(); say(@"STUCKEND"); }
    if (still == 10 || still == 20) stuck();
    if (same > 0 && same % 8 != 0) return;
    for (NSString *line in found) say(@"  %@", line);
    managers();
}

__attribute__((constructor)) static void start(int count, const char **arguments) {
    BOOL wanted = NO;
    for (int index = 1; index < count; index++) wanted |= strcmp(arguments[index], "--uitest") == 0;
    if (!wanted) return;
    out = open("/tmp/watchword-animations.txt", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (out < 0) return;
    install(4000);
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), 2 * NSEC_PER_SEC, NSEC_PER_SEC / 5);
    dispatch_source_set_event_handler(timer, ^{ look(); });
    dispatch_resume(timer);
}
#endif
