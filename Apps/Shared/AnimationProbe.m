// A probe, not for main: which animations the app under UI test still runs, while XCTest waits for them to finish.
// Every two seconds the main thread lists each layer of each window that holds an animation, and what UIKit's own
// in-process animation manager says of itself. It writes to the Mac's /tmp, which an app in a simulator can reach.
#include <TargetConditionals.h>
#if TARGET_OS_SIMULATOR
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include <fcntl.h>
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
    say(@"LOOK %@ pid %d animations %lu areAnimationsEnabled %d", [clock stringFromDate:NSDate.date], getpid(),
        (unsigned long)found.count, UIView.areAnimationsEnabled);
    still = found.count == 0 ? still + 1 : 0;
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
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), 2 * NSEC_PER_SEC, NSEC_PER_SEC / 5);
    dispatch_source_set_event_handler(timer, ^{ look(); });
    dispatch_resume(timer);
}
#endif
