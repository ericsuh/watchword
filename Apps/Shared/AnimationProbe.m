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

static void look(void) {
    static NSString *last;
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
