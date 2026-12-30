// A probe, not for main: what the app's main thread does while the app under UI test does not answer.
// A thread of its own asks the main queue for an answer once a second. While none comes, it reads the main thread's
// stack (every thread's, twice), from inside, since `sample` takes a minute to attach on a runner. It writes to the
// Mac's own /tmp, which an app in a simulator can reach.
#include <TargetConditionals.h>
#if TARGET_OS_SIMULATOR && defined(__arm64__)
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#define FRAMES 100
static int out = -1;
static thread_t mainThread;
static _Atomic uint64_t answered;

static double now(void) { return (double)clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1e9; }

static void say(const char *format, ...) {
    char line[1024];
    va_list arguments;
    va_start(arguments, format);
    int length = vsnprintf(line, sizeof line, format, arguments);
    va_end(arguments);
    if (length > (int)sizeof line - 1) length = sizeof line - 1;
    if (length > 0) (void)write(out, line, (size_t)length);
}

static const char *utc(char *buffer, size_t size) {
    struct timespec time;
    clock_gettime(CLOCK_REALTIME, &time);
    struct tm parts;
    gmtime_r(&time.tv_sec, &parts);
    strftime(buffer, size, "%H:%M:%S", &parts);
    return buffer;
}

static double seconds(time_value_t value) { return value.seconds + value.microseconds / 1e6; }

// The thread is stopped only while its registers and frame pointers are read: nothing here takes a lock meanwhile.
static void stack(thread_t thread) {
    uint64_t pcs[FRAMES];
    int count = 0;
    thread_basic_info_data_t info;
    mach_msg_type_number_t size = THREAD_BASIC_INFO_COUNT;
    memset(&info, 0, sizeof info);
    thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&info, &size);
    if (thread_suspend(thread) != KERN_SUCCESS) return;
    arm_thread_state64_t state;
    size = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, &size) == KERN_SUCCESS) {
        uint64_t frame = arm_thread_state64_get_fp(state);
        pcs[count++] = arm_thread_state64_get_pc(state);
        pcs[count++] = arm_thread_state64_get_lr(state) & 0x7fffffffffffULL;
        while (frame && count < FRAMES) {
            uint64_t pair[2];
            vm_size_t copied = 0;
            if (vm_read_overwrite(mach_task_self(), frame, sizeof pair, (vm_address_t)pair, &copied) != KERN_SUCCESS)
                break;
            pcs[count++] = pair[1] & 0x7fffffffffffULL;
            if (pair[0] <= frame) break;
            frame = pair[0];
        }
    }
    thread_resume(thread);
    say("  thread %u%s: state %d, processor %.2f s\n", thread, thread == mainThread ? " (main)" : "", info.run_state,
        seconds(info.user_time) + seconds(info.system_time));
    for (int index = 0; index < count; index++) {
        Dl_info symbol;
        if (!pcs[index]) continue;
        if (dladdr((void *)pcs[index], &symbol) && symbol.dli_fname) {
            const char *image = strrchr(symbol.dli_fname, '/');
            say("    %s  %s + %llu  [image + 0x%llx]\n", image ? image + 1 : symbol.dli_fname,
                symbol.dli_sname ? symbol.dli_sname : "???",
                symbol.dli_saddr ? pcs[index] - (uint64_t)symbol.dli_saddr : 0,
                pcs[index] - (uint64_t)symbol.dli_fbase);
        } else {
            say("    0x%llx\n", pcs[index]);
        }
    }
}

static void everyStack(void) {
    thread_act_array_t threads;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) return;
    thread_t self = mach_thread_self();
    for (mach_msg_type_number_t index = 0; index < count; index++) {
        if (threads[index] != self && threads[index] != mainThread) stack(threads[index]);
        mach_port_deallocate(mach_task_self(), threads[index]);
    }
    mach_port_deallocate(mach_task_self(), self);
    vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(thread_t));
}

static void answer(void *number) { atomic_store(&answered, (uint64_t)(uintptr_t)number); }

// SwiftUI's `_printChanges()` writes to standard output, which goes to a file of its own; a TICK a second dates it.
static void tick(double waited) {
    char time[16];
    printf("TICK %s pid %d waited %.1f\n", utc(time, sizeof time), getpid(), waited);
    fflush(stdout);
}

static void *watch(void *unused) {
    (void)unused;
    pthread_setname_np("probe.watchdog");
    char time[16];
    double used = 0;
    say("WATCHDOG %s pid %d started\n", utc(time, sizeof time), getpid());
    for (uint64_t number = 1;; number++) {
        double asked = now();
        dispatch_async_f(dispatch_get_main_queue(), (void *)(uintptr_t)number, answer);
        int taken = 0;
        double next = 3, ticked = 0;
        tick(0);
        while (atomic_load(&answered) != number) {
            usleep(20000);
            double waited = now() - asked;
            if (waited - ticked >= 1) tick(ticked = waited);
            if (waited < next || taken == 12) continue;
            say("WATCHDOG %s pid %d no answer for %.1f s\n", utc(time, sizeof time), getpid(), waited);
            stack(mainThread);
            taken++;
            if (taken == 2 || taken == 6) everyStack();
            next = waited + (taken < 4 ? 3 : 12);
        }
        double waited = now() - asked;
        struct rusage usage;
        getrusage(RUSAGE_SELF, &usage);
        double total = usage.ru_utime.tv_sec + usage.ru_utime.tv_usec / 1e6 + usage.ru_stime.tv_sec
            + usage.ru_stime.tv_usec / 1e6;
        say("BEAT %s pid %d answered in %.2f s, processor %.2f s%s\n", utc(time, sizeof time), getpid(), waited,
            total - used, taken ? " (WATCHDOG: it answers again)" : "");
        used = total;
        usleep(1000000);
    }
    return NULL;
}

__attribute__((constructor)) static void start(int count, const char **arguments) {
    int wanted = 0;
    for (int index = 1; index < count; index++) wanted |= strcmp(arguments[index], "--uitest") == 0;
    if (!wanted) return;
    out = open("/tmp/watchword-watchdog.txt", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (out < 0) return;
    if (freopen("/tmp/watchword-changes.txt", "a", stdout)) setvbuf(stdout, NULL, _IOLBF, 0);
    mainThread = mach_thread_self();
    pthread_t thread;
    pthread_create(&thread, NULL, watch, NULL);
}
#endif
