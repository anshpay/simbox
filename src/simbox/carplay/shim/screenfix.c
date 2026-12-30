/*
 * screenfix — fill a 0x0 CarKit CarPlay size.
 *
 * Charge a Smile reads CRDisplayScaleInfo and CARScreenInfo. On the Linux
 * TVOut path those sizes can be 0x0. A zero pixel size becomes 720x480. A
 * zero physical size becomes 150x100 mm. Non-zero sizes stay unchanged.
 *
 * Optional: set SIMBOX_CARPLAY_SCREEN_FIX to the built dylib and append it to
 * X86SIM_A64_DYLD_INSERT_LIBRARIES.
 *
 * Build for the arm64 iOS Simulator, linking libobjc and libSystem:
 *
 *   clang -target arm64-apple-ios17.0-simulator -dynamiclib \
 *     src/simbox/carplay/shim/screenfix.c -o libscreenfix.dylib -lobjc -lSystem
 *
 * A Linux clang without an Apple iOS Simulator SDK cannot emit that Mach-O.
 */

#include <stddef.h>
#include <stdint.h>

typedef struct {
    double w, h;
} Size;
typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef void *Method;
typedef void (*IMP)(void);

extern Class objc_getClass(const char *);
extern SEL sel_registerName(const char *);
extern Method class_getInstanceMethod(Class, SEL);
extern IMP method_setImplementation(Method, IMP);
extern void *dlopen(const char *, int);

static const Size PIXELS = {720, 480}, MM = {150, 100};

static int zero(Size s)
{
    return !(s.w > 0 && s.h > 0);
}

typedef id (*ScaleInit)(id, SEL, Size, Size, id, long, id, id, long);
static ScaleInit orig_init;

static id fixed_init(id self, SEL cmd, Size phys, Size px, id areas, long type, id zoom, id scale, long hide)
{
    if (zero(px)) {
        px = PIXELS;
    }
    if (zero(phys)) {
        phys = MM;
    }
    return orig_init(self, cmd, phys, px, areas, type, zoom, scale, hide);
}

typedef Size (*SizeGet)(id, SEL);
static SizeGet orig_px, orig_phys;

static Size fixed_px(id s, SEL c)
{
    Size v = orig_px(s, c);
    return zero(v) ? PIXELS : v;
}

static Size fixed_phys(id s, SEL c)
{
    Size v = orig_phys(s, c);
    return zero(v) ? MM : v;
}

static IMP swap(const char *cls, const char *sel, IMP imp)
{
    Class c = objc_getClass(cls);
    Method m = c ? class_getInstanceMethod(c, sel_registerName(sel)) : NULL;
    if (!m) {
        return NULL;
    }
    return method_setImplementation(m, imp);
}

__attribute__((constructor)) static void install(void)
{
    dlopen("/System/Library/PrivateFrameworks/CarKit.framework/CarKit", 2);
    dlopen("/System/Library/PrivateFrameworks/CarPlayDisplayUtils.framework/CarPlayDisplayUtils", 2);
    const char *scaleClass = "_TtC6CarKit18CRDisplayScaleInfo";
    orig_init = (ScaleInit)swap(
        scaleClass,
        "initWithPhysicalSize:pixelSize:viewAreas:screenType:zoomSetting:pointScaleOverride:hideSmartZoom:",
        (IMP)fixed_init);
    orig_px = (SizeGet)swap("CARScreenInfo", "pixelSize", (IMP)fixed_px);
    orig_phys = (SizeGet)swap("CARScreenInfo", "physicalSize", (IMP)fixed_phys);
}
