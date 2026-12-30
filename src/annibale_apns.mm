// SPDX-License-Identifier: GPL-3.0-or-later
//
// annibale_apns.mm - minimal APNs client-identity adapter for apsd (HackiOS on REDMI K90)
//
// Upstream / design credit:
//   - GIT-LINCC/nx789j-hakios-ios26  inject_store26.m PART 4F (GPL-3.0-or-later)
//     https://github.com/GIT-LINCC/nx789j-hakios-ios26
//   - iola1999/hackios-redmi-k90-annibale docs/plan/2026-12-25-apns-design.md and
//     docs/analysis/2026-12-28-s22-apsd-23g90-blocking-points.md (method signature,
//     23G90 apsd disassembly conclusions)
//
// Scope (deliberately tiny, apsd only):
//   apsd reads its APNs client identity from APSKeychainClientIdentityProvider.
//   On HackiOS the lockdown keychain has no usable identity, so apsd never reaches
//   courier.push.apple.com. This dylib serves a software identity from a
//   user-provisioned PKCS#12 file instead, and stops the "identity changed" probe
//   from tearing it down. Everything else in apsd is left native.
//
//   Hooks (only installed inside apsd):
//     APSIdentityUtilities
//       -baaPushIdentityEnabled        -> NO   (when a P12 identity is loaded)
//       -useMultiIdentityProvider      -> NO   (when a P12 identity is loaded)
//       -deviceIdentitySupported       -> NO   (when a P12 identity is loaded)
//       -albertIdentitySupported       -> YES  (when a P12 identity is loaded)
//     APSKeychainClientIdentityProvider
//       -_copyClientIdentityFromKeychain: -> cached SecIdentityRef (P12), else original
//       -hasUnderlyingIdentityChanged     -> NO (when a P12 identity is loaded)
//
//   When the P12 (or its passphrase) is absent or rejected, every hook is a 100%
//   native passthrough; the only side effect is one log line.
//
// State files (kept away from the community redwood tree and from official iDroid):
//   /private/var/db/annibale-apns/apns_identity.p12    0600 regular file, 128..65536 bytes
//   /private/var/db/annibale-apns/apns_identity.pass   0600 regular file, single line, <=256 bytes
//                                                      (optional: absent = empty passphrase)
//   /private/var/tmp/annibale-apns.log                 append-only status log (rotates at 256 KiB)
//
// Build (not yet compiled; needs an iOS toolchain such as the upstream docker/build.sh
// environment or Theos):
//   xcrun -sdk iphoneos clang++ -arch arm64e -miphoneos-version-min=16.0 -fobjc-arc \
//       -dynamiclib -framework Foundation -framework Security \
//       -install_name /var/jb/usr/lib/libannibale-apns.dylib \
//       -o libannibale-apns.dylib annibale_apns.mm
//   then codesign / ldid -S the dylib and install it under /var/jb/usr/lib with
//   AnnibaleAPNs.plist in /var/jb/usr/lib/TweakInject.

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

extern "C" void _dyld_register_func_for_add_image(void (*func)(const struct mach_header*, intptr_t));

static const char* const kStateDir   = "/private/var/db/annibale-apns";
static const char* const kP12Path    = "/private/var/db/annibale-apns/apns_identity.p12";
static const char* const kPassPath   = "/private/var/db/annibale-apns/apns_identity.pass";
static const char* const kLogPath    = "/private/var/tmp/annibale-apns.log";
static const char* const kLogRotate  = "/private/var/tmp/annibale-apns.log.1";
// Best-effort mirror next to the official iAuth daemon logs (visible in the iAuth app's
// file browser and in the troubleshooting docs). Silently skipped when the path is absent.
static const char* const kLogMirror  = "/var/jb/tmp/annibale-apns.log";
static const int64_t kLogMaxBytes    = 256LL * 1024LL;
static const int64_t kP12MinBytes    = 128LL;
static const int64_t kP12MaxBytes    = 65536LL;
static const size_t  kPassMaxBytes   = 256u;
static const int64_t kRetryTtlMs     = 5000LL;

// ---------------------------------------------------------------------------
// logging
// ---------------------------------------------------------------------------

static void apns_logf(const char* fmt, ...) {
  struct timeval tv{};
  gettimeofday(&tv, nullptr);
  struct tm tmb{};
  localtime_r(&tv.tv_sec, &tmb);

  char msg[768];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);

  char line[896];
  int n = snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03d] [apsd:%d] %s\n",
                   tmb.tm_hour, tmb.tm_min, tmb.tm_sec, (int)(tv.tv_usec / 1000),
                   (int)getpid(), msg);
  if (n <= 0) return;
  if ((size_t)n >= sizeof(line)) n = (int)sizeof(line) - 1;

  int fd = open(kLogPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd >= 0) {
    struct stat st{};
    if (fstat(fd, &st) == 0 && st.st_size >= kLogMaxBytes) {
      close(fd);
      rename(kLogPath, kLogRotate);
      fd = open(kLogPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    }
    if (fd >= 0) {
      (void)write(fd, line, (size_t)n);
      close(fd);
    }
  }

  int mfd = open(kLogMirror, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (mfd >= 0) {
    struct stat mst{};
    if (fstat(mfd, &mst) == 0 && mst.st_size < (kLogMaxBytes * 2)) {
      (void)write(mfd, line, (size_t)n);
    }
    close(mfd);
  }
}

static void secure_zero(void* buf, size_t len) {
  volatile unsigned char* p = (volatile unsigned char*)buf;
  for (size_t i = 0; i < len; i++) p[i] = 0;
}

static int64_t monotonic_ms(void) {
  struct timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return (int64_t)time(nullptr) * 1000LL;
  return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

// ---------------------------------------------------------------------------
// state file reading / validation
// ---------------------------------------------------------------------------

static bool stat_acceptable(mode_t mode, int64_t size, bool is_p12) {
  if (!S_ISREG(mode)) return false;
  if (size <= 0) return false;
  if (is_p12) {
    if (size < kP12MinBytes || size > kP12MaxBytes) return false;
  } else {
    if ((size_t)size > kPassMaxBytes) return false;
  }
  // Same strictness as the reference implementation: no group write, no
  // world-readable, no world-writable. Symlinks are refused by O_NOFOLLOW.
  if ((mode & (S_IWGRP | S_IROTH | S_IWOTH)) != 0) return false;
  return true;
}

static bool read_checked(const char* path, bool is_p12, uint8_t* buf, size_t cap, size_t* out_len) {
  *out_len = 0;
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;

  bool ok = false;
  struct stat st{};
  if (fstat(fd, &st) == 0 &&
      stat_acceptable(st.st_mode, (int64_t)st.st_size, is_p12) &&
      (size_t)st.st_size <= cap) {
    size_t want = (size_t)st.st_size;
    size_t got = 0;
    while (got < want) {
      ssize_t n = read(fd, buf + got, want - got);
      if (n <= 0) break;
      got += (size_t)n;
    }
    if (got == want) {
      *out_len = got;
      ok = true;
    }
  }
  close(fd);
  if (!ok) secure_zero(buf, cap);
  return ok;
}

// Passphrase handling:
//   - file present: single line, trailing LF/CRLF stripped, no embedded control bytes
//   - file absent : empty passphrase (the community redwood_nacd packs its P12 with an
//                   empty passphrase and deletes the .pass file, so an already-minted
//                   identity can be copied over as-is)
static bool read_passphrase(uint8_t* buf, size_t cap, size_t* out_len, bool* out_missing) {
  *out_len = 0;
  if (out_missing != NULL) *out_missing = false;
  if (access(kPassPath, F_OK) != 0) {
    if (out_missing != NULL) *out_missing = true;
    return true;  // empty passphrase
  }
  size_t len = 0;
  if (!read_checked(kPassPath, false, buf, cap, &len)) return false;
  while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) len--;
  if (len == 0) return false;
  for (size_t i = 0; i < len; i++) {
    if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == 0) return false;
  }
  *out_len = len;
  return true;
}

// ---------------------------------------------------------------------------
// PKCS#12 identity cache
// ---------------------------------------------------------------------------

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static SecIdentityRef g_identity = NULL;
static int64_t g_last_attempt_ms = 0;
static bool g_logged_p12_miss = false;
static bool g_logged_pass_miss = false;
static bool g_logged_import_fail = false;

// Returns a +1 retained identity, or NULL. Never blocks on I/O for more than one
// attempt per kRetryTtlMs while the files are missing/invalid.
static SecIdentityRef copy_identity(void) {
  pthread_mutex_lock(&g_mu);
  if (g_identity != NULL) {
    SecIdentityRef out = (SecIdentityRef)CFRetain(g_identity);
    pthread_mutex_unlock(&g_mu);
    return out;
  }
  int64_t now = monotonic_ms();
  if (g_last_attempt_ms != 0 && now - g_last_attempt_ms < kRetryTtlMs) {
    pthread_mutex_unlock(&g_mu);
    return NULL;
  }
  g_last_attempt_ms = now;

  uint8_t* p12 = (uint8_t*)malloc((size_t)kP12MaxBytes);
  uint8_t pass[kPassMaxBytes];
  if (p12 == NULL) {
    pthread_mutex_unlock(&g_mu);
    return NULL;
  }
  size_t p12_len = 0, pass_len = 0;
  if (!read_checked(kP12Path, true, p12, (size_t)kP12MaxBytes, &p12_len)) {
    if (!g_logged_p12_miss) {
      g_logged_p12_miss = true;
      apns_logf("no usable P12 at %s; native passthrough", kP12Path);
    }
    secure_zero(p12, (size_t)kP12MaxBytes);
    free(p12);
    pthread_mutex_unlock(&g_mu);
    return NULL;
  }
  if (!read_passphrase(pass, sizeof(pass), &pass_len, NULL)) {
    if (!g_logged_pass_miss) {
      g_logged_pass_miss = true;
      apns_logf("passphrase file at %s is invalid; native passthrough", kPassPath);
    }
    secure_zero(p12, (size_t)kP12MaxBytes);
    secure_zero(pass, sizeof(pass));
    free(p12);
    pthread_mutex_unlock(&g_mu);
    return NULL;
  }

  CFDataRef cf_p12 = CFDataCreate(kCFAllocatorDefault, p12, (CFIndex)p12_len);
  CFStringRef cf_pass = CFStringCreateWithBytes(kCFAllocatorDefault, pass, (CFIndex)pass_len,
                                                kCFStringEncodingUTF8, false);
  secure_zero(p12, (size_t)kP12MaxBytes);
  secure_zero(pass, sizeof(pass));
  free(p12);
  if (cf_p12 == NULL || cf_pass == NULL) {
    if (cf_p12) CFRelease(cf_p12);
    if (cf_pass) CFRelease(cf_pass);
    pthread_mutex_unlock(&g_mu);
    return NULL;
  }

  const void* keys[] = { kSecImportExportPassphrase };
  const void* vals[] = { cf_pass };
  CFDictionaryRef opts = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 1,
                                            &kCFTypeDictionaryKeyCallBacks,
                                            &kCFTypeDictionaryValueCallBacks);
  CFArrayRef items = NULL;
  OSStatus st = errSecParam;
  if (opts != NULL) {
    st = SecPKCS12Import(cf_p12, opts, &items);
    CFRelease(opts);
  }
  CFRelease(cf_p12);
  CFRelease(cf_pass);

  SecIdentityRef ident = NULL;
  if (st == errSecSuccess && items != NULL && CFArrayGetCount(items) > 0) {
    CFDictionaryRef item = (CFDictionaryRef)CFArrayGetValueAtIndex(items, 0);
    if (item != NULL && CFGetTypeID(item) == CFDictionaryGetTypeID()) {
      CFTypeRef v = CFDictionaryGetValue(item, kSecImportItemIdentity);
      if (v != NULL && CFGetTypeID(v) == SecIdentityGetTypeID()) {
        ident = (SecIdentityRef)CFRetain(v);
      }
    }
  }
  if (items != NULL) CFRelease(items);

  if (ident != NULL) {
    g_identity = ident;  // keep the +1 from CFRetain; cached for process lifetime
    g_logged_p12_miss = false;
    g_logged_pass_miss = false;
    g_logged_import_fail = false;
    apns_logf("loaded APNs client identity from %s (%zu bytes)", kP12Path, p12_len);
    SecIdentityRef out = (SecIdentityRef)CFRetain(ident);
    pthread_mutex_unlock(&g_mu);
    return out;
  }

  if (!g_logged_import_fail) {
    g_logged_import_fail = true;
    apns_logf("SecPKCS12Import failed (status=%d); native passthrough", (int)st);
  }
  pthread_mutex_unlock(&g_mu);
  return NULL;
}

// ---------------------------------------------------------------------------
// hooks (all of them fall through to the original when no identity is loaded)
// ---------------------------------------------------------------------------

static bool g_is_apsd = false;

static BOOL (*orig_baa_enabled)(id, SEL) = NULL;
static BOOL (*orig_use_multi)(id, SEL) = NULL;
static BOOL (*orig_dev_id_supported)(id, SEL) = NULL;
static BOOL (*orig_albert_supported)(id, SEL) = NULL;
static void (*orig_copy_identity)(id, SEL, SecIdentityRef*) = NULL;
static BOOL (*orig_has_underlying_changed)(id, SEL) = NULL;

static BOOL hook_baa_enabled(id self, SEL _cmd) {
  if (g_is_apsd) {
    SecIdentityRef idn = copy_identity();
    if (idn != NULL) {
      CFRelease(idn);
      return NO;
    }
  }
  return orig_baa_enabled != NULL ? orig_baa_enabled(self, _cmd) : NO;
}

static BOOL hook_use_multi(id self, SEL _cmd) {
  if (g_is_apsd) {
    SecIdentityRef idn = copy_identity();
    if (idn != NULL) {
      CFRelease(idn);
      return NO;
    }
  }
  return orig_use_multi != NULL ? orig_use_multi(self, _cmd) : NO;
}

static BOOL hook_dev_id_supported(id self, SEL _cmd) {
  if (g_is_apsd) {
    SecIdentityRef idn = copy_identity();
    if (idn != NULL) {
      CFRelease(idn);
      return NO;
    }
  }
  return orig_dev_id_supported != NULL ? orig_dev_id_supported(self, _cmd) : NO;
}

static BOOL hook_albert_supported(id self, SEL _cmd) {
  if (g_is_apsd) {
    SecIdentityRef idn = copy_identity();
    if (idn != NULL) {
      CFRelease(idn);
      return YES;
    }
  }
  return orig_albert_supported != NULL ? orig_albert_supported(self, _cmd) : NO;
}

// -[APSKeychainClientIdentityProvider _copyClientIdentityFromKeychain:]
// type encoding v24@0:8^^{__SecIdentity}16 -> void(id, SEL, SecIdentityRef*)
static void hook_copy_identity(id self, SEL _cmd, SecIdentityRef* out_identity) {
  if (g_is_apsd) {
    SecIdentityRef idn = copy_identity();
    if (idn != NULL) {
      if (out_identity != NULL) {
        *out_identity = idn;  // transfer the +1 to the caller
      } else {
        CFRelease(idn);
      }
      return;
    }
  }
  if (orig_copy_identity != NULL) orig_copy_identity(self, _cmd, out_identity);
}

static BOOL hook_has_underlying_changed(id self, SEL _cmd) {
  if (g_is_apsd) {
    SecIdentityRef idn = copy_identity();
    if (idn != NULL) {
      CFRelease(idn);
      return NO;
    }
  }
  return orig_has_underlying_changed != NULL ? orig_has_underlying_changed(self, _cmd) : NO;
}

static bool hook_method(const char* cls_name, const char* sel_name, IMP replacement, IMP* orig_out) {
  Class cls = objc_getClass(cls_name);
  if (cls == Nil) return false;
  Method m = class_getInstanceMethod(cls, sel_registerName(sel_name));
  if (m == NULL) return false;
  IMP cur = method_getImplementation(m);
  if (cur == replacement) return false;
  IMP prev = method_setImplementation(m, replacement);
  if (orig_out != NULL) *orig_out = prev;
  return true;
}

static int install_hooks(void) {
  int cnt = 0;
  if (objc_getClass("APSIdentityUtilities") != Nil) {
    cnt += hook_method("APSIdentityUtilities", "baaPushIdentityEnabled", (IMP)hook_baa_enabled, (IMP*)&orig_baa_enabled) ? 1 : 0;
    cnt += hook_method("APSIdentityUtilities", "useMultiIdentityProvider", (IMP)hook_use_multi, (IMP*)&orig_use_multi) ? 1 : 0;
    cnt += hook_method("APSIdentityUtilities", "deviceIdentitySupported", (IMP)hook_dev_id_supported, (IMP*)&orig_dev_id_supported) ? 1 : 0;
    cnt += hook_method("APSIdentityUtilities", "albertIdentitySupported", (IMP)hook_albert_supported, (IMP*)&orig_albert_supported) ? 1 : 0;
  }
  if (objc_getClass("APSKeychainClientIdentityProvider") != Nil) {
    cnt += hook_method("APSKeychainClientIdentityProvider", "_copyClientIdentityFromKeychain:", (IMP)hook_copy_identity, (IMP*)&orig_copy_identity) ? 1 : 0;
    cnt += hook_method("APSKeychainClientIdentityProvider", "hasUnderlyingIdentityChanged", (IMP)hook_has_underlying_changed, (IMP*)&orig_has_underlying_changed) ? 1 : 0;
  }
  return cnt;
}

// APS classes may live in a framework that is not mapped yet when this dylib is
// loaded; retry on every newly added image (same idea as AuthCompat).
static bool g_in_add_image = false;
static int g_installed = 0;

static void on_image_added(const struct mach_header* mh, intptr_t slide) {
  (void)mh;
  (void)slide;
  if (g_in_add_image || g_installed >= 6) return;
  g_in_add_image = true;
  g_installed += install_hooks();
  g_in_add_image = false;
}

__attribute__((constructor))
static void annibale_apns_init(void) {
  const char* p = getprogname();
  if (p == NULL || strcmp(p, "apsd") != 0) return;
  g_is_apsd = true;

  g_installed += install_hooks();
  _dyld_register_func_for_add_image(on_image_added);
  apns_logf("loaded pid=%d hooks=%d state_dir=%s", (int)getpid(), g_installed, kStateDir);
}
