/*
 * C-consumer harness for hookworm.
 *
 * Links the `hookworm_capi` cdylib and drives the full hook lifecycle against a
 * C function in this program, proving the library works across the FFI boundary
 * on each supported OS. Prints a PASS/FAIL line per step and returns non-zero
 * if any check fails. Build and run via capi/run.sh (Linux) or capi/run.ps1
 * (Windows).
 */
#include <stdint.h>
#include <stdio.h>

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

/* Opaque handle from the Rust cdylib. */
typedef struct InlineHook InlineHook;
extern InlineHook *hookworm_install_at(void *target, const void *detour);
extern int hookworm_enable(InlineHook *hook);
extern int hookworm_disable(InlineHook *hook);
extern int hookworm_uninstall(InlineHook *hook);
extern void hookworm_free(InlineHook *hook);

/*
 * Deterministic target with a prologue larger than the 14-byte JMP stub.
 * NOINLINE keeps the compiler from folding it into main(); building without
 * optimization (the default for the run scripts) guarantees a fat prologue.
 */
NOINLINE uint64_t compute(uint64_t seed) {
  uint64_t a = seed + 1;
  uint64_t b = a * 3;
  uint64_t c = b ^ 0x55;
  uint64_t d = c + a;
  return d + b + c;
}

/* Full-replacement detour: ignores the original entirely. */
NOINLINE uint64_t detour(uint64_t seed) {
  (void)seed;
  return 0xDEAD;
}

static int passed = 0;
static int failed = 0;

static void check(const char *label, int ok, const char *detail) {
  if (ok) {
    passed++;
    printf("[PASS] %s: %s\n", label, detail);
  } else {
    failed++;
    printf("[FAIL] %s: %s\n", label, detail);
  }
}

int main(void) {
  char msg[128];
  printf("hookworm C harness\n");

  uint64_t baseline = compute(7);
  snprintf(msg, sizeof msg, "compute(7) = %llu", (unsigned long long)baseline);
  check("baseline", baseline != 0xDEAD, msg);

  InlineHook *hook = hookworm_install_at((void *)compute, (const void *)detour);
  if (hook == NULL) {
    printf("[FAIL] install: hookworm_install_at returned null\n");
    return 1;
  }
  snprintf(msg, sizeof msg, "detour returned %#llx",
           (unsigned long long)compute(7));
  check("install", compute(7) == 0xDEAD, msg);

  check("disable", hookworm_disable(hook) == 0, "rc = 0");
  snprintf(msg, sizeof msg, "compute(7) = %llu",
           (unsigned long long)compute(7));
  check("disable runs original", compute(7) == baseline, msg);

  check("enable", hookworm_enable(hook) == 0, "rc = 0");
  snprintf(msg, sizeof msg, "compute(7) = %#llx",
           (unsigned long long)compute(7));
  check("enable re-routes to detour", compute(7) == 0xDEAD, msg);

  check("uninstall", hookworm_uninstall(hook) == 0, "rc = 0");
  snprintf(msg, sizeof msg, "compute(7) = %llu",
           (unsigned long long)compute(7));
  check("uninstall restores original", compute(7) == baseline, msg);

  hookworm_free(hook);

  printf("\n%d passed, %d failed\n", passed, failed);
  return failed > 0 ? 1 : 0;
}
