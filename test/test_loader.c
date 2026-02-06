#include "test_loader.h"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
extern uint64_t add_rust(uint64_t, uint64_t);
extern void * install_hooks_from_c();
extern void * disable_hook_from_c(void * hook_ptr);

__attribute__((visibility("default"))) void hook_me() {
    int a = 4;
    int b = 2;
    (void)a;
    a = b + 66;
    b = a + b;
    a = b + a;


  int i = rand();
  int x = rand();
  int z = i + x + a;
  z = z  + b + z * b;
  printf("%d %d %d", i, x, z);
  printf("NOT hooked!\n");
  return;
}

int main() {
  void *h = dlopen(NULL, RTLD_LAZY | RTLD_LOCAL);
  if (h == NULL) {
    printf("failed to dlopen %s\n", dlerror());
    return -1;
  }

  void *func = dlsym(h, "hook_me");
  if (func == NULL) {
    printf("failed to dlsym %s\n", dlerror());
    return -1;
  }
  printf("Found hook_me in C @ %p\n", func);
  void * hook = install_hooks_from_c();
  printf("hook @ %p\n", hook);
  hook_me();

  // Disabling hook (nut not uninstalling)
  printf("disableing hook @ %p\n", hook);
  void * ret = disable_hook_from_c(hook);
  printf("ret: %p\n", ret);
  hook_me();
  dlclose(h);
  return 0;
}
