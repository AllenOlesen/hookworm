#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

extern uint64_t add_rust(uint64_t, uint64_t);

void hook_me() {
  printf("NOT hooked!\n");
  return;
}

int main() {
  uint64_t left = 123456789;
  uint64_t right = 21421324;
  uint64_t sum = 0;
  printf("In C using [%lu] [%lu]\n", left, right);
  sum = add_rust(left, right);
  printf("In C sum [%lu]\n", sum);

  hook_me();
  return 0;
}
