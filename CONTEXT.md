# hookworm

Runtime inline function hooking for x86_64 Linux and Windows: redirecting calls to an existing function into a replacement, while keeping the original callable.

## Language

### Hook states

**Installed**:
A hook whose target has been patched and whose trampoline exists; it stays installed until uninstalled.
_Avoid_: Initialized, attached

**Active**:
An installed hook whose target currently routes to the detour. `enable` makes a hook active.
_Avoid_: Enabled, on

**Inactive**:
An installed hook whose target currently routes to the original code. `disable` makes a hook inactive.
_Avoid_: Disabled, off, installed-but-inactive
