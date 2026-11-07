/// Declare a static, ergonomic wrapper over [`hook::TypedHook`](crate::hook::TypedHook),
/// modeled on retour-rs's `static_detour!`. Hides the `static
/// OnceLock<TypedHook<F>>` boilerplate and lets the detour be a closure —
/// which may capture state — instead of a bare `extern` fn. Call
/// `.call(args)` from inside the closure to invoke the original.
///
/// Generates a value with four methods: `initialize` installs the hook but
/// leaves it disabled (unlike [`hook::TypedHook::install`](crate::hook::TypedHook::install),
/// which activates immediately); `enable`/`disable` route the target to the
/// detour or back to its original behavior; `call` invokes the original from
/// inside the detour.
///
/// Must be invoked at module scope, not inside a function body — the
/// generated code resolves the static via a `super::` path relative to
/// wherever the macro is expanded.
///
/// # Safety
///
/// `initialize`, `enable`, and `disable` are `unsafe`, with the same
/// contract as the identically-named methods on
/// [`hook::TypedHook`](crate::hook::TypedHook): hook operations must be
/// serialized, and no thread may be executing the target function
/// concurrently with an install/enable/disable call.
///
/// ```
/// hookworm::static_detour! {
///     static COMPUTE_HOOK: extern "C" fn(x: i32) -> i32;
/// }
///
/// // A one-line body like `x * 2` optimizes down to a couple of bytes — too
/// // short for the 14-byte hook stub. Chaining a few ops keeps the compiled
/// // prologue long enough to hook in a release build.
/// #[inline(never)]
/// extern "C" fn compute(x: i32) -> i32 {
///     let a = x.wrapping_add(1);
///     let b = a.wrapping_mul(3);
///     let c = b ^ 0x55;
///     let d = c.wrapping_add(a);
///     d.wrapping_add(b).wrapping_add(c)
/// }
///
/// # fn main() -> hookworm::hook::Result<()> {
/// use std::hint::black_box;
///
/// // `black_box` on both sides of each call below is load-bearing, not
/// // decoration: `compute` looks pure to the optimizer, which doesn't know
/// // hookworm rewrites its machine code between calls. Without it, the
/// // compiler treats repeated `compute(21)` call sites as redundant and
/// // reuses the first result — silently hiding the hook taking effect.
/// let baseline = black_box(compute(black_box(21)));
/// unsafe {
///     COMPUTE_HOOK.initialize(compute, |x| COMPUTE_HOOK.call(x) + 1)?;
///     COMPUTE_HOOK.enable()?;
/// }
/// assert_eq!(black_box(compute(black_box(21))), baseline + 1);
///
/// unsafe { COMPUTE_HOOK.disable() }?;
/// assert_eq!(black_box(compute(black_box(21))), baseline);
/// # Ok(()) }
/// ```
#[macro_export]
macro_rules! static_detour {
    ($vis:vis static $name:ident : extern $abi:literal fn($($arg:ident : $arg_ty:ty),* $(,)?) ;) => {
        $crate::static_detour! {
            $vis static $name: extern $abi fn($($arg : $arg_ty),*) -> ();
        }
    };
    ($vis:vis static $name:ident : extern $abi:literal fn($($arg:ident : $arg_ty:ty),* $(,)?) -> $ret:ty ;) => {
        #[allow(non_snake_case)]
        mod $name {
            pub struct Detour {
                hook: ::std::sync::OnceLock<
                    $crate::hook::TypedHook<extern $abi fn($($arg_ty),*) -> $ret>,
                >,
                closure: ::std::sync::OnceLock<
                    ::std::boxed::Box<dyn Fn($($arg_ty),*) -> $ret + Send + Sync>,
                >,
            }

            impl Detour {
                pub const fn new() -> Self {
                    Self {
                        hook: ::std::sync::OnceLock::new(),
                        closure: ::std::sync::OnceLock::new(),
                    }
                }

                /// Installs the hook but leaves it disabled — call
                /// [`Self::enable`] to route the target to `detour`.
                ///
                /// # Safety
                /// Same as `TypedHook::install`. Also, nothing may call the target
                /// until this returns, even on this thread (a logger hookworm's
                /// install path calls, say): until then the target can route to a
                /// shim that has no closure yet, which aborts the process.
                pub unsafe fn initialize(
                    &self,
                    target: extern $abi fn($($arg_ty),*) -> $ret,
                    detour: impl Fn($($arg_ty),*) -> $ret + Send + Sync + 'static,
                ) -> $crate::hook::Result<()> {
                    if self.hook.get().is_some() {
                        return Err($crate::hook::HookError::SlotInitialized);
                    }

                    extern $abi fn shim($($arg: $arg_ty),*) -> $ret {
                        (super::$name.closure.get())
                            .expect("hookworm: static_detour shim invoked before initialize completed")(
                            $($arg),*
                        )
                    }

                    let hook = unsafe {
                        $crate::hook::TypedHook::install(stringify!($name), target, shim)
                    }?;
                    // `TypedHook::install` activates the target immediately; disable it
                    // right away so `initialize` leaves the hook inactive, matching
                    // retour-rs's semantics — the caller opts in via `enable`.
                    unsafe { hook.disable() }?;
                    // Stored only once install and disable have succeeded, so a failed
                    // attempt leaves this static empty and `initialize` can be retried.
                    // Installing inactive (#7) would remove the window before this where
                    // the target routes to a shim with no closure.
                    self.closure
                        .set(::std::boxed::Box::new(detour))
                        .map_err(|_| $crate::hook::HookError::SlotInitialized)?;
                    self.hook
                        .set(hook)
                        .map_err(|_| $crate::hook::HookError::SlotInitialized)?;
                    Ok(())
                }

                pub fn call(&self, $($arg: $arg_ty),*) -> $ret {
                    (self
                        .hook
                        .get()
                        .expect("hookworm: static_detour called before initialize")
                        .original())($($arg),*)
                }

                /// # Safety
                /// Same as `TypedHook::enable`.
                pub unsafe fn enable(&self) -> $crate::hook::Result<()> {
                    unsafe {
                        self.hook
                            .get()
                            .expect("hookworm: static_detour enabled before initialize")
                            .enable()
                    }
                }

                /// # Safety
                /// Same as `TypedHook::disable`.
                pub unsafe fn disable(&self) -> $crate::hook::Result<()> {
                    unsafe {
                        self.hook
                            .get()
                            .expect("hookworm: static_detour disabled before initialize")
                            .disable()
                    }
                }
            }
        }

        #[allow(non_snake_case)]
        $vis static $name: $name::Detour = $name::Detour::new();
    };
}
