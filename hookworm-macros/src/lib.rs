//! Proc-macro support for `hookworm`. Not meant to be used directly — see
//! `hookworm::detour` (re-exported at the `hookworm` crate root) for the
//! public API and usage examples.

#![warn(missing_docs)]

use proc_macro::TokenStream;
use quote::quote;
use syn::{Expr, ItemFn, parse_macro_input};

/// Wrap a detour function's body in `hookworm::hook::detour_guard`, so a
/// panic inside returns a fallback value instead of unwinding across the
/// (typically C) ABI boundary.
///
/// Accepts one optional argument, `fallback = <expr>`; without it, the
/// fallback is `Default::default()` for the function's return type.
///
/// ```ignore
/// #[hookworm::detour]
/// extern "C" fn my_detour(x: i32) -> i32 { x * 2 }
///
/// #[hookworm::detour(fallback = 0)]
/// extern "C" fn my_detour(x: i32) -> i32 { x * 2 }
/// ```
///
/// Only the function body is rewritten — visibility, `extern` ABI, `unsafe`,
/// generics, and other attributes on the item pass through unchanged.
#[proc_macro_attribute]
pub fn detour(attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut fallback: Option<Expr> = None;
    let attr_parser = syn::meta::parser(|meta| {
        if meta.path.is_ident("fallback") {
            fallback = Some(meta.value()?.parse()?);
            Ok(())
        } else {
            Err(meta.error("hookworm::detour: expected `fallback = <expr>`"))
        }
    });
    parse_macro_input!(attr with attr_parser);

    let ItemFn {
        attrs,
        vis,
        sig,
        block,
        ..
    } = parse_macro_input!(item as ItemFn);

    let fallback = fallback.unwrap_or_else(|| syn::parse_quote!(Default::default()));

    quote! {
        #(#attrs)*
        #vis #sig {
            ::hookworm::hook::detour_guard(#fallback, move || #block)
        }
    }
    .into()
}
