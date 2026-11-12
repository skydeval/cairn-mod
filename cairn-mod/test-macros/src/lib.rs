//! `#[cairn_test]`: cairn-mod's database test attribute.
//!
//! It stands where `#[sqlx::test]` stood and takes the same test functions:
//! an `async fn` taking a `PgPool`, or a `PgPoolOptions` and a
//! `PgConnectOptions`. `#[cairn_test(migrations = false)]` gives the test an
//! empty database. The expansion calls `crate::testing::db::run`, which gives
//! each test a fresh database cloned from a migrated template (see that
//! module).

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::punctuated::Punctuated;
use syn::{Error, Expr, ExprLit, ItemFn, Lit, Meta, Token, parse_macro_input};

/// A test with its own fresh database. See the crate docs.
#[proc_macro_attribute]
pub fn cairn_test(args: TokenStream, input: TokenStream) -> TokenStream {
    let args = parse_macro_input!(args with Punctuated::<Meta, Token![,]>::parse_terminated);
    let input = parse_macro_input!(input as ItemFn);
    match expand(args, input) {
        Ok(tokens) => tokens.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

fn expand(args: Punctuated<Meta, Token![,]>, input: ItemFn) -> syn::Result<TokenStream2> {
    let mut migrations = true;
    for arg in args {
        match &arg {
            Meta::NameValue(nv)
                if nv.path.is_ident("migrations")
                    && matches!(
                        &nv.value,
                        Expr::Lit(ExprLit { lit: Lit::Bool(b), .. }) if !b.value
                    ) =>
            {
                migrations = false;
            }
            _ => return Err(Error::new_spanned(&arg, "expected `migrations = false`")),
        }
    }
    if input.sig.asyncness.is_none() {
        return Err(Error::new_spanned(
            &input.sig,
            "a #[cairn_test] function is an async fn",
        ));
    }
    if input.sig.inputs.is_empty() {
        return Err(Error::new_spanned(
            &input.sig,
            "a #[cairn_test] function takes a PgPool, or a PgPoolOptions and a PgConnectOptions",
        ));
    }

    let attrs = &input.attrs;
    let name = &input.sig.ident;
    let inputs = &input.sig.inputs;
    let ret = &input.sig.output;
    let body = &input.block;
    let arg_types = inputs.iter().map(|_| quote! { _ });

    Ok(quote! {
        #(#attrs)*
        #[::core::prelude::v1::test]
        fn #name() #ret {
            async fn #name(#inputs) #ret #body

            // A coercion site, so the call picks the right `DbTestFn` impl.
            let f: fn(#(#arg_types),*) -> _ = #name;

            crate::testing::db::DbTestFn::run(
                f,
                concat!(module_path!(), "::", stringify!(#name)),
                #migrations,
            )
        }
    })
}
