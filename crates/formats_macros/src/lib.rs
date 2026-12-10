// Copyright 2023 The Fuchsia Authors. All rights reserved.
// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Derive macro for [`formats::TypeFingerprint`], capturing the Serde-relevant field and variant
//! layout of frozen persistent types.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{
    Attribute, Data, DataEnum, DataStruct, DeriveInput, Expr, Field, Fields, Ident, LitStr, Path,
    Token, parse_macro_input,
};

#[proc_macro_derive(TypeFingerprint, attributes(serde))]
pub fn derive_type_fingerprint(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let expanded = match &input.data {
        Data::Struct(data) => derive_struct(&input.ident, data),
        Data::Enum(data) => derive_enum(&input.ident, data),
        Data::Union(_) => {
            Err(syn::Error::new_spanned(&input, "TypeFingerprint does not support unions"))
        }
    };
    match expanded {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

/// Extracts `module` from `#[serde(with = "module")]` while ignoring other serde attributes.
fn serde_with_module(attrs: &[Attribute]) -> syn::Result<Option<Path>> {
    let mut module = None;
    for attr in attrs {
        if !attr.path().is_ident("serde") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("with") {
                let lit: LitStr = meta.value()?.parse()?;
                module = Some(lit.parse::<Path>()?);
            } else if meta.input.peek(Token![=]) {
                let _: Expr = meta.value()?.parse()?;
            } else if meta.input.peek(syn::token::Paren) {
                let content;
                syn::parenthesized!(content in meta.input);
                let _: TokenStream = content.parse()?;
            }
            Ok(())
        })?;
    }
    Ok(module)
}

fn field_fingerprint(field: &Field) -> syn::Result<TokenStream> {
    let ty = &field.ty;
    if let Some(module) = serde_with_module(&field.attrs)? {
        Ok(quote! { #module::fingerprint::<#ty>() })
    } else {
        Ok(quote! { <#ty as ::formats::TypeFingerprint>::fingerprint() })
    }
}

fn join_comma(parts: Vec<TokenStream>) -> TokenStream {
    let mut out = quote! { "" };
    for (idx, part) in parts.into_iter().enumerate() {
        if idx > 0 {
            out = quote! { #out + "," };
        }
        out = quote! { #out + #part };
    }
    out
}

fn encode_fields(fields: &Fields) -> syn::Result<Vec<TokenStream>> {
    match fields {
        Fields::Unit => Ok(Vec::new()),
        Fields::Named(named) => named
            .named
            .iter()
            .map(|field| {
                let expr = field_fingerprint(field)?;
                if let Some(ident) = &field.ident {
                    let name = ident.to_string();
                    Ok(quote! { #name + ":" + &(#expr) })
                } else {
                    Ok(quote! { &(#expr) })
                }
            })
            .collect(),
        Fields::Unnamed(unnamed) => unnamed
            .unnamed
            .iter()
            .map(|field| {
                let expr = field_fingerprint(field)?;
                Ok(quote! { &(#expr) })
            })
            .collect(),
    }
}

fn derive_struct(ident: &Ident, data: &DataStruct) -> syn::Result<TokenStream> {
    let body = join_comma(encode_fields(&data.fields)?);
    Ok(quote! {
        impl ::formats::TypeFingerprint for #ident {
            fn fingerprint() -> ::std::string::String {
                "struct {".to_owned() + #body + "}"
            }
        }
    })
}

fn derive_enum(ident: &Ident, data: &DataEnum) -> syn::Result<TokenStream> {
    let variants = data
        .variants
        .iter()
        .map(|variant| {
            let name = variant.ident.to_string();
            let fields = encode_fields(&variant.fields)?;
            if fields.is_empty() {
                Ok(quote! { #name })
            } else {
                let joined = join_comma(fields);
                Ok(quote! { #name + "(" + #joined + ")" })
            }
        })
        .collect::<syn::Result<Vec<_>>>()?;
    let body = join_comma(variants);
    Ok(quote! {
        impl ::formats::TypeFingerprint for #ident {
            fn fingerprint() -> ::std::string::String {
                "enum {".to_owned() + #body + "}"
            }
        }
    })
}
