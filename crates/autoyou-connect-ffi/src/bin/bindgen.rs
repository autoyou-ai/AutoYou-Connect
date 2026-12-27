// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Generates Kotlin, Swift and Python bindings from a built library:
//! `autoyou-connect-bindgen <path to libautoyou_connect_ffi> <out dir>`.
//! Never linked into a product runtime.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: autoyou-connect-bindgen <native-library> <output-directory>");
        std::process::exit(2);
    }
    let result = uniffi::generate(uniffi::GenerateOptions {
        languages: vec![uniffi::TargetLanguage::Kotlin, uniffi::TargetLanguage::Swift, uniffi::TargetLanguage::Python],
        source: args[0].clone().into(),
        out_dir: args[1].clone().into(),
        format: false,
        metadata_no_deps: true,
        ..Default::default()
    });
    if let Err(error) = result {
        eprintln!("binding generation failed: {error:#}");
        std::process::exit(1);
    }
}
