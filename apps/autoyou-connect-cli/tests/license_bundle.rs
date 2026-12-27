// Copyright (c) 2026 OpenStorey LLC.
// SPDX-License-Identifier: Apache-2.0

//! License-boundary checks run by the normal workspace regression gate.
//! These read source/configuration only and never start an engine or profile.
use serde_json::Value;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

#[test]
fn connect_uses_the_complete_standard_apache_license() {
    let root = root();
    let license = std::fs::read_to_string(root.join("LICENSE")).unwrap();
    // Independent, retained upstream copy: ignore only line wrapping/EOL style.
    let standard = std::fs::read_to_string(root.join("vendor/dimpl/LICENSE-APACHE.txt")).unwrap();
    assert_eq!(license.split_whitespace().collect::<Vec<_>>(), standard.split_whitespace().collect::<Vec<_>>());
    let notice = std::fs::read_to_string(root.join("NOTICE")).unwrap();
    assert!(notice.contains("MIT OR Apache-2.0"));
    assert!(notice.contains("This NOTICE is informational and does not modify the Apache License."));
    let browser_license = std::fs::read_to_string(root.join("platforms/chrome/extension/LICENSE.txt")).unwrap();
    assert_eq!(license.split_whitespace().collect::<Vec<_>>(), browser_license.split_whitespace().collect::<Vec<_>>());
    let browser_notice = std::fs::read_to_string(root.join("platforms/chrome/extension/NOTICE.txt")).unwrap();
    assert_eq!(notice.replace("\r\n", "\n"), browser_notice.replace("\r\n", "\n"));
}

#[test]
fn cargo_resolves_apache_for_every_first_party_package() {
    let output = Command::new(env!("CARGO"))
        .current_dir(root())
        .args(["metadata", "--no-deps", "--offline", "--locked", "--format-version", "1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "cargo metadata must resolve without changing the lockfile");
    let metadata: Value = serde_json::from_slice(&output.stdout).unwrap();
    let packages = metadata["packages"].as_array().unwrap();
    assert!(!packages.is_empty());
    for package in packages {
        assert_eq!(package["license"], "Apache-2.0", "package {} has the wrong effective license", package["name"]);
        assert!(package["license_file"].is_null(), "do not inherit the monorepo's personal-use license");
    }
}

#[test]
fn desktop_bundles_the_connect_license_and_retained_notices() {
    let root = root();
    let desktop = root.join("apps/autoyou-connect-desktop");
    let config: Value = serde_json::from_str(&std::fs::read_to_string(desktop.join("tauri.conf.json")).unwrap()).unwrap();
    let bundle = &config["bundle"];
    assert_eq!(bundle["license"], "Apache-2.0");
    assert_eq!(desktop.join(bundle["licenseFile"].as_str().unwrap()).canonicalize().unwrap(), root.join("LICENSE"));
    let resources = bundle["resources"].as_object().unwrap();
    let required = [
        "LICENSE",
        "NOTICE",
        "THIRD-PARTY-NOTICES.md",
        "licenses/dimpl/LICENSE-MIT.txt",
        "licenses/dimpl/LICENSE-APACHE.txt",
        "licenses/dependencies.json",
    ];
    for target in required {
        let (source, _) = resources
            .iter()
            .find(|(_, value)| value.as_str() == Some(target))
            .unwrap_or_else(|| panic!("missing bundled notice: {target}"));
        let source = desktop.join(source).canonicalize().unwrap();
        assert!(source.starts_with(&root), "legal resources must come from the Connect workspace");
        assert!(std::fs::metadata(source).unwrap().len() > 0);
        assert!(Path::new(target).components().all(|part| matches!(part, Component::Normal(_))));
    }
}

#[test]
fn first_party_sources_have_no_conflicting_personal_use_headers() {
    fn check(dir: &Path) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_symlink()
                || matches!(
                    path.file_name().and_then(|s| s.to_str()),
                    Some("target" | "dist" | "build" | "node_modules" | ".git" | ".gradle")
                )
            {
                continue;
            }
            if path.is_dir() {
                check(&path);
            } else if matches!(
                path.extension().and_then(|s| s.to_str()),
                Some("rs" | "js" | "css" | "swift" | "kt" | "sh" | "ps1")
            ) {
                let source = std::fs::read_to_string(&path).unwrap();
                let header = source.lines().take(5).collect::<Vec<_>>().join("\n");
                assert!(
                    !header.contains("Licensed under the AutoYou Source-Available License"),
                    "conflicting header: {}",
                    path.display()
                );
            }
        }
    }
    let root = root();
    for dir in ["crates", "apps", "platforms"] {
        check(&root.join(dir));
    }
}
