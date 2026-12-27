// SPDX-License-Identifier: Apache-2.0

//! Native desktop launchers, including WSL's Windows desktop bridge.
//! Arguments are passed directly to executables, never through a shell.

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Identify WSL without assuming a particular network mode or display backend.
pub fn is_wsl() -> bool {
    std::env::var_os("WSL_DISTRO_NAME").is_some()
        || std::env::var_os("WSL_INTEROP").is_some()
        || std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .is_ok_and(|release| release.to_ascii_lowercase().contains("microsoft"))
}

fn run(program: &str, args: &[&OsStr]) -> io::Result<Vec<u8>> {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stderr(Stdio::null());
    if program == "wslpath" {
        let output = command.output()?;
        return if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(io::Error::other(format!("{program} exited with {}", output.status)))
        };
    }
    let child = command.stdout(Stdio::null()).spawn()?;
    if program == "explorer.exe" {
        // Explorer hands the request to the existing desktop process. Its exit
        // code is not an acknowledgement of whether that process opened it.
        reap(child);
        return Ok(Vec::new());
    }
    finish_launch(program, child, Duration::from_millis(750))
}

fn reap(mut child: Child) {
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

fn finish_launch(program: &str, mut child: Child, grace: Duration) -> io::Result<Vec<u8>> {
    // Catch a missing desktop handler's immediate failure, but do not wait for
    // an already-opened browser or file manager to close before returning.
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(Vec::new())
                } else {
                    Err(io::Error::other(format!("{program} exited with {status}")))
                };
            }
            Ok(None) => {}
            Err(error) => {
                reap(child);
                return Err(error);
            }
        }
        if Instant::now() >= deadline {
            reap(child);
            return Ok(Vec::new());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

type Runner<'a> = dyn FnMut(&str, &[&OsStr]) -> io::Result<Vec<u8>> + 'a;

/// Prefer the Linux browser. WSL can use wslview or the Windows default browser
/// when a Linux desktop handler is missing or fails.
pub fn open_url(url: &str) -> io::Result<()> {
    open_url_with(url, is_wsl(), &mut run)
}

fn open_url_with(url: &str, wsl: bool, run: &mut Runner<'_>) -> io::Result<()> {
    if !(url.starts_with("http://") || url.starts_with("https://")) || url.chars().any(char::is_control) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Expected an HTTP or HTTPS URL"));
    }
    let args = [OsStr::new(url)];
    match run("xdg-open", &args) {
        Ok(_) => return Ok(()),
        Err(error) if !wsl => return Err(error),
        Err(_) => {}
    }
    if run("wslview", &args).is_ok() {
        return Ok(());
    }
    run("rundll32.exe", &[OsStr::new("url.dll,FileProtocolHandler"), OsStr::new(url)]).map(|_| ())
}

/// Show a transferred file's directory, or select the file in Windows Explorer
/// after translating its native Linux path with wslpath.
pub fn reveal_file(path: &Path) -> io::Result<()> {
    let path = path.canonicalize()?;
    reveal_file_with(&path, is_wsl(), &mut run)
}

fn reveal_file_with(path: &Path, wsl: bool, run: &mut Runner<'_>) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "The file has no parent directory"))?;
    let args = [parent.as_os_str()];
    match run("xdg-open", &args) {
        Ok(_) => return Ok(()),
        Err(error) if !wsl => return Err(error),
        Err(_) => {}
    }
    if run("wslview", &args).is_ok() {
        return Ok(());
    }
    let windows_path = run("wslpath", &[OsStr::new("-w"), path.as_os_str()])?;
    let windows_path = String::from_utf8(windows_path).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let windows_path = windows_path.trim_end_matches(['\r', '\n']);
    if windows_path.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "wslpath returned an empty path"));
    }
    run("explorer.exe", &[OsStr::new(&format!("/select,{windows_path}"))]).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unavailable() -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, "Synthetic missing desktop handler")
    }

    #[test]
    fn an_early_launcher_failure_is_reported_for_fallback() {
        let child = Command::new("sh").args(["-c", "exit 7"]).spawn().unwrap();
        assert!(finish_launch("synthetic-launcher", child, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn a_running_browser_does_not_hold_the_open_action_until_it_closes() {
        let child = Command::new("sleep").arg("2").spawn().unwrap();
        let started = Instant::now();
        finish_launch("synthetic-launcher", child, Duration::from_millis(20)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(1), "Opening a browser waited for it to close");
    }

    #[test]
    fn native_browser_success_does_not_launch_a_windows_handler() {
        let mut calls = Vec::new();
        open_url_with("http://127.0.0.1:12345/", true, &mut |program, _| {
            calls.push(program.to_string());
            Ok(Vec::new())
        })
        .unwrap();
        assert_eq!(calls, ["xdg-open"]);
    }

    #[test]
    fn native_linux_failure_does_not_try_windows_commands() {
        let mut calls = Vec::new();
        assert!(
            open_url_with("http://localhost:12345/", false, &mut |program, _| {
                calls.push(program.to_string());
                Err(unavailable())
            })
            .is_err()
        );
        assert_eq!(calls, ["xdg-open"]);
    }

    #[test]
    fn wslview_is_preferred_over_the_windows_browser_bridge() {
        let mut calls = Vec::new();
        open_url_with("https://example.invalid/", true, &mut |program, _| {
            calls.push(program.to_string());
            if program == "wslview" { Ok(Vec::new()) } else { Err(unavailable()) }
        })
        .unwrap();
        assert_eq!(calls, ["xdg-open", "wslview"]);
    }

    #[test]
    fn browser_fallback_preserves_the_url_as_one_literal_argument() {
        let url = "http://localhost:12345/#token=synthetic&call=1";
        open_url_with(url, true, &mut |program, args| {
            if program == "rundll32.exe" {
                assert_eq!(args, [OsStr::new("url.dll,FileProtocolHandler"), OsStr::new(url)]);
                Ok(Vec::new())
            } else {
                Err(unavailable())
            }
        })
        .unwrap();
        assert!(open_url_with(url, true, &mut |_, _| Err(unavailable())).is_err());
    }

    #[test]
    fn non_web_urls_and_control_characters_are_never_launched() {
        for url in ["file:///tmp/synthetic", "-option", "http://localhost/\n"] {
            assert!(open_url_with(url, true, &mut |_, _| panic!("Invalid URL was launched")).is_err());
        }
    }

    #[test]
    fn reveal_translates_the_native_file_path_before_selecting_it() {
        let mut calls = Vec::new();
        reveal_file_with(Path::new("/tmp/synthetic folder/file.txt"), true, &mut |program, args| {
            calls.push(program.to_string());
            match program {
                "wslpath" => {
                    assert_eq!(args, [OsStr::new("-w"), OsStr::new("/tmp/synthetic folder/file.txt")]);
                    Ok(b"\\\\wsl.localhost\\Ubuntu\\tmp\\synthetic folder\\file.txt\n".to_vec())
                }
                "explorer.exe" => {
                    assert_eq!(args, [OsStr::new("/select,\\\\wsl.localhost\\Ubuntu\\tmp\\synthetic folder\\file.txt")]);
                    Ok(Vec::new())
                }
                _ => Err(unavailable()),
            }
        })
        .unwrap();
        assert_eq!(calls, ["xdg-open", "wslview", "wslpath", "explorer.exe"]);
    }

    #[test]
    fn reveal_does_not_start_explorer_if_path_translation_fails() {
        assert!(
            reveal_file_with(Path::new("/tmp/synthetic.txt"), true, &mut |program, _| {
                assert_ne!(program, "explorer.exe");
                Err(unavailable())
            })
            .is_err()
        );
    }
}
