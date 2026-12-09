use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use colored::*;

use crate::ui;
use crate::session::Session;

pub fn default_creds() -> Vec<(&'static str, &'static str)> {
    vec![
        ("root", ""),
        ("root", "root"),
        ("admin", "admin"),
        ("admin", ""),
        ("root", "admin"),
        ("admin", "password"),
        ("root", "password"),
        ("root", "toor"),
        ("user", "user"),
        ("admin", "1234"),
        ("root", "1234"),
        ("root", "12345"),
        ("root", "calvin"),
        ("ubnt", "ubnt"),
        ("root", "vizxv"),
        ("root", "xc3511"),
        ("root", "Zte521"),
        ("admin", "admin1234"),
        ("supervisor", "supervisor"),
        ("guest", "guest"),
    ]
}

/// Canonical interactive-shell prompt patterns, shared by shell_probe,
/// cred_brute and autoroot (single source of truth). Loose on purpose: a prompt
/// match is only the cheap first signal. Real execution is confirmed separately
/// with Session::verify_shell, so a prompt-shaped string in log noise cannot by
/// itself declare success.
pub fn shell_prompts() -> Vec<String> {
    [
        "/ #", "~ #", "~#", "/ $", "~ $", "# ", "$ ",
        "root@", "busybox", "/bin/sh:", "sh-", "ash:",
        "can't access tty", "please press enter to activate",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Probe for an already-open interactive shell on the console (the autologin
/// case) without touching the bootloader. Nudges the line, looks for a prompt,
/// then VERIFIES real command execution before declaring success. On success,
/// optionally hands over to an interactive bridge.
pub fn shell_probe(
    port: &str,
    baud: u32,
    interactive_after: bool,
    running: Arc<AtomicBool>,
) -> Result<bool, Box<dyn Error>> {
    println!(
        "\n{}",
        "=== SHELL PROBE (console, no bootloader) ===".bold().magenta()
    );
    let mut s = Session::open(port, baud, running.clone())?;
    s.echo = true;
    let prompts = shell_prompts();

    // Phase 1: nudge for a prompt. Enter, then Ctrl-C (break into app consoles),
    // then two more newlines. A prompt match only drives the nudges; it is not
    // proof on its own.
    let nudges: &[&[u8]] = &[b"\r\n", b"\x03", b"\r\n\r\n"];
    let mut saw_prompt = false;
    for n in nudges {
        if !running.load(Ordering::SeqCst) {
            break;
        }
        s.send(n)?;
        if s.expect(&prompts, Duration::from_millis(1200)).is_some() {
            saw_prompt = true;
            break;
        }
    }
    if saw_prompt {
        ui::detail("prompt seen; verifying real command execution...");
    } else {
        ui::detail("no prompt matched; verifying execution anyway...");
    }

    // Phase 2: the real test. Only arithmetic that comes back evaluated proves a
    // shell; this rejects dumb-TTY echo and log noise that merely contains '#'.
    if s.verify_shell(Duration::from_secs(3)) {
        ui::win(
            "SHELL CONFIRMED",
            &format!("{} @ {} baud (command execution verified)", port, baud),
        );
        if interactive_after && running.load(Ordering::SeqCst) {
            ui::step(
                "*",
                "Interactive bridge (type to send, Ctrl-C exits). Try: id; uname -a",
            );
            s.send_line("")?;
            s.interactive()?;
        }
        Ok(true)
    } else {
        ui::warn("no shell confirmed (input echoed but not executed, or console silent/locked)");
        Ok(false)
    }
}

pub fn cred_brute(
    port: &str,
    baud: u32,
    creds: &[(&str, &str)],
    running: Arc<AtomicBool>,
) -> Result<Option<(String, String)>, Box<dyn Error>> {
    println!("\n{}", "=== CONSOLE CREDENTIAL TEST ===".bold().magenta());
    let mut s = Session::open(port, baud, running.clone())?;
    s.echo = true;
    let login_pats = vec!["login:".to_string(), "username:".to_string()];
    let pass_pats = vec!["password:".to_string(), "password".to_string()];

    for (u, p) in creds {
        if !running.load(Ordering::SeqCst) {
            break;
        }
        s.send_line("")?;
        if s.expect(&login_pats, Duration::from_secs(4)).is_none() {
            // try once more after a nudge; the device may be mid-boot
            s.send_line("")?;
            s.expect(&login_pats, Duration::from_secs(4));
        }
        s.send_line(u)?;
        s.expect(&pass_pats, Duration::from_secs(3));
        s.send_line(p)?;
        let out = s.collect(Duration::from_secs(3)).to_ascii_lowercase();
        let rejected = out.contains("incorrect")
            || out.contains("login incorrect")
            || out.contains("failed")
            || out.contains("login:");
        // Confirm with real command execution rather than trusting a prompt-shaped
        // substring, which boot/log noise can contain. verify_shell sends an
        // arithmetic echo and requires the evaluated result back.
        if !rejected && s.verify_shell(Duration::from_secs(3)) {
            ui::win(
                "VALID CREDENTIALS",
                &format!("{}:{}", u, if p.is_empty() { "<empty>" } else { p }),
            );
            return Ok(Some((u.to_string(), p.to_string())));
        }
        ui::detail(&format!("{}:{} rejected", u, if p.is_empty() { "<empty>" } else { p }));
    }
    println!("{}", "no default credentials worked".yellow());
    Ok(None)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Secret {
    pub category: &'static str,
    pub evidence: String,
}

pub fn extract_secrets(text: &str) -> Vec<Secret> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let low = line.to_ascii_lowercase();
        let category: Option<&'static str> = if line.contains("PRIVATE KEY") {
            Some("private-key")
        } else if line.contains("BEGIN CERTIFICATE") {
            Some("certificate")
        } else if line.contains("eyJ") && line.matches('.').count() >= 2 {
            Some("jwt")
        } else if line.contains("AKIA") {
            Some("aws-access-key")
        } else if line.contains("AIza") {
            Some("google-api-key")
        } else if line.contains("ghp_") || line.contains("github_pat_") {
            Some("github-token")
        } else if low.contains("xoxb-") || low.contains("xoxp-") {
            Some("slack-token")
        } else if low.contains("psk=")
            || low.contains("wpa_passphrase")
            || low.contains("wifi_key")
            || (low.contains("wlan") && low.contains("key"))
        {
            Some("wifi-key")
        } else if line.contains("$1$")
            || line.contains("$5$")
            || line.contains("$6$")
            || line.contains("$y$")
        {
            Some("password-hash")
        } else if low.contains("ethaddr=") {
            Some("mac-address")
        } else if (low.contains("password")
            || low.contains("passwd")
            || low.contains("secret")
            || low.contains("api_key")
            || low.contains("apikey")
            || low.contains("token"))
            && line.contains('=')
        {
            Some("credential")
        } else if low.starts_with("serial") && line.contains('=') {
            Some("serial-number")
        } else {
            None
        };
        if let Some(c) = category {
            out.push(Secret {
                category: c,
                evidence: line.chars().take(200).collect(),
            });
        }
    }
    out
}

pub fn harvest(
    port: &str,
    baud: u32,
    out_path: Option<&str>,
    running: Arc<AtomicBool>,
) -> Result<(), Box<dyn Error>> {
    println!("\n{}", "=== SECRET HARVEST ===".bold().magenta());
    let mut s = Session::open(port, baud, running)?;
    s.echo = true;
    s.send_line("")?;
    s.collect(Duration::from_millis(400));

    let cmds = [
        "id",
        "cat /proc/version",
        "cat /etc/passwd",
        "cat /etc/shadow 2>/dev/null",
        "nvram show 2>/dev/null | head -40",
        "cat /etc/config/wireless 2>/dev/null",
        "printenv 2>/dev/null",
        "cat /proc/cpuinfo 2>/dev/null | head -20",
    ];
    s.start_capture();
    for c in cmds {
        s.send_line(c)?;
        s.collect(Duration::from_secs(2));
    }
    let text = String::from_utf8_lossy(&s.log).into_owned();
    let secrets = extract_secrets(&text);

    if secrets.is_empty() {
        ui::warn("no secrets matched");
    } else {
        ui::win("SECRETS FOUND", &format!("{} item(s)", secrets.len()));
    }
    for sec in &secrets {
        println!("  {:<16} {}", sec.category.cyan(), sec.evidence);
    }
    if let Some(path) = out_path {
        std::fs::write(path, &text)?;
        println!("{} full transcript saved to {}", "[*]".cyan(), path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_detection() {
        let t = "wifi_key=SuperSecret123\n\
                 normal line\n\
                 ethaddr=00:11:22:33:44:55\n\
                 foo password=hunter2\n\
                 root:$6$abcd$xyz:18000:0:99999:7:::\n\
                 -----BEGIN RSA PRIVATE KEY-----";
        let s = extract_secrets(t);
        let cats: Vec<_> = s.iter().map(|x| x.category).collect();
        assert!(cats.contains(&"wifi-key"));
        assert!(cats.contains(&"mac-address"));
        assert!(cats.contains(&"credential"));
        assert!(cats.contains(&"password-hash"));
        assert!(cats.contains(&"private-key"));
    }

    #[test]
    fn no_false_positive_on_plain_text() {
        let s = extract_secrets("the quick brown fox\njumps over\n");
        assert!(s.is_empty());
    }

    #[test]
    fn default_creds_nonempty() {
        assert!(default_creds().len() >= 10);
    }

    #[test]
    fn shell_prompts_cover_common_forms() {
        let p = shell_prompts();
        assert!(!p.is_empty());
        // must include the spaceless busybox form seen on real devices
        assert!(p.iter().any(|s| s == "~#"));
        assert!(p.iter().any(|s| s == "root@"));
    }
}
