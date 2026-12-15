//! blkid — filesystem prober CLI.

use sigmaos_blkid::{probe, probe_all};
use std::env;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "blkid [OPTIONS] [DEVICE...]
Probe filesystems and print attributes.

Options:
  -p, --probe      low-level probe (always on here)
  -t, --match-tag  match only TYPE=tag
  -o, --output     output format: full (default), export, value
  -c, --cache-file cache file (ignored; we always probe)
  -h, --help       this help
  -V, --version    version
With no DEVICE, scans /dev entries with 'blkid -p' semantics skipped;
pass devices explicitly.
";

fn main() -> ExitCode {
    let mut output = "full".to_string();
    let mut match_tag: Option<String> = None;
    let mut devices: Vec<String> = Vec::new();
    let mut args = env::args().skip(1).peekable();
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("blkid 0.1.0 (SigmaOS)");
                return ExitCode::SUCCESS;
            }
            "-p" | "--probe" | "-c" | "--cache-file" => {
                if a == "-c" || a == "--cache-file" {
                    let _ = args.next();
                }
            }
            "-o" | "--output" => output = args.next().unwrap_or_else(|| "full".into()),
            "-t" | "--match-tag" => match_tag = args.next(),
            _ if a.starts_with('-') => {
                eprintln!("blkid: invalid option: {a}");
                return ExitCode::from(1);
            }
            _ => devices.push(a),
        }
    }
    if devices.is_empty() {
        // default: probe all /dev entries that are block devices or images
        if let Ok(rd) = std::fs::read_dir("/dev") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("sd")
                    || n.starts_with("vd")
                    || n.starts_with("nvme")
                    || n.starts_with("mmcblk")
                    || n.starts_with("loop")
                {
                    devices.push(e.path().to_string_lossy().to_string());
                }
            }
        }
    }
    let results = match probe_all(&devices) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("blkid: {e}");
            return ExitCode::from(1);
        }
    };
    let mut found = false;
    for (dev, fields) in &results {
        if fields.is_empty() {
            continue;
        }
        if let Some(tag) = &match_tag {
            // -t TYPE=ext4 or -t ext4
            let want = tag.strip_prefix("TYPE=").unwrap_or(tag);
            if fields.get("TYPE").map(|t| t.as_str()) != Some(want) {
                continue;
            }
        }
        found = true;
        match output.as_str() {
            "export" => {
                for (k, v) in fields {
                    println!("{k}=\"{v}\"");
                }
            }
            "value" => {
                // print only the value of first field? blkid -o value prints
                // values space-separated for single tag
                let vals: Vec<&String> = fields.values().collect();
                println!(
                    "{}",
                    vals.iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }
            _ => {
                let mut parts = Vec::new();
                for (k, v) in fields {
                    parts.push(format!("{k}=\"{v}\""));
                }
                println!("{dev}: {}", parts.join(" "));
            }
        }
    }
    if !found && match_tag.is_some() {
        return ExitCode::from(2); // blkid returns 2 when no match
    }
    ExitCode::SUCCESS
}
