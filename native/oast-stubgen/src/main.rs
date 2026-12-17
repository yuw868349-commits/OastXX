//! 小命令行：生成占位清单。参数都是明文，不改全局设置。

use std::env;
use std::fs;
use std::process::ExitCode;

use oast_stubgen::{
    Counts, DEFAULT_ACTIVITIES, DEFAULT_POOLS, DEFAULT_PROVIDERS, DEFAULT_SERVICES,
    manifest_fragment,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("oast-stubgen: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut package = String::from("dev.oastxx.app");
    let mut counts = Counts {
        activities: DEFAULT_ACTIVITIES,
        services: DEFAULT_SERVICES,
        providers: DEFAULT_PROVIDERS,
        pools: DEFAULT_POOLS,
    };
    let mut out_path: Option<String> = None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = |args: &mut std::iter::Skip<env::Args>, name: &str| -> Result<String, String> {
            args.next().ok_or_else(|| format!("{name} 后面缺值"))
        };
        match arg.as_str() {
            "--package" => package = value(&mut args, "--package")?,
            "--activities" => {
                counts.activities = parse_count(&value(&mut args, "--activities")?, "--activities")?
            }
            "--services" => {
                counts.services = parse_count(&value(&mut args, "--services")?, "--services")?
            }
            "--providers" => {
                counts.providers = parse_count(&value(&mut args, "--providers")?, "--providers")?
            }
            "--pools" => {
                let raw: u32 = value(&mut args, "--pools")?
                    .parse()
                    .map_err(|_| "--pools 要的是正整数".to_owned())?;
                counts.pools = raw;
            }
            "--out" => out_path = Some(value(&mut args, "--out")?),
            "-h" | "--help" => {
                println!(
                    "用法：oast-stubgen [--package <包名>] [--activities N] [--services N] [--providers N] [--pools N] [--out 文件]"
                );
                return Ok(());
            }
            other => return Err(format!("不认识的参数：{other}")),
        }
    }

    let xml = manifest_fragment(&package, counts).map_err(|e| e.to_string())?;
    match out_path {
        Some(path) => fs::write(&path, xml).map_err(|e| format!("写不进 {path}：{e}"))?,
        None => print!("{xml}"),
    }
    Ok(())
}

fn parse_count(raw: &str, name: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .map_err(|_| format!("{name} 要的是非负整数，收到 {raw}"))
}
