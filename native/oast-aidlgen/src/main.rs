//! 命令行：读 JSON 规则表，吐出 Rust 常量。

use std::env;
use std::fs;
use std::process::ExitCode;

use oast_aidlgen::{emit_rust, parse_rules};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("oast-aidlgen: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--in" => input = Some(args.next().ok_or("--in 后面缺值")?),
            "--out" => output = Some(args.next().ok_or("--out 后面缺值")?),
            "-h" | "--help" => {
                println!("用法：oast-aidlgen --in rules.json [--out rules.rs]");
                return Ok(());
            }
            other => return Err(format!("不认识的参数：{other}")),
        }
    }

    let input = input.ok_or("缺 --in 参数")?;
    let json = fs::read_to_string(&input).map_err(|e| format!("读不了 {input}：{e}"))?;
    let rules = parse_rules(&json).map_err(|e| e.to_string())?;
    let source = emit_rust(&rules).map_err(|e| e.to_string())?;

    match output {
        Some(path) => fs::write(&path, source).map_err(|e| format!("写不进 {path}：{e}"))?,
        None => print!("{source}"),
    }
    Ok(())
}
