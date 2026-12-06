mod devnet;
mod history;
mod mainnet;
mod rpc;
mod summary;

use anyhow::{bail, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::{fs, path::Path};

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let next = path.with_extension("json.tmp");
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    fs::write(&next, bytes)?;
    fs::rename(next, path)?;
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [mode, program, output, signature] if mode == "install" =>
            devnet::install(program.parse()?, Path::new(output), signature.clone()),
        [mode, provider, deployment, output] if mode == "series" =>
            devnet::series(provider, Path::new(deployment), Path::new(output), 5),
        [mode, provider, deployment, output, count] if mode == "series" =>
            devnet::series(provider, Path::new(deployment), Path::new(output), count.parse()?),
        [mode, provider, program, receiver, output] if mode == "recover" =>
            history::recover(provider, program.parse()?, receiver.parse()?, Path::new(output), false),
        [mode, provider, program, receiver, output, flag] if mode == "recover" && flag == "--preliminary" =>
            history::recover(provider, program.parse()?, receiver.parse()?, Path::new(output), true),
        [mode, provider, output] if mode == "mainnet" =>
            mainnet::measure(provider, Path::new(output)),
        [mode, output, inputs @ ..] if mode == "h4" && !inputs.is_empty() =>
            summary::h4(Path::new(output), inputs),
        _ => bail!("usage: install PROGRAM OUT DEPLOY_SIGNATURE | series RPC DEPLOYMENT OUT [COUNT] | recover RPC PROGRAM RECEIVER OUT [--preliminary] | mainnet RPC OUT | h4 OUT SEND_LOG..."),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
