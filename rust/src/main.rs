#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use qloom_rs::handle_request;

const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

fn run_worker() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    loop {
        let mut len_buf = [0u8; 4];
        match reader.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        }

        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len > MAX_FRAME_BYTES {
            let err_resp = format!("ERR\x1fFrame exceeds {MAX_FRAME_BYTES} bytes");
            let resp_bytes = err_resp.as_bytes();
            writer.write_all(&(resp_bytes.len() as u32).to_be_bytes())?;
            writer.write_all(resp_bytes)?;
            writer.flush()?;
            return Ok(());
        }

        let mut payload = vec![0u8; msg_len];
        reader.read_exact(&mut payload)?;

        let response = match String::from_utf8(payload) {
            Ok(req) => handle_request(&req),
            Err(_) => "ERR\x1fInvalid UTF-8 payload".to_string(),
        };
        let resp_bytes = response.as_bytes();
        writer.write_all(&(resp_bytes.len() as u32).to_be_bytes())?;
        writer.write_all(resp_bytes)?;
        writer.flush()?;
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("qloom-rs {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--worker") => match run_worker() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("qloom-rs worker error: {err}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("Usage: qloom-rs [--version | --worker]");
            ExitCode::from(2)
        }
    }
}
