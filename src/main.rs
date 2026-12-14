use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match ai_preflight::cli::run(args) {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("ai-preflight: {message}");
            ExitCode::from(2)
        }
    }
}
