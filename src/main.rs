use fairmailer_cli::args::scan_invocation;
use fairmailer_cli::commands::{format_cli_error, run_cli};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let scan = scan_invocation(&argv);

    if let Err(err) = run_cli(&argv).await {
        eprintln!("{}", format_cli_error(&err, scan.json));
        std::process::exit(1);
    }
}
