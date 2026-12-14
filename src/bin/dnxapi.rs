//! `dnxapi` entry point.
//!
//! The HTTP edge is optional and runs in its own process. It translates REST
//! requests into control-protocol requests and never opens storage.

use dnxpro::api::{self, Invocation};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match api::parse_args(&args) {
        Ok(Invocation::Help) => {
            print!("{}", api::usage());
        }
        Ok(Invocation::Version) => {
            println!("dnxapi {}", env!("CARGO_PKG_VERSION"));
        }
        Ok(Invocation::Token(args)) => {
            std::process::exit(api::token::token_command(&args));
        }
        Ok(Invocation::Serve(config)) => {
            if let Err(error) = serve(config) {
                eprintln!("dnxapi: {error}");
                std::process::exit(1);
            }
        }
        Err(message) => {
            eprintln!("dnxapi: {message}");
            eprint!("{}", api::usage());
            std::process::exit(1);
        }
    }
}

fn serve(config: api::ApiConfig) -> Result<(), String> {
    eprintln!(
        "dnxapi {}: {}",
        env!("CARGO_PKG_VERSION"),
        api::server::describe(&config)
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| format!("starting tokio runtime: {error}"))?;
    // Control calls also run on Tokio’s blocking pool.
    let result = runtime
        .block_on(async move {
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            use tokio::signal::unix::{signal, SignalKind};
            let mut terminate = signal(SignalKind::terminate())?;
            let mut interrupt = signal(SignalKind::interrupt())?;
            let signal_task = tokio::spawn(async move {
                tokio::select! {
                    _ = terminate.recv() => {}
                    _ = interrupt.recv() => {}
                }
                let _ = shutdown_tx.send(());
            });
            let result = api::serve(config, shutdown_rx).await;
            signal_task.abort();
            result
        })
        .map_err(|error| error.to_string());
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    result
}
