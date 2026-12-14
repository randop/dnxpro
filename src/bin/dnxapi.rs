//! `dnxapi` entry point.
//!
//! The HTTP edge is optional and runs in its own process. It translates REST
//! requests into control-protocol requests and never opens storage.

use std::sync::Arc;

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
    runtime
        .block_on(async move {
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            let signal_task = tokio::spawn(async move {
                let mut terminate =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    {
                        Ok(signal) => signal,
                        Err(error) => {
                            eprintln!("dnxapi: installing SIGTERM handler: {error}");
                            return;
                        }
                    };
                let mut interrupt =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    {
                        Ok(signal) => signal,
                        Err(error) => {
                            eprintln!("dnxapi: installing SIGINT handler: {error}");
                            return;
                        }
                    };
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
        .map_err(|error| error.to_string())
}

// Keep the runtime handle type explicit for readers; no extra threads are
// created beyond the two tokio workers and hyper's task pool.
const _: fn() = || {
    let _ = Arc::new(());
};
