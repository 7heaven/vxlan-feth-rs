pub mod config;
mod health;
pub mod inspect;
mod interfaces;
mod ip_state;
mod link_events;
pub mod protocol;
mod runtime;
pub mod server;
mod shutdown;
mod udp_batch;
mod underlay;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "vxlan-feth", about = "Userspace VXLAN tunnel over feth")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate configuration without changing networking.
    Check { config: PathBuf },
    /// Manage the VXLAN server.
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },
    /// Inspect the running server via the API.
    Inspect {
        /// Unix socket path of the inspect API server.
        #[arg(short, long)]
        server: Option<PathBuf>,
        /// Select a network; required for per-network queries when more than one exists.
        #[arg(long, global = true)]
        network: Option<String>,
        #[command(subcommand)]
        query: InspectQuery,
    },
}

#[derive(Subcommand)]
enum ServerAction {
    /// Start the VXLAN server.
    Up {
        /// Path to the YAML config file [default: vxlan-feth.yaml].
        #[arg(default_value = "vxlan-feth.yaml")]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum InspectQuery {
    /// List configured VXLAN networks and interface status.
    Networks,
    /// List shared UDP transports and receive errors.
    Transports,
    /// Show forwarding database entries.
    Fdb,
    /// Show learned MAC addresses.
    Learned,
    /// Show tunnel statistics.
    Stats,
}

async fn cmd_server_up(config_path: PathBuf) -> std::io::Result<()> {
    let config = config::Config::from_file(&config_path)?;
    // Register termination handlers before making any networking changes.
    let mut signals = shutdown::ShutdownSignals::new()?;
    if unsafe { libc::geteuid() } != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "creating feth interfaces requires root",
        ));
    }
    interfaces::prepare_runtime_dir()?;
    let api_path = config.api_path();
    let (listener, _api_guard) = inspect::bind(&api_path)?;
    let service = runtime::Service::new(&config)?;
    let registry = service.registry();
    tracing::info!(path = %config_path.display(), api = %api_path.display(), networks = config.networks.len(), "VXLAN forwarding started");
    let shutdown = async {
        tokio::select! {
            () = signals.wait() => Ok(()),
            result = inspect::serve(listener, registry) => result.and_then(|()| Err(std::io::Error::other("inspect listener stopped"))),
        }
    };
    let result = service.run(shutdown).await;
    tracing::info!("forwarding stopped; cleaning up owned interfaces");
    result
}

async fn cmd_inspect(
    server: Option<PathBuf>,
    network: Option<String>,
    query: InspectQuery,
) -> std::io::Result<()> {
    let server = server.unwrap_or_else(|| {
        let control = PathBuf::from(inspect::CONTROL_SOCK_PATH);
        if control.exists() {
            control
        } else {
            PathBuf::from(inspect::DEFAULT_SOCK_PATH)
        }
    });
    let client = inspect::connect(&server).await?;

    match query {
        InspectQuery::Networks => {
            let networks = client
                .get_networks(tarpc::context::current())
                .await
                .map_err(std::io::Error::other)?;
            print_networks(&networks);
        }
        InspectQuery::Transports => {
            for transport in client
                .get_transports(tarpc::context::current())
                .await
                .map_err(std::io::Error::other)?
            {
                println!(
                    "{}: listen={} interface={} up={} rebinds={} invalid={} drops={} unknown-vni={}",
                    transport.name,
                    transport.listen,
                    transport.underlay_interface.as_deref().unwrap_or("any"),
                    transport.up,
                    transport.rebinds,
                    transport.rx_invalid,
                    transport.rx_drops,
                    transport.rx_unknown_vni
                );
            }
        }
        InspectQuery::Fdb => {
            let fdb = client
                .get_fdb(tarpc::context::current(), network)
                .await
                .map_err(std::io::Error::other)?
                .map_err(std::io::Error::other)?;
            println!("BUM flood list:");
            for entry in &fdb.bum {
                println!("  {}", entry.dst);
            }
            println!("\nUnicast entries:");
            for entry in &fdb.unicast {
                println!("  {} -> {}", entry.mac, entry.dst);
            }
        }
        InspectQuery::Learned => {
            let learned = client
                .get_learned(tarpc::context::current(), network)
                .await
                .map_err(std::io::Error::other)?
                .map_err(std::io::Error::other)?;
            if learned.is_empty() {
                println!("No learned MAC entries.");
            } else {
                println!("{:<20} {:<20} Age (s)", "MAC", "Peer IP");
                for entry in &learned {
                    println!("{:<20} {:<20} {}", entry.mac, entry.peer_ip, entry.age_secs);
                }
            }
        }
        InspectQuery::Stats => {
            let stats = client
                .get_stats(tarpc::context::current(), network)
                .await
                .map_err(std::io::Error::other)?
                .map_err(std::io::Error::other)?;
            println!(
                "RX: {} packets, {} bytes, {} drops, {} invalid",
                stats.rx_packets, stats.rx_bytes, stats.rx_drops, stats.rx_invalid
            );
            println!(
                "TX: {} packets, {} bytes, {} errors",
                stats.tx_packets, stats.tx_bytes, stats.tx_errors
            );
            println!("    no-route: {}", stats.tx_no_route);
            println!("    chan-drops: {}", stats.tx_chan_drops);
            println!(
                "    rx-chan-drops: {}, stale-tx-drops: {}, network-restarts: {}",
                stats.rx_chan_drops, stats.tx_stale_drops, stats.network_restarts
            );
            println!("    transport-rebinds: {}", stats.transport_rebinds);
            println!("    transport-up: {}", stats.transport_up);
            println!(
                "    send-syscalls: {}, multi-packet calls: {}, batched packets: {}, max batch: {}",
                stats.tx_syscalls, stats.tx_batch_calls, stats.tx_batch_packets, stats.tx_max_batch
            );
        }
    }
    Ok(())
}

fn print_networks(networks: &[inspect::NetworkInfo]) {
    println!(
        "{:<18} {:<10} {:<16} {:<12} {:<12} {:<6} {:<10} Restarts",
        "Network", "VNI", "Transport", "IP feth", "IO feth", "Up", "UDP up"
    );
    for network in networks {
        println!(
            "{:<18} {:<10} {:<16} {:<12} {:<12} {:<6} {:<10} {}",
            network.name,
            network.vni,
            network.transport,
            network.ip_interface,
            network.io_interface,
            network.up,
            network.transport_up,
            network.restarts
        );
        if let Some(error) = &network.last_error {
            println!("  last-error: {error}");
        }
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tarpc=warn")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::Check { config } => {
            let cfg = config::Config::from_file(config)?;
            println!(
                "Configuration valid; inspect socket: {}",
                cfg.api_path().display()
            );
            Ok(())
        }
        Command::Server { action } => match action {
            ServerAction::Up { config } => cmd_server_up(config).await,
        },
        Command::Inspect {
            server,
            network,
            query,
        } => cmd_inspect(server, network, query).await,
    }
}
