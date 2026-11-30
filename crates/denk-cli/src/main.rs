//! Denk Network Inspector.

mod capture;
mod doctor;
mod report;

use std::fs::File;
use std::io::{self, BufReader, BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use denk_inspector::{Analysis, Limits, analyze, compare, export};

/// Denk Network Inspector: inspect and compare captures of traffic you are
/// authorized to observe.
#[derive(Parser)]
#[command(name = "denk", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check whether this machine is ready to record. Sends no packets.
    Doctor,
    /// List network interfaces available for capture.
    Interfaces,
    /// Capture live traffic to a new PCAP file.
    Capture(capture::CaptureArgs),
    /// Summarize a capture file.
    Summary(Input),
    /// List TCP connections and UDP flows.
    Connections(Input),
    /// List contacted servers by name, from TLS handshakes and DNS answers.
    Servers(Input),
    /// List packets in connection order, with timestamps and sizes.
    Packets {
        #[command(flatten)]
        input: Input,
        /// Show at most this many packets.
        #[arg(long)]
        max: Option<usize>,
    },
    /// Show one connection's packet timeline.
    Timeline {
        #[command(flatten)]
        input: Input,
        /// Connection ID, from `denk connections`.
        #[arg(long)]
        id: usize,
    },
    /// Compare two captures service by service.
    Compare {
        /// First capture.
        a: PathBuf,
        /// Second capture.
        b: PathBuf,
        /// What identifies the same service in both captures.
        #[arg(long, value_enum, default_value_t = By::Port)]
        by: By,
        /// Print JSON instead of a table.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// Export structured research data as JSON.
    Export {
        #[command(flatten)]
        input: Input,
        /// Write to this new file instead of standard output.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Replace addresses with pseudonyms and omit absolute time.
        #[arg(long)]
        anonymize: bool,
    },
}

#[derive(Args)]
struct Input {
    /// PCAP or PCAPNG file.
    file: PathBuf,
    #[command(flatten)]
    limits: LimitArgs,
}

#[derive(Args, Clone, Copy)]
struct LimitArgs {
    /// Timeline events kept per connection.
    #[arg(long, default_value_t = Limits::default().max_events)]
    max_events: usize,
    /// Seconds of silence after which a UDP flow counts as a new one.
    #[arg(long, default_value_t = 120)]
    udp_idle: u32,
}

impl LimitArgs {
    fn load(self, path: &Path) -> Result<Analysis> {
        let limits = Limits {
            max_events: self.max_events,
            udp_idle_ns: u64::from(self.udp_idle) * 1_000_000_000,
            ..Limits::default()
        };
        let context = || format!("cannot read {}", path.display());
        let file = File::open(path).with_context(context)?;
        let analysis = analyze(BufReader::new(file), limits).with_context(context)?;
        let shown = path.display();
        if analysis.truncated {
            eprintln!("warning: {shown} is cut off; results cover the complete packets only");
        }
        if analysis.connections.iter().any(|c| c.events_omitted > 0) {
            eprintln!(
                "warning: {shown} has timelines cut at --max-events {}",
                self.max_events
            );
        }
        if analysis.totals.over_connection_limit > 0 {
            eprintln!(
                "warning: {shown} exceeds the connection limit; some packets were not tracked"
            );
        }
        Ok(analysis)
    }
}

impl Input {
    fn load(&self) -> Result<Analysis> {
        self.limits.load(&self.file)
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum By {
    /// Protocol and responder port.
    Port,
    /// Protocol, responder address, and responder port.
    Endpoint,
    /// Protocol, server name, and responder port.
    Name,
}

/// Creates a file only its owner can read, refusing to overwrite.
fn create_private(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))
}

fn run(cli: Cli) -> Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    match cli.command {
        Command::Doctor => {
            let ready = doctor::report(&mut out, &doctor::checks())?;
            out.flush()?;
            if !ready {
                bail!("not ready to record; see the FAIL lines above");
            }
        }
        Command::Interfaces => capture::interfaces(&mut out)?,
        Command::Capture(args) => capture::capture(args)?,
        Command::Summary(i) => report::summary(&mut out, &i.load()?)?,
        Command::Connections(i) => report::connections(&mut out, &i.load()?)?,
        Command::Servers(i) => report::servers(&mut out, &i.load()?)?,
        Command::Packets { input, max } => {
            report::packets(&mut out, &input.load()?, max.unwrap_or(usize::MAX))?;
        }
        Command::Timeline { input, id } => {
            let analysis = input.load()?;
            let Some(c) = analysis.connections.get(id) else {
                bail!("no connection {id}; run `denk connections` to list IDs");
            };
            report::timeline(&mut out, c)?;
        }
        Command::Compare {
            a,
            b,
            by,
            json,
            limits,
        } => {
            let by = match by {
                By::Port => denk_inspector::GroupBy::Port,
                By::Endpoint => denk_inspector::GroupBy::Endpoint,
                By::Name => denk_inspector::GroupBy::Name,
            };
            let result = compare(&limits.load(&a)?, &limits.load(&b)?, by);
            if json {
                serde_json::to_writer_pretty(&mut out, &result)?;
                writeln!(out)?;
            } else {
                report::comparison(&mut out, &result)?;
            }
        }
        Command::Export {
            input,
            output,
            anonymize,
        } => {
            let data = export(&input.load()?, anonymize);
            if let Some(path) = output {
                let mut file = BufWriter::new(create_private(&path)?);
                serde_json::to_writer_pretty(&mut file, &data)?;
                writeln!(file)?;
                file.flush()?;
            } else {
                serde_json::to_writer_pretty(&mut out, &data)?;
                writeln!(out)?;
            }
        }
    }
    out.flush()?;
    Ok(())
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<io::Error>().map(io::Error::kind) == Some(ErrorKind::BrokenPipe)
            || c.downcast_ref::<serde_json::Error>()
                .and_then(serde_json::Error::io_error_kind)
                == Some(ErrorKind::BrokenPipe)
    })
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader closed the pipe, as in `denk packets x.pcap | head`.
        Err(e) if is_broken_pipe(&e) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
