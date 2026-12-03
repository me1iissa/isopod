//! isopod — one-shot argv + JSON CLI.
//!
//! Convention (binding, see PLAN.md): every subcommand is non-interactive,
//! prints exactly one JSON object to stdout (human logs to stderr), and
//! persists any cross-invocation state under ~/.isopod so any caller
//! (Claude Code, human shell, CI) can resume.
//!
//! `hook` is the exception to "exactly one": it answers a Claude Code hook, and
//! for a hook, printing nothing is the answer "no opinion" (see [`hook`]).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context as _;
use clap::{Args, Parser, Subcommand};
use isopod_core::image::{self, RootfsFlavor};
use isopod_core::stage;
use isopod_core::vm::{
    self, DevBootOptions, RunOptions, DEFAULT_MEM_MIB, DEFAULT_RUN_FLAVOR, DEFAULT_VCPUS,
};
use serde::Serialize;

mod hook;

#[derive(Parser)]
#[command(name = "isopod", version, about = "Firecracker-based agentic sandbox")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // one-shot dispatch value; variant size is irrelevant
enum Command {
    /// Guest image pipeline (fetch-kernel, build-rootfs, build-all, ls, import, rm)
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
    /// Developer utilities (boot, build-fc)
    Dev {
        #[command(subcommand)]
        command: DevCommand,
    },
    /// Boot an ephemeral VM, run a command over vsock, and destroy it
    Run(RunArgs),
    /// Manage the persistent stage store (list, info, rm)
    Stage {
        #[command(subcommand)]
        command: StageCommand,
    },
    /// Browse and prune recorded VM directories (ls, gc)
    Vm {
        #[command(subcommand)]
        command: VmCommand,
    },
    /// Warm-pool snapshots (build, list, rm)
    Warmpool {
        #[command(subcommand)]
        command: WarmpoolCommand,
    },
    /// Provision host networking (run once as root via sudo); `--remove` tears it down
    Setup(SetupArgs),
    /// Claude Code hook handlers for the plugin (reads the hook's JSON on stdin)
    Hook {
        /// Which hook to answer.
        #[arg(value_enum)]
        event: hook::Event,
    },
}

#[derive(Args)]
struct SetupArgs {
    /// Number of network slots (taps `isopod-tap0..N-1`) to provision.
    #[arg(long, default_value_t = isopod_core::net::DEFAULT_SLOT_COUNT)]
    slots: usize,
    /// Tear down all isopod networking (taps, nftables table, sysctl file).
    #[arg(long)]
    remove: bool,
    /// Override the auto-detected default-route egress interface to NAT out of.
    #[arg(long)]
    iface: Option<String>,
    /// Permit guest egress to RFC1918 / CGNAT / link-local destinations (the
    /// host LAN and cloud metadata). INSECURE: allows lateral movement / SSRF
    /// from untrusted guests. Default off (public-only egress).
    #[arg(long = "allow-lan-egress")]
    allow_lan_egress: bool,
    /// How many of the provisioned slots are filtered-egress (taken from the top
    /// of the pool). Filtered slots forward nothing and reach only the egress
    /// broker on their own gateway; `isopod run --allow-host` claims one. Pass 0
    /// to provision none, reproducing the pre-0.9 ruleset exactly.
    #[arg(long = "filtered-slots", default_value_t = isopod_core::net::DEFAULT_FILTERED_SLOTS)]
    filtered_slots: usize,
    /// Do NOT insert isopod's accept rules into Docker's `DOCKER-USER` chain.
    /// Only pass this if you curate that chain yourself: Docker sets the
    /// `FORWARD` policy to DROP, which silently swallows all guest egress, and
    /// isopod cannot detect it from anything else it inspects.
    #[arg(long = "no-docker-user")]
    no_docker_user: bool,
}

#[derive(Subcommand)]
enum VmCommand {
    /// List recorded VMs newest-first (id, vanity name, flavor, created, bytes)
    #[command(visible_alias = "list")]
    Ls,
    /// Remove old VM directories (keeps the newest N and anything under a minute old)
    Gc {
        /// How many of the newest VM records to keep.
        #[arg(long = "keep-last", default_value_t = 20)]
        keep_last: usize,
    },
}

#[derive(Args)]
struct RunArgs {
    /// Outer wall-clock budget in seconds (covers boot + exec; max 3600).
    #[arg(long = "timeout-s", default_value_t = 120)]
    timeout_s: u64,
    /// Guest vCPU count (default 1). Must be 1 or an even number, and at most the
    /// host CPU count; an over-cap value errors without booting a VM.
    #[arg(long, default_value_t = DEFAULT_VCPUS)]
    vcpus: u32,
    /// Guest memory in MiB (default 512). Bounded below at 128 MiB and above by
    /// the host's free RAM (headroom reserved); an over-cap value errors without
    /// booting a VM.
    #[arg(long = "mem-mib", default_value_t = DEFAULT_MEM_MIB)]
    mem_mib: u32,
    /// Writable scratch size in MiB for a `--stage` run's overlay upper (the ext4
    /// scratch drive). Default ~1024; bounded 128..=65536. The image is sparse
    /// (costs little host disk until written). Ignored by the legacy topology and
    /// by warm resumes; passing it forces the cold ext4 path.
    #[arg(long = "scratch-mib")]
    scratch_mib: Option<u32>,
    /// Rootfs flavor to boot.
    #[arg(long, default_value = DEFAULT_RUN_FLAVOR)]
    flavor: String,
    /// Keep the VM directory's throwaway rootfs copy instead of deleting it.
    #[arg(long)]
    keep: bool,
    /// Boot without any network interface (default: attach a NAT-egress NIC,
    /// which requires `sudo isopod setup` to have run once). Exec works either
    /// way — control RPC is vsock, not the network.
    #[arg(long = "no-network")]
    no_network: bool,
    /// Working directory inside the guest (default `/root`).
    #[arg(long)]
    cwd: Option<String>,
    /// Environment variable to set (repeatable): `--env KEY=VALUE`.
    #[arg(long = "env", value_name = "KEY=VALUE")]
    env: Vec<String>,
    /// Fork from a committed stage: its id, vanity name, or unique label prefix.
    /// The reserved word `base` starts fresh from the squashfs base with zero
    /// layers. Omit to keep the legacy dev-agent ext4 topology.
    #[arg(long)]
    stage: Option<String>,
    /// After a clean run, commit the scratch as a new stage with this label
    /// (requires `--stage`).
    #[arg(long = "commit-as", value_name = "LABEL")]
    commit_as: Option<String>,
    /// Squashfs base for the overlay topology: `base-sqfs` (busybox, the
    /// default) or `base-alpine` (python/node/git/gcc toolchain). Requires
    /// `--stage` — without it the run boots the legacy `--flavor` topology,
    /// which has no base, so a lone `--base` is a hard error (finding #16).
    /// Ignored when forking an existing stage: the base it was built on is
    /// recorded, and that recorded base is what boots.
    #[arg(long)]
    base: Option<String>,
    /// Feed the command's stdin from a file (`-` for the host's stdin).
    #[arg(long = "stdin-file", value_name = "PATH")]
    stdin_file: Option<String>,
    /// Stream a guest file to the host after the command finishes (repeatable):
    /// `--copy-out /guest/path:/host/path`. Attempted only when the exec
    /// completed without timing out; a copy failure fails the run. The host path
    /// is opened without following a symlink at its final component, so the
    /// bytes are never written through a link you named — though a symlink among
    /// its parent directories is still followed. Bytes are staged beside the
    /// destination and moved onto it only once the guest says the file is
    /// complete, so a failed copy leaves an existing file untouched.
    #[arg(long = "copy-out", value_name = "GUEST:HOST")]
    copy_out: Vec<String>,
    /// Permit egress to this host (repeatable). Presence switches the run to
    /// FILTERED egress: a slot that forwards nothing, with a host-side broker
    /// that allows only what is listed here. Accepts an exact name
    /// (`pypi.org`) or one leading wildcard label (`*.pythonhosted.org`, which
    /// does NOT match the apex). Requires `sudo isopod setup --filtered-slots`.
    #[arg(long = "allow-host", value_name = "PATTERN")]
    allow_host: Vec<String>,
    /// Permit egress to literal addresses in this CIDR (repeatable), for tools
    /// that dial an address rather than a name. Also switches the run to
    /// filtered egress. A literal address is never matched against `--allow-host`
    /// patterns.
    #[arg(long = "allow-cidr", value_name = "CIDR")]
    allow_cidr: Vec<String>,
    /// Deny ALL egress while still recording every attempt (filtered mode with
    /// an empty allowlist). Useful for watching what an untrusted dependency
    /// tries to reach. Mutually exclusive with --allow-host / --allow-cidr.
    #[arg(long = "deny-egress")]
    deny_egress: bool,
    /// Inject a credential declared in ~/.isopod/credentials.json, by alias
    /// (repeatable). The run can spend it without ever holding it: the guest
    /// asks the endpoint at `$ISOPOD_CREDENTIAL_ENDPOINT/<alias>/<path>`, and the
    /// host attaches the token only if the request matches that credential's
    /// `allow` list. Also switches the run to filtered egress, so a credential
    /// never comes with unfiltered network. Requires `sudo isopod setup`
    /// (0.10.0 or later) to have provisioned the endpoint port.
    #[arg(long = "inject", value_name = "ALIAS")]
    inject: Vec<String>,
    /// Command to run, after `--`, e.g. `isopod run -- /bin/sh -c "echo hi"`.
    #[arg(last = true, required = true)]
    argv: Vec<String>,
}

#[derive(Subcommand)]
enum WarmpoolCommand {
    /// Force-build (or reuse) the warm-pool snapshot for a config
    Build {
        /// Squashfs base flavor to snapshot (`base-alpine` or `base-sqfs`).
        #[arg(long, default_value = "base-alpine")]
        base: String,
        /// Guest vCPU count the snapshot is captured at (must match runs that
        /// will resume it).
        #[arg(long, default_value_t = DEFAULT_VCPUS)]
        vcpus: u32,
        /// Guest memory in MiB the snapshot is captured at (a snapshot is bound
        /// to its exact memory size).
        #[arg(long = "mem-mib", default_value_t = DEFAULT_MEM_MIB)]
        mem_mib: u32,
    },
    /// List cached snapshots (key summary, sizes, created), newest first
    List,
    /// Remove a cached snapshot by keyhash (or `--all`)
    Rm {
        /// Snapshot keyhash (or a unique prefix). Omit with `--all`.
        keyhash: Option<String>,
        /// Remove every cached snapshot.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum StageCommand {
    /// List committed stages (oldest-first)
    #[command(visible_alias = "ls")]
    List,
    /// Show a stage's full metadata and layer chain
    Info {
        /// Stage id, vanity name, or unique label prefix.
        reference: String,
    },
    /// Remove a stage (refused if another stage's chain references it)
    Rm {
        /// Stage id, vanity name, or unique label prefix.
        reference: String,
    },
}

#[derive(Subcommand)]
enum ImageCommand {
    /// Install the pinned, digest-verified upstream Firecracker (v1.16.2) release
    /// to ~/.isopod/bin. This is the VMM isopod runs: upstream's static build,
    /// which carries the seccomp filter a local build does not
    FetchFc {
        /// Re-download even if the pinned binary is already installed.
        #[arg(long)]
        force: bool,
    },
    /// Fetch the pinned, digest-verified CI guest kernel
    FetchKernel {
        /// Kernel series (major.minor) to fetch.
        #[arg(long, default_value = "6.18")]
        series: String,
        /// Re-download even if a matching kernel is already present.
        #[arg(long)]
        force: bool,
        /// Fetch the newest upstream build WITHOUT digest verification (only
        /// for discovering the digest of a new kernel before pinning it).
        #[arg(long)]
        allow_unpinned: bool,
    },
    /// Build the dev rootfs unprivileged (mkfs.ext4 -d)
    BuildRootfs {
        /// Rootfs flavor to build.
        #[arg(long, default_value = "dev-busybox")]
        flavor: String,
        /// Rebuild even if the image is already present.
        #[arg(long)]
        force: bool,
    },
    /// Force-rebuild EVERY guest image together (required after a PROTO_VERSION
    /// bump so no image is left speaking a stale protocol)
    BuildAll,
    /// List every base image — built flavors and imported OCI images alike —
    /// with its stamped proto version and staleness
    Ls,
    /// Import an OCI image as a bootable base
    ///
    /// isopod runs the image's FILESYSTEM, with isopod's init — not the
    /// image's entrypoint. PID 1 is the guest agent, which does the overlay
    /// mounts, the pivot and the RPC, so ENTRYPOINT and CMD are recorded and
    /// never executed and USER is ignored. An image with no /bin/sh is
    /// refused.
    Import {
        /// Registry reference to pull, e.g. `alpine:3.20`.
        #[arg(
            required_unless_present_any = ["oci_layout", "docker_save"],
            conflicts_with_all = ["oci_layout", "docker_save"],
        )]
        reference: Option<String>,
        /// Import from a directory that is already an OCI image layout.
        #[arg(long, value_name = "DIR", conflicts_with = "docker_save")]
        oci_layout: Option<PathBuf>,
        /// Import from a `docker save` tarball.
        #[arg(long, value_name = "TAR")]
        docker_save: Option<PathBuf>,
        /// Name the base is addressed by (derived from the source otherwise).
        #[arg(long)]
        name: Option<String>,
        /// Replace an imported image of the same name.
        #[arg(long)]
        force: bool,
    },
    /// Remove an imported image (refused while a stage records it as its base)
    ///
    /// The cached layer blobs under ~/.isopod/images/oci-blobs are kept, so a
    /// re-import stays local; the outcome names the directory to delete if you
    /// want those bytes back too.
    Rm {
        /// Imported image name, with or without the `oci:` prefix.
        name: String,
        /// Remove it even though stages record it as their base. Those stages
        /// stop booting until an image is imported under that name again.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum DevCommand {
    /// Boot a throwaway dev VM, measure boot latency, verify liveness (M1 exit test)
    Boot {
        /// Keep the VM directory's throwaway rootfs copy instead of deleting it.
        #[arg(long)]
        keep: bool,
        /// Seconds to wait for the boot + liveness markers.
        #[arg(long = "timeout-s", default_value_t = 15)]
        timeout_s: u64,
        /// Rootfs flavor to boot (the liveness markers only fit `dev-busybox`).
        #[arg(long, default_value = "dev-busybox")]
        flavor: String,
    },
    /// Build the vendored Firecracker (v1.16.2) for development. The result has NO
    /// seccomp filter (upstream ships one only for musl targets) and is refused at
    /// run time unless ISOPOD_ALLOW_UNFILTERED_FC=1. Use `image fetch-fc` instead
    BuildFc,
}

fn main() {
    init_tracing();
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Image { command } => run_image(command),
        Command::Dev { command } => run_dev(command),
        Command::Run(args) => run_run(args),
        Command::Stage { command } => run_stage(command),
        Command::Vm { command } => run_vm(command),
        Command::Warmpool { command } => run_warmpool(command),
        Command::Setup(args) => run_setup(args),
        Command::Hook { event } => hook::run(event),
    };
    std::process::exit(code);
}

/// Install the stderr trace subscriber — only when `RUST_LOG` is set.
///
/// Unset (the default), no subscriber exists: the core spans are inert no-ops,
/// stdout stays the single JSON line it always was, and stderr stays warnings
/// only. `RUST_LOG=isopod=debug` prints a span-close line per run phase (boot,
/// exec, copy-out, teardown, commit…) with busy/idle timings — the per-run
/// latency trace. Stderr, never stdout: stdout is the JSON protocol surface.
fn init_tracing() {
    if std::env::var_os("RUST_LOG").is_none() {
        return;
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
        .init();
}

/// `isopod setup [--slots N] [--iface NAME] [--remove]` — the one-time
/// privileged host provisioning (run as root via sudo).
fn run_setup(args: SetupArgs) -> i32 {
    emit(isopod_core::net::setup::run(
        isopod_core::net::setup::SetupOptions {
            slots: args.slots,
            remove: args.remove,
            iface: args.iface,
            allow_lan_egress: args.allow_lan_egress,
            filtered_slots: args.filtered_slots,
            manage_docker_user: !args.no_docker_user,
        },
    ))
}

fn run_vm(cmd: VmCommand) -> i32 {
    match cmd {
        VmCommand::Ls => emit(
            isopod_core::vm::vm_list().map(|vms| serde_json::json!({ "ok": true, "vms": vms })),
        ),
        VmCommand::Gc { keep_last } => emit(isopod_core::vm::vm_gc(
            keep_last,
            std::time::Duration::from_secs(60),
        )),
    }
}

/// `isopod warmpool {build,list,rm}` — warm-pool snapshot management. Each
/// subcommand emits exactly one JSON object.
fn run_warmpool(cmd: WarmpoolCommand) -> i32 {
    match cmd {
        WarmpoolCommand::Build {
            base,
            vcpus,
            mem_mib,
        } => {
            emit(image::BaseRef::parse(&base).and_then(|b| vm::warmpool_build(&b, vcpus, mem_mib)))
        }
        WarmpoolCommand::List => emit(
            isopod_core::snapshot::list()
                .map(|snapshots| serde_json::json!({ "ok": true, "snapshots": snapshots })),
        ),
        WarmpoolCommand::Rm { keyhash, all } => {
            if all {
                emit(
                    isopod_core::snapshot::remove_all()
                        .map(|removed| serde_json::json!({ "ok": true, "removed": removed })),
                )
            } else if let Some(kh) = keyhash {
                emit(isopod_core::snapshot::remove(&kh).map(|m| {
                    serde_json::json!({ "ok": true, "removed": m.keyhash, "summary": m.summary })
                }))
            } else {
                emit::<()>(Err(anyhow::anyhow!(
                    "warmpool rm requires a <keyhash> argument or --all"
                )))
            }
        }
    }
}

fn run_image(cmd: ImageCommand) -> i32 {
    match cmd {
        ImageCommand::FetchFc { force } => emit(vm::fetch_fc(force)),
        ImageCommand::FetchKernel {
            series,
            force,
            allow_unpinned,
        } => emit(image::fetch_kernel(&series, force, allow_unpinned)),
        ImageCommand::BuildRootfs { flavor, force } => {
            emit(RootfsFlavor::from_slug(&flavor).and_then(|f| image::build_rootfs(f, force)))
        }
        ImageCommand::BuildAll => emit((|| -> anyhow::Result<serde_json::Value> {
            let mut images = Vec::new();
            for flavor in RootfsFlavor::ALL {
                images.push(image::build_rootfs(flavor, true)?);
            }
            Ok(serde_json::json!({ "ok": true, "images": images }))
        })()),
        ImageCommand::Ls => emit(image::list_images()),
        ImageCommand::Import {
            reference,
            oci_layout,
            docker_save,
            name,
            force,
        } => {
            // clap's `required_unless_present_any` guarantees one of the three
            // is set, and `conflicts_with` that no two are.
            let source = match (reference, oci_layout, docker_save) {
                (Some(r), _, _) => image::ImportSource::Registry(r),
                (_, Some(d), _) => image::ImportSource::OciLayout(d),
                (_, _, Some(t)) => image::ImportSource::DockerSave(t),
                _ => unreachable!("clap requires exactly one source"),
            };
            emit(image::import(&source, name.as_deref(), force))
        }
        ImageCommand::Rm { name, force } => emit(image::remove_imported(&name, force)),
    }
}

fn run_dev(cmd: DevCommand) -> i32 {
    match cmd {
        DevCommand::Boot {
            keep,
            timeout_s,
            flavor,
        } => emit(RootfsFlavor::from_slug(&flavor).and_then(|flavor| {
            vm::dev_boot(DevBootOptions {
                keep,
                timeout: Duration::from_secs(timeout_s),
                flavor,
            })
        })),
        // build-fc captures environment failures into a `{ok:false,…,findings}`
        // outcome, so route the exit code off the outcome's own `ok` flag rather
        // than treating a reportable build failure as an emit() error.
        DevCommand::BuildFc => match vm::build_fc() {
            Ok(outcome) => {
                let ok = outcome.ok;
                print_json(&outcome);
                if ok {
                    0
                } else {
                    1
                }
            }
            Err(e) => emit::<()>(Err(e)),
        },
    }
}

fn run_run(args: RunArgs) -> i32 {
    let result = (|| -> anyhow::Result<vm::RunReport> {
        let flavor = RootfsFlavor::from_slug(&args.flavor)?;
        // `--base` only means something on the stage/overlay topology; silently
        // booting the legacy dev-agent rootfs instead was dogfood finding #16.
        if args.base.is_some() && args.stage.is_none() {
            anyhow::bail!(
                "--base is only meaningful with --stage; pass `--stage base` to boot the \
                 squashfs/overlay topology, or drop --base to keep the legacy --flavor topology"
            );
        }
        let base_slug = args.base.as_deref().unwrap_or("base-sqfs");
        let base = image::BaseRef::parse(base_slug)?;
        if !base.is_squashfs_base() {
            anyhow::bail!(
                "--base {base_slug} is not a squashfs base (use base-sqfs, base-alpine, \
                 or an imported `oci:<name>`)"
            );
        }
        let env = vm::parse_env_kv(&args.env)?;
        let stdin = match &args.stdin_file {
            Some(p) if p == "-" => {
                use std::io::Read as _;
                let mut buf = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut buf)
                    .context("reading stdin for --stdin-file -")?;
                Some(buf)
            }
            Some(p) => Some(std::fs::read(p).with_context(|| format!("reading {p}"))?),
            None => None,
        };
        let copy_out = args
            .copy_out
            .iter()
            .map(|s| match s.split_once(':') {
                Some((guest, host)) if !guest.is_empty() && !host.is_empty() => {
                    Ok(vm::CopyOutSpec {
                        guest: guest.to_string(),
                        host: std::path::PathBuf::from(host),
                    })
                }
                _ => Err(anyhow::anyhow!(
                    "invalid --copy-out {s:?}: expected GUEST:HOST (two non-empty paths)"
                )),
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        // Filtered egress: any allow flag, an injected credential, or an
        // explicit --deny-egress moves the run onto a filtered slot.
        // `--no-network` is a different mode entirely (no NIC at all), so
        // combining them is a hard error rather than a silent precedence rule.
        //
        // --inject counts as an allow flag on purpose. A credential that
        // implied *nothing* about the network would leave `--inject github`
        // alone on a public slot with full NAT egress and no broker listening
        // to enforce the credential's `allow` list — the one combination this
        // feature must never produce.
        let wants_filtered =
            !args.allow_host.is_empty() || !args.allow_cidr.is_empty() || !args.inject.is_empty();
        if args.deny_egress && wants_filtered {
            anyhow::bail!(
                "--deny-egress denies everything, so it cannot be combined with \
                 --allow-host / --allow-cidr / --inject; drop one"
            );
        }
        let egress = if wants_filtered || args.deny_egress {
            if args.no_network {
                anyhow::bail!(
                    "--no-network attaches no network interface at all, while \
                     --allow-host / --allow-cidr / --inject / --deny-egress ask for \
                     a filtered one; pass only one of the two"
                );
            }
            Some(vm::EgressPolicy {
                hosts: args.allow_host,
                cidrs: args.allow_cidr,
                inject: args.inject,
                // The CLI is the human who owns the credential store, so a
                // failure names the alias and says exactly what was wrong.
                caller: vm::Caller::Operator,
            })
        } else {
            None
        };

        vm::run_ephemeral(RunOptions {
            argv: args.argv,
            env,
            cwd: args.cwd,
            timeout_s: args.timeout_s,
            flavor,
            keep: args.keep,
            network: !args.no_network,
            stage: args.stage,
            commit_as: args.commit_as,
            base,
            stdin,
            vcpus: args.vcpus,
            mem_mib: args.mem_mib,
            scratch_mib: args.scratch_mib,
            copy_out,
            egress,
        })
    })();
    emit(result)
}

/// `isopod stage {list,info,rm}` — stage-store management. Each subcommand emits
/// exactly one JSON object.
fn run_stage(cmd: StageCommand) -> i32 {
    match cmd {
        StageCommand::List => {
            emit(stage::list().map(|stages| serde_json::json!({ "ok": true, "stages": stages })))
        }
        StageCommand::Info { reference } => emit((|| -> anyhow::Result<serde_json::Value> {
            let meta = stage::resolve(&reference)?;
            let layer_paths = stage::chain_paths(&meta)?;
            Ok(serde_json::json!({ "ok": true, "stage": meta, "layer_paths": layer_paths }))
        })()),
        StageCommand::Rm { reference } => {
            emit(stage::remove(&reference).map(
                |m| serde_json::json!({ "ok": true, "removed": m.stage_id, "label": m.label }),
            ))
        }
    }
}

/// Serialize `value` as the single stdout JSON line, falling back to a
/// `{ok:false,…}` object if serialization itself fails.
fn print_json<T: Serialize>(value: &T) {
    match serde_json::to_string(value) {
        Ok(json) => println!("{json}"),
        Err(e) => println!(
            "{}",
            serde_json::json!({"ok": false, "error": format!("serialize: {e}")})
        ),
    }
}

/// Print a success outcome (which itself carries `ok:true`) or a `{ok:false,…}`
/// error object as the single stdout JSON line; return the process exit code.
fn emit<T: Serialize>(result: anyhow::Result<T>) -> i32 {
    match result {
        Ok(value) => {
            print_json(&value);
            0
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            println!(
                "{}",
                serde_json::json!({"ok": false, "error": format!("{e:#}")})
            );
            1
        }
    }
}
