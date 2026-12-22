//! `playpen run --profile hostile-preview` (bn-372v): the options, the
//! opt-in and the report around [`crate::hostile::run`].

use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::PathBuf;
use std::time::Duration;

use time::OffsetDateTime;

use super::{
    EXIT_ERROR, EXIT_REFUSED, Format, Identity, Profile, ReportFile, RunArgs, approval_of,
    base_report, discovery, write_report,
};
use crate::finishing::Held;
use crate::hostile::{OPT_IN, PROFILE, Plan, Plant};
use crate::report::{Outcome, Report, StartupEvidence};

/// The options the preview does not take, each given or not, with why.
#[expect(
    clippy::too_many_lines,
    reason = "one entry for each option, as rustfmt lays it out"
)]
fn not_taken(args: &RunArgs) -> Vec<(bool, &'static str, &'static str)> {
    let guest = "the command runs in the guest, not on the host";
    vec![
        (
            !args.host.is_empty(),
            "--host",
            "the guest has no resolver of playpen's",
        ),
        (
            args.pass_hosts,
            "--pass-hosts",
            "the guest has no resolver of playpen's",
        ),
        (args.pass_dir_writable, "--pass-dir-writable", guest),
        (
            args.pass_broker,
            "--pass-broker",
            "the guest has no broker socket",
        ),
        (
            args.no_network,
            "--no-network",
            "the guest's network is the gate's",
        ),
        (
            args.on_drop.is_some(),
            "--on-drop",
            "the forward gate has no tripwire yet",
        ),
        (args.fixture.is_some(), "--fixture", guest),
        (
            !args.hide.is_empty(),
            "--hide",
            "nothing of the host is in the guest",
        ),
        (
            !args.expose.is_empty(),
            "--expose",
            "nothing of the host is in the guest",
        ),
        (
            args.display,
            "--display",
            "nothing of the host is in the guest",
        ),
        (
            args.without_landlock,
            "--without-landlock",
            "the VMM's jail always has Landlock",
        ),
        (args.new_session, "--new-session", guest),
        (
            args.private_tty,
            "--private-tty",
            "the guest has no terminal",
        ),
        (
            args.events_fd.is_some(),
            "--events-fd",
            "it reports no lifecycle events yet",
        ),
        (
            args.require_enforced,
            "--require-enforced",
            "it does not check pass coverage yet",
        ),
        (
            args.expect_plan.is_some(),
            "--expect-plan",
            "playpen plan does not cover it yet",
        ),
        (
            args.fail_on_drop,
            "--fail-on-drop",
            "the report carries the drop counters; check them there",
        ),
        (
            args.live_drops,
            "--live-drops",
            "the forward gate is read once, at the end",
        ),
        (
            args.report_grant_use,
            "--report-grant-use",
            "the report carries the grants' counters already",
        ),
        (
            args.report_contacts,
            "--report-contacts",
            "the forward gate records no contacts",
        ),
        (
            args.capture.is_some(),
            "--capture",
            "the forward gate has no capture yet",
        ),
        (!args.lo_addr.is_empty(), "--lo-addr", guest),
        (
            !args.ro.is_empty(),
            "--ro",
            "nothing of the host is in the guest; use --workspace-copy",
        ),
        (
            args.workspace_overlay.is_some(),
            "--workspace-overlay",
            "use --workspace-copy, which becomes the guest's read-only input image",
        ),
        (
            args.write_max.is_some(),
            "--write-max",
            "the guest's input is read-only",
        ),
        (
            args.memory_max.is_some(),
            "--memory-max",
            "the guest has a fixed size",
        ),
        (
            args.tasks_max.is_some(),
            "--tasks-max",
            "the VMM's leaf has a fixed task limit",
        ),
        (
            args.without_limits,
            "--without-limits",
            "the VMM's leaf always has its limits",
        ),
        (
            args.identity == Identity::Caller,
            "--identity caller",
            "the VMM's identity follows /dev/kvm; see --accept-weaker-vmm",
        ),
    ]
}

/// The run's plan, or why it is refused (nothing was run).
#[expect(clippy::too_many_lines, reason = "each option of the preview in turn")]
fn check(args: &RunArgs, stdout_report: bool) -> Result<Plan, String> {
    if args.profile != Profile::HostilePreview {
        let given = if args.experimental_hostile_preview {
            OPT_IN
        } else if args.accept_weaker_vmm {
            "--accept-weaker-vmm"
        } else if !args.export.is_empty() {
            "--export"
        } else {
            "--artifacts"
        };
        return Err(format!("{given} applies only to --profile {PROFILE}"));
    }
    if !args.experimental_hostile_preview {
        return Err(format!(
            "--profile {PROFILE} is experimental and runs only with {OPT_IN}: give it to accept a preview that claims no protection against VMM or KVM exploits, has no IPv6 and does not attribute the guest's processes (docs/spec.md, \"The hostile preview\")"
        ));
    }
    // The guest's output is copied to playpen's standard output and error
    // after the run, a write the command's bytes decide: on a packet
    // device those writes are packets on the host's network (bn-1zpi).
    crate::packet_device::check_stdio()?;
    for (given, option, why) in not_taken(args) {
        if given {
            return Err(format!("--profile {PROFILE} does not take {option}: {why}"));
        }
    }
    // First of what the host decides, so a release build's refusal of a
    // test-build plant needs nothing of the host (build-release.sh).
    let plant = Plant::from_env()?;
    let (approval, from_pass) = approval_of(args, OffsetDateTime::now_utc())?;
    let limits = crate::guest_channel::Limits::PREVIEW;
    if args.export.len() > limits.exports_max {
        return Err(format!(
            "--export is given {} times; the preview brings back at most {}",
            args.export.len(),
            limits.exports_max
        ));
    }
    let mut exports = Vec::new();
    for x in &args.export {
        if !x.is_absolute() {
            return Err(format!(
                "--export {}: give an absolute path in the guest",
                x.display()
            ));
        }
        exports.push(x.as_os_str().as_bytes().to_vec());
    }
    if !exports.is_empty() && args.artifacts.is_none() {
        return Err("--export needs --artifacts DIR, where the artifacts are kept".into());
    }
    if let Some(dir) = &args.artifacts {
        if std::fs::symlink_metadata(dir).is_ok() {
            return Err(format!(
                "--artifacts {}: it exists; give a new directory",
                dir.display()
            ));
        }
        let parent = std::path::absolute(dir)
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from))
            .filter(|p| p.is_dir());
        if parent.is_none() {
            return Err(format!(
                "--artifacts {}: its parent is not a directory",
                dir.display()
            ));
        }
    }
    // Native's checks of a workspace source (not your home or what holds
    // it, not /, a directory), then none of the run's own directories:
    // before anything of the run is made.
    let workspace = match &args.workspace_copy {
        Some(w) => {
            let source = super::workspace_source(w, &[])?;
            crate::hostile::refuse_workspace_overlap(&source)?;
            Some(source)
        }
        None => None,
    };
    let mut env = Vec::new();
    for e in &args.env {
        let bytes = e.as_bytes();
        match bytes.iter().position(|&b| b == b'=') {
            Some(0) => return Err(format!("--env {}: no name", e.to_string_lossy())),
            Some(_) => env.push(bytes.to_vec()),
            None => {
                if let Some(v) = std::env::var_os(e) {
                    let mut entry = bytes.to_vec();
                    entry.push(b'=');
                    entry.extend_from_slice(&v.into_vec());
                    env.push(entry);
                }
            }
        }
    }
    let nft = crate::tools::nft()?
        .ok_or("nft (nftables) was not found; install it or set PLAYPEN_NFT")?;
    let pasta = crate::tools::pasta()?
        .ok_or("pasta (from the passt package) was not found; install it or set PLAYPEN_PASTA")?;
    if let Some(why) = plant.refusal(&approval) {
        return Err(why);
    }
    let recheck = from_pass
        .as_ref()
        .map_or(crate::pass::RECHECK_INTERVAL, |p| p.watch.interval);
    Ok(Plan {
        approval,
        command: args.command.clone(),
        env,
        workspace,
        exports,
        artifacts: args.artifacts.clone(),
        accept_weaker: args.accept_weaker_vmm,
        nft,
        pasta,
        watch: from_pass.map(|p| p.watch),
        recheck: recheck.max(Duration::from_millis(50)),
        stdout_to_stderr: stdout_report,
        plant,
    })
}

/// Holds the stop signals and creates the report file; the exit status when
/// one of them cannot be done.
fn hold_and_create(args: &RunArgs, format: Format) -> Result<(Held, Option<ReportFile>), i32> {
    // A report that is no regular file may wait for its reader as it is
    // opened, so that comes before the signals are held. Any other is made
    // or emptied by it, so that comes after, and does not wait: something
    // else may have been put there since.
    let path = args.report.as_ref();
    let waits = path.is_some_and(|p| std::fs::metadata(p).is_ok_and(|m| !m.is_file()));
    let early = path.filter(|_| waits).map(|p| (p, ReportFile::create(p)));
    let held = Held::hold().map_err(|e| {
        let message = format!("refused: {e}; nothing was run");
        discovery::error(format, "signals-not-held", &message, EXIT_REFUSED)
    })?;
    let late = || path.map(|p| (p, ReportFile::create_at_once(p)));
    match early.or_else(late) {
        Some((p, Err(e))) => {
            let message = format!(
                "refused: cannot create the report file {}: {e}; nothing was run",
                p.display()
            );
            let code = "report-unwritable";
            Err(discovery::error(format, code, &message, EXIT_REFUSED))
        }
        Some((_, Ok(f))) => Ok((held, Some(f))),
        None => Ok((held, None)),
    }
}

/// `playpen run --profile hostile-preview`.
pub(super) fn run(args: &RunArgs, format: Format) -> i32 {
    let stdout_report = format == Format::Json && args.report.is_none();
    if args.shareable_report && args.report.is_none() && !stdout_report {
        return discovery::error(
            format,
            "missing-report",
            "choose --report FILE or --format json for this report option; nothing was run",
            EXIT_REFUSED,
        );
    }
    let mut report = base_report(args);
    // First, with nothing made: a stop signal here still has its default
    // action, and a pass that does not answer can be left by Ctrl-C.
    let plan = check(args, stdout_report);
    let (mut held, mut report_file) = match hold_and_create(args, format) {
        Ok(h) => h,
        Err(status) => return status,
    };
    // Whether the report was written.
    let finish = |file: Option<&mut ReportFile>, report: &mut Report| {
        let written = write_report(file, report, args.shareable_report, stdout_report);
        if let Err(e) = &written {
            if report.playpen_exit_status == 0 {
                report.playpen_exit_status = EXIT_ERROR;
            }
            discovery::error(format, "report-write-failed", e, report.playpen_exit_status);
        }
        written.is_ok()
    };
    let plan = match plan {
        Ok(p) => p,
        Err(e) => {
            held.last_words();
            sayln!("playpen: refused: {e}");
            sayln!("playpen: nothing was run");
            report.message = Some(e);
            finish(report_file.as_mut(), &mut report);
            return report.playpen_exit_status;
        }
    };
    report.allowed = plan
        .approval
        .rules()
        .iter()
        .map(ToString::to_string)
        .collect();
    report.until = plan
        .approval
        .ends_at
        .map(crate::approval::EndsAt::to_rfc3339);
    sayln!(
        "playpen: EXPERIMENTAL --profile {PROFILE}: {} in a Firecracker guest; reaches only {}",
        shell_words(&args.command),
        if report.allowed.is_empty() {
            "nothing".to_owned()
        } else {
            report.allowed.join(", ")
        }
    );
    let (out, later) = crate::hostile::run(&plan, &mut held);
    held.last_words();
    let said = record(&mut report, out);
    let show = || {
        later.show();
        if let Some(said) = said {
            sayln!("playpen: {said}");
        }
    };
    // The report first: a reader of the output that has stopped reading then
    // costs only the output (bn-3car). But one that goes, or may go, where the
    // output goes comes last: the output would be written over it.
    let shares = report_file
        .as_ref()
        .is_some_and(ReportFile::shares_the_output);
    // It is closed at once, where a second signal can still end playpen: NFS
    // and FUSE may write as it closes.
    if shares {
        show();
        finish(report_file.as_mut(), &mut report);
        drop(report_file);
    } else {
        let written = finish(report_file.as_mut(), &mut report);
        drop(report_file);
        if written {
            held.report_written();
        }
        show();
    }
    held.done();
    report.playpen_exit_status
}

/// Puts what the run found into `report`; returns the line that sums it up.
fn record(report: &mut Report, out: crate::hostile::Outcome) -> Option<String> {
    report.workload_ids = out.ids;
    report.started_at = out.started_at.map(crate::report::stamp);
    report.ended_at = out.ended_at.map(crate::report::stamp);
    report.stop_reason = out.stop_reason;
    report.stopped_by_until = out.stopped_by_until;
    report.stopped_by_pass = out.stopped_by_pass;
    match out.dropped {
        Some(Ok(d)) => report.dropped = Some(d),
        Some(Err(e)) => report.dropped_error = Some(e),
        None => {}
    }
    report.refused_after_end = out.refused_after_end;
    report.message = out.message;
    report.outcome = match out.end {
        crate::hostile::End::NotStarted => Outcome::NotStarted,
        crate::hostile::End::Started if report.message.is_none() => Outcome::Ran,
        crate::hostile::End::Started => Outcome::Error,
    };
    report.startup_evidence = match out.end {
        crate::hostile::End::NotStarted => StartupEvidence::NotStarted,
        crate::hostile::End::Started => StartupEvidence::Unknown,
    };
    report.playpen_exit_status = out.exit_status;
    let h = &out.report;
    let claimed = h.exit_claimed.as_deref().unwrap_or("no exit status");
    let said = match (&report.outcome, &report.message) {
        (Outcome::Ran, _) => Some(format!(
            "the guest says its command ended with {claimed}; the run verified its output and cleaned up"
        )),
        (_, m) => m.clone(),
    };
    report.hostile = Some(out.report);
    said
}

fn shell_words(command: &[std::ffi::OsString]) -> String {
    command
        .iter()
        .map(|a| a.to_string_lossy().escape_debug().to_string())
        .collect::<Vec<_>>()
        .join(" ")
}
