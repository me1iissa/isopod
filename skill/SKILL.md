---
name: isopod
description: Run code in a disposable Firecracker microVM instead of on the host. The default place to execute things — snippets, scripts, package installs, builds, tests, and anything downloaded or untrusted — plus reusable environment stages (install deps once, fork forever). Covers the isopod MCP tools sandbox_run, stage_list/stage_info/stage_rm, vm_list/vm_gc, image_list.
when_to_use: Use before executing code or commands that do not have to run on the host - trying a snippet or script, installing packages (pip, npm, apk, cargo install), running a build or a test suite, running a cloned repo, an install script or other code not written in this session, or anything destructive or experimental. Also when the user asks for a sandbox or an isolated VM, wants an environment built once and reused, or wants to see what a dependency connects to. Not needed for reading, searching and editing files, or for git and gh.
---

# isopod: Firecracker-microVM sandboxes

isopod boots a real hardware-isolated microVM per action (~400 ms cold), execs one
command over vsock, and destroys it. There is no persistent "session" tool —
**isopod's stage model IS its persistence**: a run can leave behind a *stage* (a
committed, content-addressed environment layer) that later runs *fork* from.
Forking never mutates the parent, so stages are safe to share and reuse.

Tool names depend on how isopod is installed in this session: project-scope
`.mcp.json` registers them as `mcp__isopod__<tool>` (e.g.
`mcp__isopod__sandbox_run`); the bundled plugin registers them as
`mcp__plugin_isopod_isopod__<tool>`. This skill refers to tools by their bare
name (`sandbox_run`, `stage_list`, …) — use whichever fully-qualified form is
actually present in your toolset.

## The default move: `sandbox_run`

For "run this snippet", "try this command", "does this script work" — just call
`sandbox_run`. It boots, execs, and destroys the VM in one call. Nothing
persists across the call unless you explicitly pass `commit_as`.

```
sandbox_run(cmd="python3 -c 'print(2**10)'")
```

Omit `stage` and it defaults to `stage="base"` — a fresh VM on top of the
**base-alpine** toolchain image (python3, node, git, gcc, pip) with zero
committed layers, which is why plain `pip install requests` or `npm install`
just works with no setup call first. If you truly want the minimal legacy
image with no toolchain, that's a deliberate opt-out, not the default path.

## Running this project in the sandbox

The VM starts from a base image and has none of the project's files. Getting
them in is one archive and one argument:

```
# 1. On the host (Bash): archive the tree INSIDE the project directory —
#    stdin_file is confined to it. Committed state:
git archive --format=tar -o .isopod-src.tar HEAD
#    ...or the working tree as it is now, minus what git ignores:
git ls-files -co --exclude-standard -z | tar --null -T - -cf .isopod-src.tar

# 2. In the sandbox: unpack and run.
sandbox_run(
  stdin_file=".isopod-src.tar",
  cmd="mkdir /work && tar -x -C /work && cd /work && npm ci && npm test"
)

# 3. On the host: rm .isopod-src.tar
```

Archive with `git ls-files` rather than a bare `tar .` so ignored files —
`.env`, `node_modules`, `target/` — stay out of the VM: they are either secrets
or bulk. For a project whose dependencies take a while to install, do the
install once with `commit_as="<project>/deps"` and pass `stage="<project>/deps"`
on later runs; only the source archive changes between them. Results come back
in `stdout`; files come back with `copy_out`.

What still belongs on the host: reading, searching and editing files, `git`,
`gh`, and commands whose effect has to land on this machine (a dev server the
user is looking at, docker, a GPU, their installed toolchain).

## Building and reusing an environment: commit → fork

When a task needs setup that's expensive to repeat (installed packages, a
built binary, a cloned repo), commit the result as a **stage** once, then fork
it cheaply from then on — forking is a few milliseconds of disk setup, not a
rebuild.

```
# 1. One run that installs deps AND commits the result (only commits on exit 0).
sandbox_run(
  cmd="pip install numpy pandas",
  stage="base",
  commit_as="myproj/data-deps"
)
# -> {ok:true, exit_code:0, stage_id:"st-...", stage_name:"...", ...}

# 2. Every later run forks that stage by name instead of reinstalling.
sandbox_run(cmd="python3 -c 'import numpy; print(numpy.__version__)'",
            stage="myproj/data-deps")
```

The fork in step 2 never mutates `myproj/data-deps` — it boots the same
read-only layer plus a fresh scratch. Run it 50 times concurrently and the
parent stage stays byte-identical. To layer further (e.g. add a second
package on top of the deps stage), just `commit_as` again with `stage` set to
the stage you forked from — that stacks a new layer rather than overwriting.

**Naming convention:** `<project>/<purpose>` (e.g. `myproj/data-deps`,
`scraper/chromium`, `ci/rust-toolchain`) — makes `stage_list` output scannable
and gives forks a memorable target. Vanity names (e.g. `radiant-legionary`)
are auto-assigned too and also work as a `stage=` reference, but they're not
memorable across a conversation the way a chosen label is.

## Base images

- `base-alpine` (default for stage runs) — python3/pip, node/npm, git, gcc,
  make: the useful default for real work.
- `base-sqfs` — minimal busybox, no toolchain. Pick it explicitly only when
  you specifically want the smallest possible surface (e.g. testing a static
  binary with no interpreter dependencies).

`--base` is only meaningful the first time a chain starts from `stage="base"`;
forking an existing stage always reuses whatever base it was built on
(mixing bases mid-chain would silently break the overlay).

## Untrusted code: turn networking off, or lock it down

Set `network=false` for anything you don't want reaching the internet —
untrusted snippets, unreviewed scripts, adversarial input. Exec still works
identically (control RPC is vsock, not the NIC); the guest simply has no
route out.

```
sandbox_run(cmd="python3 suspicious_script.py", network=false)
```

When the workload genuinely needs *one* source — a package index, one API —
use `allow_hosts` instead of an all-or-nothing choice. The run gets
**default-deny** egress: only the listed hosts are reachable, enforced on the
host outside the sandbox, and everything else fails closed.

```
sandbox_run(cmd="pip install requests",
            allow_hosts=["pypi.org", "*.pythonhosted.org"])
```

`*.pythonhosted.org` matches exactly one label and **not** the apex — list both
if you need both. `allow_cidrs` does the same for literal IP destinations. This
needs the host to have been provisioned with filtered slots (`sudo isopod setup
--filtered-slots`, on by default since 0.9.0); if it wasn't, the call fails
before boot with the command to fix it.

Pass `allow_hosts=[]` to deny everything while still recording every attempt —
the result's `egress` field then shows exactly what the code tried to contact,
which is how you find out whether a dependency phones home.

## Credentials the sandbox can spend but never holds

When the workload needs an API token, `inject` names an **alias** the operator
declared on the host. You cannot name a secret, a host, or a permission from
here — all of that lives in the operator's `~/.isopod/credentials.json`.

```
sandbox_run(cmd="wget -qO- $ISOPOD_CREDENTIAL_ENDPOINT/github/user",
            inject=["github"])
```

The sandbox calls `$ISOPOD_CREDENTIAL_ENDPOINT/<alias>/<path>` and the host
attaches the token — but only for the exact methods and paths the operator
allowed, and only to the one host they pinned. A request outside that is
refused before any token is attached.

Practical notes:

- Only aliases the operator marked `"mcp": true` are available to you. Every
  refusal reads identically, so **do not try other names to see what exists** —
  it will not tell you anything, and the operator sees the attempt.
- The pinned host is *not* reachable directly. A denial with
  `reason: "pinned_credential_host"` means "use the endpoint", not "ask for a
  wider allowlist".
- `inject` also switches the run to default-deny egress, so combine it with
  `allow_hosts` if the workload needs other destinations too.
- The result's `egress.injected` lists exactly what the run was granted.

## Big inputs and parallelism

- `stdin` is for small text. For anything beyond a few KiB (tarballs, datasets,
  archives) pass `stdin_file="/abs/host/path"` instead — the server reads the
  file directly, so large payloads never transit the model context.
- `stdin_file` and `copy_out[].host` are the only arguments naming a **host**
  path, and both are confined to the server's host-I/O root (its working
  directory by default), regular files only, 4 MiB for stdin. A refusal names
  the root — that is a policy, not a bug, so pick a path inside the project
  rather than retrying elsewhere.
- Parallel `sandbox_run` calls batched in **one** assistant message execute
  serially, one VM after another. For genuinely concurrent sandboxes, issue the
  calls from separate agents/processes — the server and its network-slot pool
  handle real concurrency fine (verified 6-way).

## Timeouts

`timeout_s` (default 120) is an **outer wall-clock budget that includes VM
boot** (~400 ms), not just your command's exec time. For a 3 s budget your
command gets roughly 2.6 s of real exec time. Pad short timeouts by a few
hundred ms rather than assuming the full value is exec-only.

## Housekeeping

isopod accumulates state under `~/.isopod` across runs. The MCP server
auto-prunes **VM records** (at startup and every ~20 runs, keeping the newest
20), so read any `*_log_path` you care about promptly. **Stages are never
auto-pruned**:

- `vm_gc(keep_last=20)` — the same sweep on demand: reaps orphaned Firecracker
  processes and prunes old VM record directories (logs, throwaway disk
  copies), keeping the newest N.
- `stage_rm(reference="myproj/old-attempt")` — removes a stage by id, vanity
  name, or unique label. Refuses if another stage's chain still forks from it
  (delete leaf stages first, or just leave unreferenced ones — they're cheap).
- `stage_list()` / `stage_info(reference=...)` — check what exists and its
  full parent chain before committing a same-named stage or deleting one.
- `vm_list()` — recent VM records if you need to find a vanity name or check
  what actually ran.

## Quick reference

| Situation | Call |
|---|---|
| Run a one-off snippet | `sandbox_run(cmd=...)` |
| Save a built environment | `sandbox_run(cmd=..., stage="base", commit_as="proj/purpose")` |
| Reuse a saved environment | `sandbox_run(cmd=..., stage="proj/purpose")` |
| Untrusted input | `sandbox_run(cmd=..., network=false)` |
| Untrusted input that needs one host | `sandbox_run(cmd=..., allow_hosts=["pypi.org"])` |
| See what a dependency contacts | `sandbox_run(cmd=..., allow_hosts=[])`, then read `egress` |
| Needs an API token | `sandbox_run(cmd=..., inject=["github"])`, call `$ISOPOD_CREDENTIAL_ENDPOINT/github/...` |
| Minimal image, no toolchain | `sandbox_run(cmd=..., stage="base", base="base-sqfs")` |
| See what's stored | `stage_list()`, `vm_list()` |
| Clean up | `vm_gc()`, `stage_rm(reference=...)` |
