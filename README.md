<p align="center">
  <img src="assets/icon-256.png" width="120" alt="docker" />
</p>

# docker

Adapts the Docker Engine + Compose (and Colima / Podman) into [orca](https://github.com/argyle-labs/orca)'s containers domain — it provisions, upgrades, backs up, and drives a container runtime on any host.

A first-party orca plugin (containers backend). This is a **backend/adapter**: it has no service of its own, it manages the container runtime and the stacks you run on it.

## What it manages

- **Provision / upgrade** a container runtime — **Docker Engine**, **Colima**, or **Podman** — on any target (macOS, Alpine, Debian/Ubuntu, CachyOS/Arch, Fedora, and atomic/immutable hosts like Bazzite).
- **Manage Compose stacks as config** — register a stack, then **view / edit / deploy** its compose file over cli / api / mcp (orca is the config manager), plus the full `up` / `down` / `restart` / `start` / `stop` / `build` / `pull` / `logs` lifecycle.
- **Inventory** — list / inspect containers through orca's five-verb surface.
- **Back up / restore** the engine's persistent state.

Everything here works **two ways, and both are supported and documented**:

- **With orca** — orca fully manages it through its typed seams (container runtime, units, host reclaim, backups); orca runs the right thing on the host.
- **Without orca (standalone)** — run the shipped `scripts/*.sh` directly. Install and update run the *same* scripts orca invokes; backup and restore are done in-process by orca (with entry checks the scripts cannot do), and the scripts produce and read the same archive format.

---

## With orca (orca manages everything)

The plugin registers **no tools**: orca's API is its typed seams, and this plugin implements them. Nothing here adds an operation to orca's surface.

| seam | what docker serves through it |
| --- | --- |
| `container_runtime` | the bollard-backed runtime adapter: list, inspect, start, stop, restart, logs, exec, liveness, engine log policy, container recreate |
| `unit` | containers and managed Compose stacks as units (`docker.__unit.*`), with the stack actions below |
| `topology` | one claim per container with its network MACs, for parent-host nesting |
| `subprocess_env` | `DOCKER_HOST` for the active runtime, for every subprocess orca spawns |
| `host_reclaim` | inventory, usage, removal and the build cache cap (below) |
| `backup_kind` `docker-engine` | the engine's state dir, archived into and restored from the payload dir orca's backup store hands over (`docker.__backup_engine_state.*`) |
| deploy target | workloads deployed onto this engine (`docker.__deploy.*`) |

The engine lifecycle, runtime registry, stack move, volume export/import, mount checks, daemon config, image status, audits and container inspection remain library functions of this crate (`docker::lifecycle`, `docker::tools`, `docker::stack_move`, `docker::stack_volumes`, `docker::mounts`, `docker::daemon_config`, `docker::image_update`, …). They are not callable through orca until the seam each belongs to exists in core.

Disk reclaim is core's: `orca host inventory`, `host usage`, `reclaim plan`, `reclaim apply` and `reclaim monitor` work through this plugin's `host_reclaim` provider. Inventory reports every container, image, volume, network and engine build cache record with its state (including never started), creation and last-use time, engine-measured unique and shared bytes (volume sizes from the engine's disk usage), compose project or managed stack owner, and the containers, stacks and child images that use it. The provider protects, with the reason: the `bridge`, `host` and `none` networks and swarm networks, running containers, anything with an `orca.*` label, anything a managed stack owns, and anything whose compose project config cannot be read (only that project's resources; the rest of the inventory is unaffected). Usage reports the engine totals and the filesystem holding the Docker data root. Removal handles one resource at a time without force and reports the bytes it freed from the engine's measurement (absent when the engine reported no size; 0 when already gone or refused). The build cache cap covers the engine's builder and every running buildx `docker-container` builder (`buildx_buildkit_*`): the cap is split across them, each keeping up to an equal share and leaving what it does not need to the others. The engine prunes with `max-used-space` and `reserved-space` (API 1.48 or later); each builder runs `buildctl prune --all --keep-storage`. Sizes are measured before and after: engine records from its disk usage, builders by `du` of `/var/lib/buildkit`.

### Managing Compose stacks (orca as config manager)

orca is your **config manager** for `docker compose`: register a stack once and
then **view / edit / deploy** its compose file entirely over the cli / api / mcp —
no need to SSH in and hand-edit YAML. A *stack* is a name bound to a project
directory on the host; orca owns the registry of managed stacks (persisted in its
per-plugin store) while the compose file stays canonical on disk.

Stacks ride orca's generic **unit** surface as the `stack` kind (the same surface
the [dockge](https://github.com/argyle-labs/dockge) plugin uses, so one stack
vocabulary spans both). Every operation is available through `unit` list / detail
/ update / create / upsert / delete with `kind = "stack"`:

| operation | verb | payload |
| --- | --- | --- |
| **list** stacks + service status | `list` | `query.kind = "stack"` |
| **view** compose YAML + the keys `.env` sets (never its values) + status | `detail` | `id.kind = "stack"`, `id.id = <name>` |
| **tail** stack logs | `detail` | `id.kind = "stack"`, `query.kind = "logs"` |
| **edit** (rewrite YAML/env, no deploy) | `update` | `action = "edit"`, `{ compose_yaml?, compose_env? }` |
| **audit** (lint: restart policy, bind sources, named volumes, an override file a discovered project's labels leave out) | `detail` | `query.kind = "audit"`, optional `query.extra = { managed_roots }` |
| **fix** audit findings against the daemon's managed roots (`dryRun` shows the diff) | `update` | `action = "fix"`, `{ dryRun?, items? }` |
| **coverage** of named volumes by the stack backup, plus anonymous and unlabeled volumes | `detail` | `query.kind = "coverage"` |
| **convert anonymous volumes** to labeled named volumes, copying and verifying the data (`dryRun` plans) | `update` | `action = "label_volumes"`, `{ dryRun?, items? }` |
| **declare** how a named volume is backed up (`dryRun` plans) | `update` | `action = "volume_policy"`, `{ volume, strategy?: export\|dump, service?, command?, dryRun? }` |
| **deploy / lifecycle** | `update` | `action = up`\|`down`\|`start`\|`stop`\|`restart`\|`build`\|`pull` |
| **update**: back up, pull the pinned images, `up`, wait healthy; on a failed `up` or an unhealthy stack, re-tag the previous images and restore that backup. The health wait follows the services' healthchecks (30 s to 10 min) unless `timeoutSecs` is set. `dryRun` checks the policy and reports the backup dir and, per service, local vs registry digests without pulling, flagging granted services that would need re-approval. On a container, `backup`, `restore` and `update` run on its owning stack | `update` | `action = "update"`, `{ dryRun?, timeoutSecs? }` |
| **normalize**: every service gets `container_name` (the service name; a single-service stack takes the stack name) unless set, and on Unraid `net.unraid.docker.icon` (from `argyle-labs/<app>/assets/icon-256.png` when it exists) and `net.unraid.docker.webui` (first published port) unless set. This action alone also repairs the `manageability_audit` contract (deploy, set and adopt never do): a service with no timezone (`TZ` or an `/etc/localtime` bind) gets `TZ` set to the host's (`/etc/timezone`, else the `/etc/localtime` link), and a service with no `healthcheck` key whose image declares none gets one when the image is known (`postgres`, `pgvecto-rs`: `pg_isready`; `redis`, `valkey`: `<cli> ping`; `ollama`: `ollama list`). Items it cannot fill in (unknown host timezone, an image with no known check) are listed in `unrepaired` and do not block the rewrite. Provenance is repaired by `stack_adopt_container`, and a stack outside the stacks root by `stack_relocate`. The compose file is rewritten, the grants bound to the old definitions move to the new ones, and the stack is recreated. A name used by a container outside the stack is refused. Replicated services (`scale` or `deploy.replicas` above 1, or not a plain number) get no name, and with no engine connection no name is added. Services the compose file's own text does not hold as a block (from `include`, an override, an anchor alias) or with flow-style labels are skipped and reported. `deploy`, `set` and adopting through `stack_allow` apply the name and label rewrite only, with no `TZ` or `healthcheck` injection, and report it in `normalized` (including the dry run); anything they cannot apply is a `warning:` entry and the deploy goes on. `set`/`deploy` take `normalize: false` to skip it. Adopt does not recreate. Only the `normalize` action refuses on a warning. Icon lookups go through orca's HTTP capability, with retries, and are cached per app for the plugin's lifetime | `update` | `action = "normalize"`, `{ dryRun? }` |
| **register + deploy** (add-only) | `create` | `action = "deploy"`, deploy payload |
| **register-or-replace + deploy** | `upsert` | `action = "set"`, deploy payload |
| **tear down + deregister** (`compose down`, then remove the registration) | `delete` | `id.kind = "stack"`, `id.id = <name>` |

**Where stacks live.** A stack `dir` must resolve, symlinks included, strictly inside a stacks root: the `stacksRoot` of each registered runtime (disabled ones included), else `/opt/stacks`. `deploy` and `set` refuse any other `dir`; `edit`, `fix`, `restore`, `up` and the lifecycle actions refuse a registered stack whose dir has moved outside. `..` and relative paths are refused, and `file` must be a plain file name. Every write opens the stack dir component by component from its root without following symlinks and then works relative to that descriptor, so a symlink planted at the dir, the compose file, `.env` or a `.bak` is refused rather than written through. A stack backup's `dest` must resolve inside the daemon's backup roots (`ORCA_DOCKER_BACKUP_ROOTS`, else `/mnt/backups`); a restore archive must be inside them or in the stack's own `.orca-backups` sibling dir, where a backup without `dest` puts it. A restore extracts into a private dir beside the stack (entries checked from the archive headers, size and count capped), checks the compose files it holds against the policy, and only then swaps it in.

**Discovered stacks.** A compose project running containers name is listed as a stack without being registered. Its labels are the truth: every file in `com.docker.compose.project.config_files` is passed as `-f`, every file in `com.docker.compose.project.environment_file` as `--env-file`, with `-p <project>` and `--project-directory <working_dir>`; no override is auto-loaded, and an override file next to the compose file that the labels do not list is reported by `audit` as an `ignored_override` finding. Each listed file must be absolute, without `..`, and a regular file inside the stacks roots. Containers that disagree on the labels make the project a conflict, and a missing label or a refused config file makes it unreadable; neither is listed. An env file that fails those checks keeps the project listed, but every compose verb on it refuses. Adopting a discovered project with `stack_allow` keeps its listed files and env files on the registered stack, and deploy, normalize and the policy gate run and check exactly those files. A registered stack without listed files runs its compose file, the override next to it and `compose.orca.yaml` from its own dir, with no `-p`.

**Secrets.** `.env` values are never returned: `view` lists its keys, and every stack verb replaces any `.env` value of four or more characters, as written or JSON-escaped, in its output and errors with `***` (compose echoes interpolated values in its errors). Docker and compose run with only `PATH`, `HOME`, `DOCKER_CONFIG`, `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_TLS_VERIFY` and `DOCKER_CERT_PATH` from the daemon's environment, so a stack cannot interpolate anything else of the daemon's.

**Who may call.** `update`, `upsert` and `delete` on a stack or container refuse a caller orca identified who is not an admin. A call with no caller is left to orca's gate (orca#704, orca#788).

#### Compose policy

`deploy` is a unit create, which reaches the plugin without a caller identity (orca#788), so the plugin cannot require admin on it. On every verb the resolved config (`compose config`, every profile enabled) is checked against an allowlist before a compose file or `.env` is written (`deploy`, `set`, `edit`, `fix`, `restore`) and before compose runs it (`up`, `start`, `restart`, `build`, `pull`). A key the policy does not know is refused. A service that uses any of these needs a grant:

| setting | grant |
| --- | --- |
| `privileged: true` | `privileged` |
| `pid`, `ipc`, `network_mode`: `host` | `pid:host`, `ipc:host`, `network_mode:host` (also for an external network named `host`) |
| `pid`, `ipc`, `network_mode`: `container:`/`service:` | `pid:shared`, `ipc:shared`, `network_mode:shared` |
| `userns_mode: host`, `cgroup: host` | `userns_mode:host`, `cgroup:host` |
| `security_opt` other than `no-new-privileges` | `security_opt` |
| `devices`, `gpus`, device reservations | `devices` |
| `volumes_from` | `volumes_from` |
| `cap_add` beyond Docker's default set and `NET_ADMIN` | `cap_add:<CAP>` |
| a volume the project does not own: external, or named outside `<project>_` | `external_volume:<name>` |
| a network the project does not own: external, named outside `<project>_`, or joined by `network_mode: <name>` | `network:<name>` |
| a `macvlan` or `ipvlan` network | `network_driver:macvlan`, `network_driver:ipvlan` |
| a bind, a `local` volume with `o: bind`, or a secret/config `file:`, of a host path (resolved through symlinks) outside the stack dir, data roots included | `bind:<path>` |

Refused outright: a path with `..` or one that cannot be resolved; a bind that is or contains the stack dir, its parent, a stacks root, a backup root or another registered stack's dir; a bind that is, contains or sits inside the daemon's home, `$DOCKER_CONFIG` or `~/.docker`; a bind inside another stack's dir; a bind of the stack's own compose files, `compose.orca.yaml`, `.env` or their `.bak`; a bind that contains another bind of the stack, or nests with a path another stack holds a bind grant for (equal paths are fine); an `env_file`, build context or Dockerfile outside the stack dir, reached through a symlink, or inside or containing a bind of the stack or another stack's bind grant (so a context of the stack dir itself is refused while anything under it is bound); a build network other than default/bridge/none; a network driver other than bridge, overlay, host, macvlan and ipvlan; a volume driver other than `local`; any grant on a service that builds its image or whose image has no registry digest (built locally or not pulled); a build, or `build.tags`, naming an image a granted service of any stack runs; and an `image:` naming an image a granted service of another stack runs.

A grant is `<service>|<image>|<definition>|<image digest>|<grant>`. The definition is the `sha256:` digest of the service as the user's compose files resolve it, every key included, env file contents read into `environment`, with the project name and the top-level volumes, networks, secrets and configs it uses. The image digest is the registry content digest from the image's `RepoDigests`. Any change to the service (image, command, environment, an env file or a `.env` value it uses, ...) voids its grants until an admin approves again; the policy refusal names the grant for the current definition. When only the image's registry digest changed (a `pull`), the stack's `up` is refused with "image changed upstream; re-approve with docker.stack_allow approveCurrent". An admin changes grants with `stack_allow` and reads them with `stack_grants`; `approveCurrent` grandfathers an existing stack by granting exactly what its files on disk use now. `bind:/` cannot be granted. To deploy a new stack that needs a grant, register it first with `deploy: false` and no `compose_yaml` (with no compose file there is nothing to check), grant, then `set` the compose file. To bring an existing compose project under management, call `stack_allow` with its `name`, `dir` (inside a stacks root), `file` and `approveCurrent`: the plan's `after` adds an `adopt:<dir>/<file>` item; execute registers the stack and its grants in one write, and refuses anything no grant can admit, a symlinked compose, override, `compose.orca.yaml` or `.env` file, and a dir that is, is inside or contains another stack's dir or nests with a bind another stack is granted (`stack.deploy` refuses such a dir too). For a registered stack, a `dir` or `file` that differs from the registered one is refused.

`up`, `build`, `pull`, label_volumes and the `up` in deploy, restore and `update` run compose from the exact config the policy checked, written to a private temp dir, with the stack dir as the project directory, no `.env` reread, env files already read into `environment` (fd-relative, never through a symlink), and each granted service's image by its registry digest, so a compose file, env file or tag changed after the check is never used.

**Known limits.**
- A restore can replace the files under a bind inside the stack dir; the definition digest covers the compose definition, not those files' contents.
- Containers created from the checked config carry compose's `com.docker.compose.project.config_files` label naming the temp config, which is removed after the run.
- An env file value that expands a variable (`$VAR` or `${VAR}`, unquoted or in double quotes) is refused rather than expanded; single-quote it or escape the `$` as `\$` in double quotes. Env files are otherwise read with compose's syntax: `KEY=value` or `KEY: value`, `export `, `#` comments, literal single quotes, and double quotes with `\n`, `\r`, `\t`, `\\`, `\"` and `\$` escapes, either quote spanning lines.

`exec` (a container create) is limited to containers of registered stacks and refused in one that is privileged, uses a host namespace, has `SYS_ADMIN` or mounts the docker socket.

**Ownership labels.** Every `up`, deploy and restore regenerates `compose.orca.yaml` next to the compose file and passes it last (`-f`). Orca's other compose calls on the stack pass only the user's files, so a stale `compose.orca.yaml` never breaks them; coverage regenerates it before reading. The user's compose file is never edited.

The file labels each service, and each network and top-level named volume that does not exist yet, with the orca#772 contract: `orca.managed=true`, `orca.owner=docker`, `orca.stack=<project>`, `orca.service`, `orca.unit=<stack name>`, `orca.mount`.
- **Existing networks and volumes are never relabeled.** Labels on them can't change in place. Compose recreates a network whose declaration changed, which takes the stack down and fails while another project's container (say, a reverse proxy) is attached. A changed volume declaration can make compose offer to recreate the volume, which deletes its data.
- **Reporting:** `up` prints a note for each existing network it left unlabeled, naming any other project's containers attached to it. `coverage` and `label_audit` report unlabeled volumes.
- **Recreation:** the first labeled `up` recreates the stack's containers once; the `label_volumes` plan warns which ones.

`label_volumes` converts each anonymous volume into the named volume `<project>_<service>_<path-slug>`, declared in `compose.orca.yaml`. A generated key that collides with another volume key of the stack, ignoring case, is refused. For each service it:
1. stops the service, if it is running (a stopped service is left stopped);
2. refuses while any running container still mounts the old volume;
3. creates the target volume with labels;
4. copies with GNU tar (`--xattrs --acls --sparse`) in a pinned Debian slim helper with no network, mounting the old volume read-only;
5. compares sha256 digests of a name-sorted POSIX tar of each volume. That covers type, mode, owner, mtime, xattrs, ACLs, link targets, device numbers and content.
6. declares the conversion, checks again for running writers, then runs `up`. For a stopped service it runs `up --no-start`.

The old volume is removed only after verification and a successful `up`, and only when no container references it.
- **A failure before `up`** restores the previous override, removes the new volume, and starts the service again if it was stopped for the copy.
- **A failed `up`** restores the previous override and recreates the service from it.

The conversions live only in `compose.orca.yaml`. A plain `docker compose down && docker compose up` outside orca, without `-f compose.orca.yaml`, ignores them and starts the service on a fresh anonymous volume.

```jsonc
// create (action=deploy) — write a brand-new stack's compose file and bring it up.
// Omit compose_yaml to register an existing on-disk compose file as-is.
{
  "action": "deploy",
  "payload": {
    "name": "myapp",
    "dir": "/srv/stacks/myapp",
    "compose_yaml": "services:\n  web:\n    image: nginx\n    ports: [\"8080:80\"]\n",
    "compose_env": "TZ=UTC\n",
    "deploy": true
  }
}

// detail (view) — returns { name, dir, file, compose_yaml, env_keys, services[] }
{ "id": { "manager": "docker@host", "kind": "stack", "id": "myapp", "name": "myapp" } }

// update (edit) — change the YAML without redeploying
{ "id": { "kind": "stack", "id": "myapp", ... }, "action": "edit",
  "payload": { "compose_yaml": "services:\n  web:\n    image: nginx:1.27\n" } }

// update (deploy the edit) — bring the changed stack up
{ "id": { "kind": "stack", "id": "myapp", ... }, "action": "up" }

// detail (audit) — flags restart `no`/unset/`on-failure[:N]` (proposes unless-stopped),
// bind sources that are missing or outside the managed mounts (proposes the same
// tail under a managed root, e.g. /mnt/willow/media → /mnt/data/media), and data
// in named volumes. Managed roots default to /mnt/data, /mnt/backups,
// /mnt/downloads, /opt/appdata; override per audit call or with
// ORCA_DOCKER_MANAGED_ROOTS (fix uses only the daemon's).
{ "id": { "kind": "stack", "id": "myapp", ... }, "query": { "kind": "audit" } }

// update (fix) — dry run returns the changes + diff; the applying call writes only the
// confirmed finding ids that still apply. Does not deploy: run action=up after.
{ "id": { "kind": "stack", "id": "myapp", ... }, "action": "fix", "payload": { "dryRun": true } }
{ "id": { "kind": "stack", "id": "myapp", ... }, "action": "fix",
  "payload": { "items": ["restart:app", "bind:app:/mnt/willow/media->/mnt/data/media"] } }

// detail (coverage) — named volumes from compose + engine, each `covered_by`
// export | dump, with a warning per uncovered volume.
{ "id": { "kind": "stack", "id": "immich", ... }, "query": { "kind": "coverage" } }

// update (volume_policy) — `export` tars the volume through a helper container
// (alpine:3, volume mounted read-only); `dump` runs an app-native command in a
// service and keeps its stdout. Either lands in the stack backup under
// .orca-volumes/. Omit `strategy` to clear. Restore unpacks them into
// <stack dir>/.orca-volumes/; importing them back into the volume is manual.
{ "id": { "kind": "stack", "id": "immich", ... }, "action": "volume_policy",
  "payload": { "volume": "pgdata", "strategy": "dump", "service": "database",
               "command": "pg_dumpall -U postgres" } }
```

Every mutating unit verb (create, update, upsert, delete) applies unless
the payload sets `"dryRun": true`, which returns `{ "dryRun": true,
"plan": … }` and changes nothing. `backup` is never a dry run (it only adds an archive), and core's
pre-mutation guard may send it without a caller, with no or an empty
payload, until it forwards one (orca#704); any other backup, and any
caller, must be admin. `restore` needs an admin
caller. `fix`, `volume_policy` and `label_volumes`
plan themselves; the applying call takes the dry run's `items`. Update, upsert
and delete require an admin caller and refuse a request that carries none.
Create cannot check the caller itself (orca's `CreateArgs` carries none,
orca#788), so it relies on the surface's admin gate.

`delete` only plans: its args carry no payload. Apply it with
`update` action `remove`, which runs `compose down`
and then deregisters the stack; a failed teardown is reported in its message
and the stack is deregistered anyway.

---

## Without orca (standalone)

The plugin ships the scripts orca runs. Use them directly on any target.

### 1. Install a container runtime

```sh
./scripts/install.sh [docker|colima|podman]
# default: colima on macOS, docker on Linux
```

The script detects the OS + package manager and installs the runtime the right way. It is **idempotent** — a running runtime is left untouched. Per-target behavior:

| target | `docker` | `colima` | `podman` |
| --- | --- | --- | --- |
| **macOS** | colima + `brew install docker` | `brew install colima docker` | `brew install podman` + `podman machine` |
| **Alpine** (apk/OpenRC) | `apk add docker docker-cli-compose` + `rc-update` | via Homebrew | `apk add podman` |
| **Debian / Ubuntu** | official `get.docker.com` (docker-ce) + systemd | via Homebrew | `apt-get install podman` |
| **CachyOS / Arch** (pacman) | `pacman -S docker docker-compose` + systemd | via Homebrew | `pacman -S podman` |
| **Fedora / RHEL** (dnf) | official `get.docker.com` (docker-ce) | via Homebrew | `dnf install podman` |
| **Atomic / immutable** (Bazzite, Silverblue, Kinoite — `rpm-ostree`) | `rpm-ostree install docker` **(reboot required)**; podman is preferred here | n/a | preinstalled; else `rpm-ostree install podman` |

> **Homebrew bootstrap:** the script installs Homebrew itself when a path needs it (macOS, or Linuxbrew for colima).
>
> **Atomic hosts:** `/usr` is read-only, so packages are *layered* with `rpm-ostree` and only take effect **after a reboot**. Podman ships preinstalled and is the recommended runtime; on Bazzite you can also run `ujust install-docker`.

Manual equivalents, if you prefer not to run the script:

```sh
# Debian/Ubuntu/Fedora — official Docker Engine
curl -fsSL https://get.docker.com | sh && sudo systemctl enable --now docker

# Alpine
sudo apk add docker docker-cli-compose && sudo rc-update add docker default && sudo service docker start

# Arch / CachyOS
sudo pacman -S --needed docker docker-compose && sudo systemctl enable --now docker

# macOS (no native daemon — colima provides dockerd)
brew install colima docker && colima start

# Podman anywhere
sudo apk add podman   # or apt-get/pacman/dnf install podman ; macOS: brew install podman && podman machine init && podman machine start
```

### 2. Deploy a stack (Compose)

Point Compose at a project directory and bring it up:

```sh
cd /srv/stacks/myapp     # contains docker-compose.yml
docker compose up -d
docker compose ps
```

Minimal `docker-compose.yml`:

```yaml
services:
  whoami:
    image: traefik/whoami
    ports:
      - "8080:80"
    restart: unless-stopped
```

Lifecycle actions are the stack unit's `update` actions: `up`, `down`, `restart`, `start`, `stop`, `build`, `pull`.

### 3. Update the runtime

```sh
./scripts/update.sh [docker|colima|podman]
```

Upgrades the runtime via the host package manager (or `rpm-ostree upgrade` on atomic hosts, `brew upgrade` on macOS) and restarts the daemon.

### 4. Back up / restore engine state

```sh
# archive the colima/lima profile (or a supplied state dir) to a timestamped,
# owner-only, config-only tarball: no VM/disk images (so no container images or
# volumes) and no lima VM ssh keypair; the VM disk is recreated on next start
./scripts/backup.sh /mnt/backups/docker     # prints the archive path
# restore it (pair with install.sh to rebuild a host); never restores owners or setuid bits.
# Refuses archives over 4 GiB uncompressed or 100k entries and links leaving the state dir;
# extracts beside it, keeps what the archive lacks (VM disks), then swaps by rename
./scripts/restore.sh /mnt/backups/docker/docker-engine-state-YYYYmmdd-HHMMSS.tar.gz
```

> **What's backed up:** the *engine's* state (the colima/lima VM profile + config), so a reprovisioned host can be rebuilt. **Container data** lives in named volumes / bind mounts and is backed up per-stack (e.g. `docker run --rm -v <vol>:/data -v $PWD:/out alpine tar czf /out/<vol>.tgz -C /data .`).

### Verify

```sh
docker info      # daemon reachable
docker ps        # running containers
podman info      # if using podman
```

---

## Layout

- `src/` — the plugin (pure Rust): the containers/compose/engine adapters and the seams they implement.
- `scripts/` — the install / update helpers, plus standalone backup / restore equivalents of the in-process `docker-engine` backup kind.
- `assets/` — plugin icon.

### Building locally

The toolkit dependency tracks orca's git `main`. orca's crates name their sibling crates with `registry = "gitea"`, so cargo needs that registry's index: CI sets `CARGO_REGISTRIES_GITEA_INDEX`; locally, define it once in the user-level `~/.cargo/config.toml`:

```toml
[registries.gitea]
index = "sparse+https://gitea.scottkey.me/api/packages/argyle-labs/cargo/"
```

A `[patch]` onto a local orca checkout goes in this repo's `.cargo/config.toml`, which is git-ignored.
