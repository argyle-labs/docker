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

- **With orca** — orca fully manages it: call the `docker.*` tools and orca runs the right thing on the host.
- **Without orca (standalone)** — run the shipped `scripts/*.sh` directly. Install and update run the *same* scripts orca invokes; backup and restore are done in-process by orca (with entry checks the scripts cannot do), and the scripts produce and read the same archive format.

---

## With orca (orca manages everything)

Once orca is on the host you never touch the scripts — drive the tools. Payloads are typed; examples live in [`examples/`](examples/).

| tool | what it does | key args |
| --- | --- | --- |
| `docker.install` | provision + start a runtime (the embedded `scripts/install.sh`; no other script can be run). Admin, dry run included; `dryRun` returns the plan | `runtime`: `docker`\|`colima`\|`podman`; `dryRun` |
| `docker.engine_update` | upgrade the runtime (the embedded `scripts/update.sh`). Admin, dry run included; `dryRun` returns the plan | `runtime`; `dryRun` |
| `docker.engine_resources` | every volume and network name on this engine (sorted; built-in networks included), so dockge's ownership labeller can leave pre-existing ones unlabeled. Read-only; admin | none |
| `docker.host_probe` | health check: can this engine enforce container limits? Reads cgroup v2 delegation (inside an LXC, controllers missing from the root `cgroup.subtree_control` while processes sit in the root cgroup) and `docker info`'s swap-limit warning; `healthy` plus `problems`. Unless `dryRun`, also pulls `debian:stable-slim` if absent and creates and runs a throwaway container with `--memory=64m --memory-swap=96m --cpus=1` and checks `memory.max` reads back (120 s limit, image pull included). Admin | `dryRun` |
| `docker.host_prepare` | inside an LXC on cgroup v2 with OpenRC whose controllers are not delegated: install and start the `cgroup-delegate` boot service (embedded `scripts/cgroup-delegate.openrc`; runs after `cgroups` and before docker, moves every process in the root cgroup — init, gettys — into `/init.scope`, then delegates every controller) and set `DOCKER_ULIMIT="-n N"` in `/etc/conf.d/docker`, N = min(524288, the CT hard open-files limit). Never restarts dockerd; the ulimit applies on its next start. systemd hosts get a note, not a change. Verify with `docker.host_probe`. Admin, dry run included; `dryRun` returns the plan | `dryRun` |
| `docker.mount_check` | running containers whose bind source is on a network share (cifs/smb3/nfs/nfs4/ceph/glusterfs/sshfs/rclone) on the host, compared with what each container actually sees there (`/proc/<pid>/mountinfo`: device `major:minor` and path within it, against dockerd's mount table via `/var/run/docker.pid` when that pid is `dockerd` in this daemon's pid namespace, else this daemon's). `stale`: the container captured the empty local mountpoint because it started before the share was mounted. An unreadable host mount table is an error. Containers are only read when the host table is dockerd's own (same pid namespace); otherwise, or when a running container's table cannot be read, it is listed in `unreadable`. Containers that exited or were removed mid-scan are skipped; one whose inspect fails for any other reason is listed in `unreadable`. Containers whose mount table cannot be read (docker in a VM) are listed in `unreadable`. Restarts the confirmed containers that are still stale (a finding whose container pid changed during the scan is dropped); a failed restart is listed in `failed` and the rest still run. Run after boot as a backstop. Admin, dry run included; `dryRun` returns the plan | `items` (`container:*`) from the dry run |
| `docker.manageability_audit` | the container manageability contract: every running container must declare a healthcheck (its own or its image's; `NONE` counts as missing), carry `orca.stack` or compose project provenance, and pin its timezone (`TZ` or an `/etc/localtime` bind). With `execProbe`, also runs a no-op (`sh -c :`, else `true`) inside each container through the Engine API exec endpoints to prove orca can enter it (gap `exec`; 10 s per probe). Lists containers with `gaps` (`healthcheck`, `provenance`, `tz`, `exec`). Changes nothing; `execProbe` only starts a short-lived process in each container. Admin | optional `execProbe` |
| `docker.mount_gate` | order dockerd after the network shares containers (running or stopped) bind from, so none starts on an empty mountpoint after a reboot. systemd: writes `/etc/systemd/system/docker.service.d/orca-mounts.conf` (`Wants=`/`After=remote-fs.target`, `After=` each share's mount unit, `WantsMountsFor=` each share) and runs `/bin/systemctl daemon-reload` (also when the drop-in is unchanged but `NeedDaemonReload` is `yes`, so a reload that failed is retried), and removes that drop-in once no share needs it; OpenRC: adds `netmount` to `rc_use` and `rc_after` in `/etc/conf.d/docker`, edited in place and recorded in a marker comment; once no share needs it, only the `netmount` the gate added is removed, never one the operator put there. A container removed mid-scan is skipped; one whose inspect fails for any other reason fails the run, since its binds could need the ordering. A mount point holding a control character is left out and listed in `rejected`, so it cannot inject a drop-in line; trailing `# comments` in conf.d lines are kept. Soft ordering: a share that fails to mount never keeps dockerd down (`failureMode` says so; `docker.mount_check` is the backstop). Never restarts dockerd; the order applies from the next boot. `advice` lists network binds on private propagation that should gain `:rslave` (compose files are not edited). Admin, dry run included; `dryRun` returns the plan | `dryRun` |
| `docker.daemon_config` | read `/etc/docker/daemon.json`, parsed; on Unraid also the `--registry-mirror`/`--insecure-registry` flags persisted in `/boot/config/docker.cfg`, folded into `effective`. Unsupported on macOS (colima: `colima start --edit`). Admin | — |
| `docker.daemon_config_update` | deep-merge `registry_mirrors` / `insecure_registries` into `daemon.json`, keeping every other key (e.g. nvidia `runtimes`). Mirrors must be http(s) URLs without credentials; an http mirror's host:port must be in `insecure_registries`. Each changed file is backed up to `<file>.bak-<unix secs>`, the new `daemon.json` is checked with `dockerd --validate` when dockerd is present, then written atomically. Unraid: the two keys persist as `DOCKER_OPTS` flags in `/boot/config/docker.cfg` (rc.docker passes them to dockerd) and are removed from `daemon.json`, since dockerd refuses a directive set both ways; refused when rc.docker does not pass `DOCKER_OPTS` or `docker.cfg` is missing. dockerd is restarted (systemctl / rc-service / rc.docker) only with `restart`, which stops every container; the result lists the running ones. Unsupported on macOS. Admin, dry run included; `dryRun` returns the diff | `registry_mirrors`, `insecure_registries`, `restart`, `dryRun` |
| `docker.stack_manifest` | what moving a compose stack to another docker host must carry: each container's image (`Config.Image`, one entry per replica) pinned by the digest this host runs (`repo@sha256:…`), so the target never pulls a newer `:latest`; images without a registry digest (built locally) are reported in `problem`, and `complete` is false. Read-only; admin | `stack` (compose project) |
| `docker.stack_volumes_export` | source half of a stack's volume move: each data volume to a gzip tar (read through the Engine API) plus a `manifest.json` of labels, driver options and archive sha256s, in a fresh dir under `destination` (inside the backup roots). Anonymous volumes and cache-only volumes (redis, valkey, memcached, keydb, dragonfly) are skipped and listed with the reason; non-local or option-backed volumes are recreated, not copied. `dryRun` returns the plan; admin, dry run included | `stack`, `destination`, `include`, `dryRun` |
| `docker.stack_volumes_import` | target half of a stack's volume move: checks the manifest's sha256 and every archive's sum and entries before creating anything, then creates each volume with the source's labels and driver options and restores its data through the Engine API; an existing volume holding data is refused unless `force`. `dryRun` returns the plan; admin, dry run included | `manifest`, `manifestSha256`, `force`, `dryRun` |
| `docker.stack_wait_healthy` | last step of a stack move: polls every container of the compose project (every 2 s) until all are running and healthy (or declare no healthcheck) or are one-shots that exited 0 and will not be restarted, or `timeoutSecs` (default and maximum 25, under orca's plugin call timeout; the container reads count against it) passes; call again while `ready` is false to wait longer. Returns `ready`, `waitedMs` and each container's `readiness` (`ready`, `starting`, `unhealthy`, `done`, `stopped`). Read-only; admin | `stack`, `timeoutSecs` |
| `docker.stack_move_export` | source half of a stack move: pins every image by digest (refused when one cannot be), stops the stack unless `keepRunning`, exports its named volumes with sha256s, and writes `move.json` (container specs on the pinned images, networks, the volume manifest's sha256) beside them; a stop or export failure restarts what was stopped. Returns `bundle` and `bundleSha256`. `dryRun` returns the plan; admin, dry run included | `stack`, `destination`, `keepRunning`, `dryRun` |
| `docker.stack_move_import` | target half of a stack move: checks `move.json`'s sha256, restores the volumes (every archive sum-checked first), pulls each image by its pinned digest, creates the networks and recreates the containers on the pinned images, then waits until healthy; an unhealthy stack has its containers removed (`rolledBack`). Refused when a container already exists here or would reach onto the host (privileged, `cap_add`, devices, host namespaces, host bind mounts). `dryRun` returns the plan; admin, dry run included | `bundle`, `bundleSha256`, `timeoutSecs`, `dryRun` |
| `docker.stack_move_finish` | source host after a stack move: `stop` the stack or `remove` its containers (volumes stay) once the target is healthy, or `restart` it as the rollback. `dryRun` returns the plan; admin, dry run included | `stack`, `action`, `dryRun` |
| `docker.list` | registered docker runtimes | optional `limit`, `cursor` |
| `docker.detail` | one registered docker runtime | `name` |
| `docker.create` | register a docker runtime, with the `stacks_root` its managed stacks must live under (absolute; default `/opt/stacks`). `discoveryRoots` adds roots where compose projects found from container labels are listed, adopted and managed (new deploys and relocate targets stay in `stacks_root`); each must be an existing directory, reached through no symlink, strictly inside an allowed parent (`/opt`, `/srv`, `/mnt`, `/home`, `/data`, `/media`; `plugin_toolkit::host_paths`). Stored roots are re-checked on every read and one that no longer passes is ignored with a warning. Admin, dry run included; `dryRun` returns the plan | `name`, one of `socketPath`\|`host`\|`url`, optional `stacksRoot`, `route`; `dryRun` |
| `docker.update` | patch a registered docker runtime; `discoveryRoots` replaces the list, checked as in `docker.create`. Admin, dry run included; `dryRun` returns the plan | `name`, any of `socketPath`, `host`, `url`, `stacksRoot`, `discoveryRoots`, `route`, `enabled`; `dryRun` |
| `docker.delete` | remove a registered docker runtime. Admin, dry run included; `dryRun` returns the plan | `name`; `dryRun` |
| `docker.stack_allow` | change a managed stack's compose policy grants (see [Compose policy](#compose-policy)): `mode` `add` (default), `remove` or `replace` applies `allow` to the current set; `approve_current` adds a grant for everything the stack's files on disk use now, computed on the host that runs the call, and on an unregistered `name` adopts the compose project at `dir` (registers it with those grants; never starts or changes containers). `allow` is required unless `approve_current`; leaving a stack with no grants needs `revoke_all`. The result shows `before`, `after`, `added` and `removed`. Admin, dry run included; applies unless `dryRun` | `name`, `dir` and `file` (to adopt; for a registered stack, must equal its own), `allow` (repeatable, `<service>\|<image>\|<definition>\|<image digest>\|<grant>`), `mode`, `revoke_all`, `approve_current`; `dryRun`; optional `items` (a dry run's `after`, refused if the result differs) |
| `docker.stack_grants` | a managed stack's compose policy grants. Read-only; admin | `name` |
| `docker.stack_adopt` | register every compose project discovered on this host as a managed stack, each through `docker.stack_allow` with `approve_current` (same policy checks; whatever it runs now is recorded as granted), dockge stacks included. Never starts or changes containers or files: no normalize rewrite (that stays the stack `normalize` action). Projects that fail discovery or the policy checks are listed under `refused` with the reason. Also re-resolves the stored compose project name of every registered stack (`backfill`: `changed` and per-stack `errors`; planned only on a dry run). Stack verbs never adopt; a discovered project must be adopted here first. Admin, dry run included; applies unless `dryRun` | `dryRun` |
| `docker.image_status` | whether a newer image is published for every container on the host. `stacks`: each registered stack and each compose project discovered from container labels, with `source` (`registered`, `discovered`, `conflict`, `unreadable` or `unmatched`) and the reason in `error`; services are still reported from container labels and image digests when the compose dir cannot be read. `standalone`: containers outside any compose project, by name. Per service the local and registry digests, `basis` (`index` or `platform`) and `updateAvailable` (`null` when either side is unknown, never "up to date"). Private registries use the secret `registry.<host>.auth`. Each unpinned tag is a registry lookup (Docker Hub rate limits). Read-only | optional `stack`, `skipStandalone` |
| `docker.backup` | archive engine state to a mode-0600 `.tar.gz` (written under a temporary name, then renamed). Config only: VM and disk images (`_lima/_disks/`, which is colima's data disk holding container images and volumes; `_lima/<instance>/{basedisk,diffdisk,disk}`; any `*.iso`/`*.img`/`*.qcow2`/`*.raw`), lima's VM ssh keypair (`_lima/_config/user{,.pub}`, regenerated on start), sockets and links pointing outside the state dir are left out and listed in `excluded`. `destination` must be absolute and resolve, symlinks included, inside one of the daemon's backup roots (`ORCA_DOCKER_BACKUP_ROOTS`, comma-separated, else `/mnt/backups`; set it on macOS); `state_path` inside `$HOME/.colima` (the default). Admin, dry run included; `dryRun` validates the paths and returns the resolved ones | `destination`, optional `state_path`; `dryRun` |
| `docker.restore` | restore engine state from a `docker.backup` archive, in-process: the archive is opened once and every entry is checked from that same file before it is extracted. `archive` must be absolute and inside a backup root; `state_path` must resolve inside `$HOME/.colima` (the default). Refused: absolute or `..` entries, links whose target is absolute or contains `..`, anything but files, directories and links, and a state dir already holding a symlink that leads outside it. Ownership is never restored and modes are masked to owner-only (no setuid/setgid). Archives over 4 GiB uncompressed or 100k entries are refused. The archive is extracted into a sibling temp dir, entries the archive lacks (the VM disks) are moved across, and the dirs are swapped by rename, so a failed restore leaves the state dir as it was. Restores config only: the VM disk is recreated on the next `colima start`, and container images and volumes are not in this backup (back up volumes through the stack backup). Admin, dry run included; `dryRun` validates everything and returns the resolved target | `archive`, optional `state_path`; `dryRun` |
| `docker.prune` | remove dangling images (untagged, including digest-only pulls), dangling anonymous volumes and compose networks no container (running or stopped) uses; never a network a managed stack declares `external`. Opt-in, host-wide (refused with `stack`): `unusedImages` adds tagged images no container (running or stopped) uses, directly or through a parent or child image, last pulled or tagged (`Metadata.LastTagTime`) at least `minPullAgeDays` (default 1) and, if set, `olderThanDays` ago, evicting the oldest-created until the unused images left total at most `keepBytes`; `buildCache` prunes the build cache down to `buildCacheKeepBytes`, which is required (0 empties it) and needs engine API 1.48; `orphanVolumes` adds named volumes no container mounts that carry no `com.docker.*` or `orca.stack` label and were created at least `orphanVolumeMinAgeDays` (default 7) ago. Image bytes count only layers no other image shares (`Size − SharedSize`); the plan says "at least" for images and "at most" for the build cache. Protected: every image and volume the configs of the registered stacks, the compose projects running containers name, and the compose projects directly under the stacks roots declare (every profile, external and `name:` volumes, built `<project>-<service>` images), plus the image of every swarm service. Withheld, with the project, path and cause named in the plan: a config that cannot be read, a label conflict, an unreadable listed file, or an unset variable in an image, volume or network name withholds orphan volumes, unused images and digest-pinned dangling images (an unreadable registered or root-scanned stack withholds networks too); a stopped project whose dir is gone is only reported, and other unset variables are only listed. An image is removed by one DELETE of its id without force; one tagged several times is untagged tag by tag, each after re-checking that no container uses it, and is skipped when an image is built on it or the engine uses the containerd image store. A volume's plan key carries its creation time and the build cache's its reclaimable size, so a recreated volume or changed cache is not removed. Admin, dry run included; `dryRun` returns the plan | optional `stack` or `unusedImages`/`olderThanDays`/`minPullAgeDays`/`keepBytes`/`buildCache`/`buildCacheKeepBytes`/`orphanVolumes`/`orphanVolumeMinAgeDays`; `execute` + `items` from the dry run |
| `docker.buildkit_guard` | keeps BuildKit from filling the Docker data root. Reports the data root's disk use (`warnPct`, default 80, below `critPct`, default 90); disk pressure only reports and never changes cleanup. Anonymous builders are those named by the `builder-<uuid>` convention (`buildx_buildkit_builder-<uuid>N`, what setup-buildx-action and an unnamed `buildx create` produce); one is leaked when its BuildKit state (`/var/lib/buildkit`, newest mtime) has not changed for `idleHours` (default 6, 1 to 8760) and it runs no process but its init, entrypoint and `buildkitd`. Named builders are reported when their state (`du` inside the builder) exceeds `cacheCapGb` (default 20). When the host's `system.remediation` policy is `auto_fix` or `auto_fix_notify` and `dryRun` is not set: each leaked builder is re-checked with a fresh clock and stopped only if the stop still fits the time left, then removed, with its `<container>_state` volume when no other container mounts it; each running named builder over the cap gets `buildctl prune --keep-storage` inside it unless a prune is already running there. Paused builders, anonymous or named, are reported and never unpaused or removed. A builder image without `timeout` or `find` is reported, since its activity cannot be read and it is never cleaned. The policy read, scan and cleanup share one 25 s deadline; an action starts only when its worst case fits, and the rest waits for the next run. Every action is a finding. Never touches other containers, images, other volumes or a named builder's existence. The `docker` diagnostics provider reports the same checks; cleanup runs only through this tool. Schedule it per host with a `schedule` config row. Admin | `dryRun`, `warnPct`, `critPct`, `idleHours`, `cacheCapGb` |
| `docker.label_audit` | every container, volume and network without `orca.managed`, grouped by inferred owner (`orca.stack` or the compose project label, else the container that mounts or attaches it). Read-only; admin | none |
| `docker.container_inspect` | one container's runtime config: image, `imageId` and `repoDigests` (sorted; when the image lookup fails they are empty and `repoDigestsError` says why), command, entrypoint, env names, networks, ports, mounts, restart policy, devices, GPU requests, capabilities, `privileged`, `readOnlyRootfs`, `pidMode`/`ipcMode`/`utsMode`, security options, resource limits, logging, labels, user, working dir, healthcheck. Every caller gets env names only (each value is `***`; `redacted` marks a secret-looking one) and `***` for every mount source and for the `com.docker.compose.project.working_dir`, `config_files` and `environment_file` labels. Bind mounts of container-runtime sockets and sensitive host paths (`/etc`, `/root`, `/proc`, `/run`, …) are listed in `sensitiveBinds` with their `class` (`runtimeSocket` or `sensitivePath`) and `readOnly`. Callable by plugins through `tool.call`; core then scrubs secret-named fields and credential URIs from the result. Secret detection is orca's shared rule (`plugin_toolkit::scrub`). Read-only | `container` |
| `docker.container_inspect_raw` | the same inspection with real env values and mount sources. Not callable through `tool.call` *(role: admin)* | `container` |
| `docker.container_compose` | the container rendered as a Compose service: secret-looking env values, args, labels and log options become `${NAME}` references, and bind-mount sources become `${SECRET_SOURCE_…}` unless an admin calls. Read-only | `container` |

> Individual **containers** and managed **Compose stacks** are not `docker.*` tools — they are surfaced on orca's generic five-verb **unit** surface (`docker.__unit.*`). The `docker.*` tools above manage the runtime and its registered engines. Discovered compose projects are listed beside registered stacks, except a project a registered stack runs as (its stored compose project name), which is never listed twice. See **[Managing Compose stacks](#managing-compose-stacks-orca-as-config-manager)** below.

```jsonc
// docker.install — provision colima (default), Docker Engine, or podman.
// With dryRun it returns the plan; install, engine_update, backup and restore need an admin caller, dry run included.
{ "runtime": "docker" }

// docker.create — register a docker runtime (needs socketPath | host | url)
{ "name": "remote-host", "host": "tcp://10.0.0.5:2375", "stacksRoot": "/srv/stacks" }

// docker.update — move where this host's managed stacks may live
{ "name": "remote-host", "stacksRoot": "/opt/stacks" }

// docker.stack_allow — approve what an existing stack already runs; the dry run
// shows the diff, the applying call computes the grants itself
{ "name": "homeassistant", "approve_current": true, "dryRun": true }
{ "name": "homeassistant", "approve_current": true }

// docker.stack_allow — revoke one grant without resending the rest
{ "name": "homeassistant", "mode": "remove",
  "allow": ["homeassistant|ghcr.io/home-assistant/home-assistant:stable|sha256:3f1c…|sha256:9a0e…|bind:/run/dbus"] }

// docker.stack_allow — adopt an unregistered compose project with its grants
{ "name": "frigate", "dir": "/opt/stacks/frigate", "file": "compose.yaml", "approve_current": true, "dryRun": true }

// docker.backup / docker.restore
{ "destination": "/mnt/backups/docker" }
{ "archive": "/mnt/backups/docker/docker-engine-state-20260702-120000.tar.gz" }

// docker.prune — dry run lists candidates; the applying call removes only confirmed ones still orphaned
{ "stack": "media", "dryRun": true }
{ "items": ["volume:3f2a…", "network:9b1c…"] }
```

The lifecycle tools are `local_only` — they act on the host orca is running on.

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
| **normalize**: every service gets `container_name` (the service name; a single-service stack takes the stack name) unless set, and on Unraid `net.unraid.docker.icon` (from `argyle-labs/<app>/assets/icon-256.png` when it exists) and `net.unraid.docker.webui` (first published port) unless set. This action alone also repairs the `docker.manageability_audit` contract (deploy, set and adopt never do): a service with no timezone (`TZ` or an `/etc/localtime` bind) gets `TZ` set to the host's (`/etc/timezone`, else the `/etc/localtime` link), and a service with no `healthcheck` key whose image declares none gets one when the image is known (`postgres`, `pgvecto-rs`: `pg_isready`; `redis`, `valkey`: `<cli> ping`; `ollama`: `ollama list`). Items it cannot fill in (unknown host timezone, an image with no known check) are listed in `unrepaired` and do not block the rewrite. Provenance is repaired by `docker.stack_adopt_container`, and a stack outside the stacks root by `docker.stack_relocate`. The compose file is rewritten, the grants bound to the old definitions move to the new ones, and the stack is recreated. A name used by a container outside the stack is refused. Replicated services (`scale` or `deploy.replicas` above 1, or not a plain number) get no name, and with no engine connection no name is added. Services the compose file's own text does not hold as a block (from `include`, an override, an anchor alias) or with flow-style labels are skipped and reported. `deploy`, `set` and adopting through `docker.stack_allow` apply the name and label rewrite only, with no `TZ` or `healthcheck` injection, and report it in `normalized` (including the dry run); anything they cannot apply is a `warning:` entry and the deploy goes on. `set`/`deploy` take `normalize: false` to skip it. Adopt does not recreate. Only the `normalize` action refuses on a warning. Icon lookups go through orca's HTTP capability, with retries, and are cached per app for the plugin's lifetime | `update` | `action = "normalize"`, `{ dryRun? }` |
| **register + deploy** (add-only) | `create` | `action = "deploy"`, deploy payload |
| **register-or-replace + deploy** | `upsert` | `action = "set"`, deploy payload |
| **tear down + deregister** (`compose down`, then remove the registration) | `delete` | `id.kind = "stack"`, `id.id = <name>` |

**Where stacks live.** A stack `dir` must resolve, symlinks included, strictly inside a stacks root: the `stacksRoot` of each registered runtime (disabled ones included), else `/opt/stacks`. `deploy` and `set` refuse any other `dir`; `edit`, `fix`, `restore`, `up` and the lifecycle actions refuse a registered stack whose dir has moved outside. `..` and relative paths are refused, and `file` must be a plain file name. Every write opens the stack dir component by component from its root without following symlinks and then works relative to that descriptor, so a symlink planted at the dir, the compose file, `.env` or a `.bak` is refused rather than written through. A stack backup's `dest` must resolve inside the daemon's backup roots (`ORCA_DOCKER_BACKUP_ROOTS`, else `/mnt/backups`); a restore archive must be inside them or in the stack's own `.orca-backups` sibling dir, where a backup without `dest` puts it. A restore extracts into a private dir beside the stack (entries checked from the archive headers, size and count capped), checks the compose files it holds against the policy, and only then swaps it in.

**Discovered stacks.** A compose project running containers name is listed as a stack without being registered. Its labels are the truth: every file in `com.docker.compose.project.config_files` is passed as `-f`, every file in `com.docker.compose.project.environment_file` as `--env-file`, with `-p <project>` and `--project-directory <working_dir>`; no override is auto-loaded, and an override file next to the compose file that the labels do not list is reported by `audit` as an `ignored_override` finding. Each listed file must be absolute, without `..`, and a regular file inside the stacks roots. Containers that disagree on the labels make the project a conflict, and a missing label or a refused config file makes it unreadable; neither is listed. An env file that fails those checks keeps the project listed, but every compose verb on it refuses. Adopting a discovered project with `docker.stack_allow` keeps its listed files and env files on the registered stack, and deploy, normalize and the policy gate run and check exactly those files. A registered stack without listed files runs its compose file, the override next to it and `compose.orca.yaml` from its own dir, with no `-p`.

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

A grant is `<service>|<image>|<definition>|<image digest>|<grant>`. The definition is the `sha256:` digest of the service as the user's compose files resolve it, every key included, env file contents read into `environment`, with the project name and the top-level volumes, networks, secrets and configs it uses. The image digest is the registry content digest from the image's `RepoDigests`. Any change to the service (image, command, environment, an env file or a `.env` value it uses, ...) voids its grants until an admin approves again; the policy refusal names the grant for the current definition. When only the image's registry digest changed (a `pull`), the stack's `up` is refused with "image changed upstream; re-approve with docker.stack_allow approve_current". An admin changes grants with `docker.stack_allow` and reads them with `docker.stack_grants`; `approve_current` grandfathers an existing stack by granting exactly what its files on disk use now. `bind:/` cannot be granted. To deploy a new stack that needs a grant, register it first with `deploy: false` and no `compose_yaml` (with no compose file there is nothing to check), grant, then `set` the compose file. To bring an existing compose project under management, call `docker.stack_allow` with its `name`, `dir` (inside a stacks root), `file` and `approve_current`: the plan's `after` adds an `adopt:<dir>/<file>` item; execute registers the stack and its grants in one write, and refuses anything no grant can admit, a symlinked compose, override, `compose.orca.yaml` or `.env` file, and a dir that is, is inside or contains another stack's dir or nests with a bind another stack is granted (`stack.deploy` refuses such a dir too). For a registered stack, a `dir` or `file` that differs from the registered one is refused.

`up`, `build`, `pull`, label_volumes and the `up` in deploy, restore and `update` run compose from the exact config the policy checked, written to a private temp dir, with the stack dir as the project directory, no `.env` reread, env files already read into `environment` (fd-relative, never through a symlink), and each granted service's image by its registry digest, so a compose file, env file or tag changed after the check is never used.

**Known limits.**
- A restore can replace the files under a bind inside the stack dir; the definition digest covers the compose definition, not those files' contents.
- Containers created from the checked config carry compose's `com.docker.compose.project.config_files` label naming the temp config, which is removed after the run.
- An env file value that expands a variable (`$VAR` or `${VAR}`, unquoted or in double quotes) is refused rather than expanded; single-quote it or escape the `$` as `\$` in double quotes. Env files are otherwise read with compose's syntax: `KEY=value` or `KEY: value`, `export `, `#` comments, literal single quotes, and double quotes with `\n`, `\r`, `\t`, `\\`, `\"` and `\$` escapes, either quote spanning lines.

`exec` (a container create) is limited to containers of registered stacks and refused in one that is privileged, uses a host namespace, has `SYS_ADMIN` or mounts the docker socket.

**Ownership labels.** Every `up`, deploy and restore regenerates `compose.orca.yaml` next to the compose file and passes it last (`-f`). Orca's other compose calls on the stack pass only the user's files, so a stale `compose.orca.yaml` never breaks them; coverage regenerates it before reading. The user's compose file is never edited.

The file labels each service, and each network and top-level named volume that does not exist yet, with the orca#772 contract: `orca.managed=true`, `orca.owner=docker`, `orca.stack=<project>`, `orca.service`, `orca.unit=<stack name>`, `orca.mount`.
- **Existing networks and volumes are never relabeled.** Labels on them can't change in place. Compose recreates a network whose declaration changed, which takes the stack down and fails while another project's container (say, a reverse proxy) is attached. A changed volume declaration can make compose offer to recreate the volume, which deletes its data.
- **Reporting:** `up` prints a note for each existing network it left unlabeled, naming any other project's containers attached to it. `coverage` and `docker.label_audit` report unlabeled volumes.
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

- `src/` — the plugin (pure Rust): the containers/compose/engine adapters, the five-verb `docker.*` surface, and the `docker.{install,engine_update,backup,restore}` lifecycle tools.
- `scripts/` — the install / update helpers orca drives, plus standalone backup / restore equivalents of the in-process `docker.backup` / `docker.restore`.
- `examples/` — sample tool payloads.
- `assets/` — plugin icon.

### Building locally

The toolkit dependency tracks orca's git `main`. orca's crates name their sibling crates with `registry = "gitea"`, so cargo needs that registry's index: CI sets `CARGO_REGISTRIES_GITEA_INDEX`; locally, define it once in the user-level `~/.cargo/config.toml`:

```toml
[registries.gitea]
index = "sparse+https://gitea.scottkey.me/api/packages/argyle-labs/cargo/"
```

A `[patch]` onto a local orca checkout goes in this repo's `.cargo/config.toml`, which is git-ignored.
