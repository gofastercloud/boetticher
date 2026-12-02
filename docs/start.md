---
layout: default
title: Start here
section: start
description: The Controller and Host lifecycle.
---

# Start here

Boetticher has two core targets:

- the Controller, which runs Boetticher, owns its administrative identity, and
  manages attached Controller hardware; and
- one Proxmox Host, whose OS baseline, storage, and virtual network are Host
  configuration.

There is no separate base or foundation object.

## First Host journey

Run these commands on the Controller after installing the Controller payload
(see [Install from a local payload](controller.html#install-from-a-local-payload)):

```sh
sudo boetticher controller bootstrap --operator pi --confirm-key-login
sudo boetticher controller status

sudo boetticher host create-identity
sudo boetticher host show-public-key
sudo boetticher host import-host-key \
  --address 192.0.2.10 --key 'ssh-ed25519 VERIFIED_HOST_KEY'
sudo boetticher host enroll root@192.0.2.10

sudo boetticher host plan-storage
sudo boetticher host apply \
  --data-disk /dev/disk/by-id/EXACT_DATA_DISK --yes
sudo boetticher host status --details
```

The Host key must be verified independently before `import-host-key`; the
[Controller guide](controller.html#verifying-the-host-key) shows the Mac-side
check. Boetticher never accepts a new key automatically. The Controller keeps its Ed25519 identity
and known-hosts file under `/var/lib/boetticher/controller/ssh/`.

`host apply` is declarative and idempotent. It inspects native state and then:

- applies the bounded Proxmox OS baseline;
- configures the exact dedicated data-disk layout when requested; and
- configures the VLAN-aware internal bridge while preserving HOME management.

It does not deploy Modules. An already-correct Host is a successful no-op.

## Approval boundaries

Host apply stops before a missing trust binding, a destructive disk operation,
or adoption of a compatible but unowned internal bridge.

Review a disk candidate first:

```sh
sudo boetticher host plan-storage
```

Then bind the exact stable identity and approve the operation:

```sh
sudo boetticher host apply \
  --data-disk /dev/disk/by-id/EXACT_DATA_DISK --yes
```

If an existing portless VLAN-aware `vmbr1` is compatible but unowned, review it
and explicitly approve adoption:

```sh
sudo boetticher host apply --adopt-existing-network --yes
```

Conflicting or ambiguous native state stops without mutation. Rerun `host apply`
after resolving the reported boundary; no workflow state, resume token, plan
digest, ledger, or transaction database is required.

## Host status

`host status` is the single normal Host view and is read-only. It reports
enrollment, Host configuration, storage, the internal network, the physical LAB
interface, and Module state. `--details` adds the node/version, guests, storage,
stable disks, LVM, mounts, interfaces, bridges, and routes.

The protected HOME path remains separate from the internal bridge. The current
reference topology is `vmbr0` for management and a VLAN-aware `vmbr1` for VLANs
5, 10, 20, 30, 40, and 99. Physical LAB networking is Host configuration
(`host apply --physical-trunk`, described in [The lab](lab.html#fixed-physical-topology));
it is not a Module.

For existing user guests, see [operator-managed systems](operator-systems.md)
for registration, bounded SERVERS policy, and recovery behaviour.

## Host teardown and rebuild

Teardown removes exact Boetticher-owned Host configuration while preserving the
Controller, imported Host trust, Proxmox installation, boot disk, HOME
management, and independent recovery access.

Review first:

```sh
sudo boetticher host teardown --plan
```

If the dedicated data disk is owned and will be erased, provide the exact
configured stable identity and ordinary approval:

```sh
sudo boetticher host teardown \
  --data-disk /dev/disk/by-id/EXACT_DATA_DISK --yes
```

After teardown, the Host configuration is `NOT CONFIGURED` while Host trust is
preserved. Rebuild through the proven sequence:

```sh
sudo boetticher host enroll root@192.0.2.10
sudo boetticher host apply --data-disk /dev/disk/by-id/EXACT_DATA_DISK --yes
sudo boetticher host status
```

Teardown is retryable. Unknown guests, storage, bridges, or configuration stop
the operation; no direct Proxmox cleanup is part of the supported journey.

## Host maintenance

Proxmox package upgrades and Host reboots are explicit Controller operations;
`host apply` installs prerequisites only and never upgrades or reboots.

```sh
sudo boetticher host upgrade --plan
sudo boetticher host upgrade --yes
sudo boetticher host reboot --with-guests --plan
sudo boetticher host reboot --with-guests --yes
```

Every `host upgrade` mode starts with a read-only repository preflight: an
enabled Proxmox enterprise repository without an active subscription stops with
guidance, and repositories are never rewritten during an upgrade. It then
refreshes the package indexes (`apt-get update`) and simulates
`apt-get full-upgrade` as its preview. That refresh is the only change made
before approval; `--plan`, or declining the interactive confirmation, installs,
upgrades, or removes nothing. The preview lists every package change, marks
Proxmox and kernel packages, and predicts whether a reboot will be needed.

With `--yes`, `host upgrade` runs the noninteractive full-upgrade Proxmox
recommends (`DEBIAN_FRONTEND=noninteractive`, keeping existing configuration
files with `--force-confdef --force-confold`) in the transient systemd unit
`boetticher-host-upgrade`, logging to `/var/log/boetticher-host-upgrade.log` so
a dropped SSH session cannot interrupt dpkg. The Controller waits up to 60
minutes. Any plan or upgrade that would remove core Proxmox packages is refused,
as is any run while a previous upgrade unit is active or the dpkg frontend lock
is held.

On success it reports the packages changed and whether a reboot is now
required, checking the reboot marker, changed packages that need a reboot
(kernel, firmware, microcode, libc6, systemd), and whether the running kernel
differs from the `proxmox-boot-tool` pinned kernel (or the newest installed
kernel when none is pinned). It never reboots. If the session drops, the
command reports the unit's live state. Each run prints a run ID, and the log
ends with `BOETTICHER_UPGRADE_RESULT=<run ID>:success` or `:failed` when that
run finishes; markers from other runs are ignored:

```sh
systemctl status boetticher-host-upgrade
grep BOETTICHER_UPGRADE_RESULT= /var/log/boetticher-host-upgrade.log
```

Every `host reboot` mode refuses while a package upgrade is running or dpkg
is locked, and `host reboot --yes` still refuses while any guest exists.
`--with-guests` reboots with guests present by relying on Proxmox's native
`pve-guests.service`: guests stop in reverse startup order and guests with
`onboot` enabled start in order afterwards. The reboot command never stops or
starts guests itself. The preview (`--plan`) is read-only and shows each
guest's onboot and startup order, warning about running guests that will not
start again and about a LAB gateway guest (`lab-firewall-01`) that Proxmox
would not start first (`module firewall apply` restores its start order).

The reboot is scheduled two seconds out so the request returns cleanly. A
definite remote scheduling failure stops at once; after an SSH drop, a killed
client, or a timeout, only a new Host boot ID counts. The Controller waits up
to 20 minutes for that new boot, probing the normal connection and then the
HOME fallback read-only, because the firewall guest that routes the LAB path
may still be starting. It then waits up to 10 minutes for guest startup and for
the guest listing to settle, compares running guests with the state before the
reboot, and reports whether the normal Host path has returned. Any
[registered system](operator-systems.md) that did not come back is named with a
pointer to `host start-system`.

Reboot the Controller separately:

```sh
sudo boetticher controller reboot --yes
```

The current reference architecture is IPv4-only. The retained guest IPv6 bridge
regression is internal to the vmbr1 implementation and is not a supported Host
command or acceptance journey. IPv6 forwarding and security policy belong to
explicit future firewall/network Module work.

## Modules

Modules are operator-visible capabilities on the Host. Their public grammar is
always:

```text
boetticher module <capability> <action> [flags]
```

The supported client-service order is `module firewall apply --home-recovery`, `module dns
apply --home-recovery`, then `module dhcp apply --home-recovery`. On a fresh recovery, establish the firewall
management path first, then DNS and DHCP, before importing or enrolling the
verified Host LAB SSH key. After Host enrollment, normal operations use the
LAB SSH path; the HOME address remains an explicit recovery binding. DHCP-derived DNS and client-facing NTP are
supporting behaviour of those two capabilities, not standalone Modules.

With the firewall, DNS, DHCP, and Controller reservation ready, run
`host authorize-controller --home-recovery --plan`, then repeat with `--yes`.
This uses the existing verified Controller key and preserves HOME recovery
while allowing only the restricted LAB source and firewall HTTPS tunnel. Then
import the verified Host key and enroll `root@10.10.99.5`; normal operations
use the LAB route after enrollment.
The LAB key entry lives in `/etc/ssh/boetticher-controller-lab.authorized_keys`,
leaving the Proxmox-managed `/root/.ssh/authorized_keys` link and cluster key
file unchanged.
Each capability is described in [Modules](modules.html).
Provider software, appliance names, daemons, guests, and Controller
peripherals are not Module namespaces. Use the bounded resource commands under
`module dhcp` and `module dns`; arbitrary provider configuration is not part of
the public grammar.

## Recovery boundary

For Controller failure, restore `/etc/boetticher/` and
`/var/lib/boetticher/controller/ssh/`, or enroll a replacement Controller with
the independent Host trust ceremony. For Host failure, use independent
Mac/root recovery access, inspect native state, and rerun the bounded operation
only when Boetticher ownership is clear.

The [Controller guide](controller.html) covers local installation and
maintenance. The [lab guide](lab.html) describes the fixed Host topology.
