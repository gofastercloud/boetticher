---
layout: default
title: Boetticher
section: home
description: Turn a clean Proxmox host into a useful, friendly, properly wired homelab.
---

<section class="hero">
  <div>
    <p class="eyebrow">Automated homelab builder</p>
    <h1>Turn a clean Proxmox host into a very good little lab.</h1>
    <p class="lede">Boetticher gives a clean Proxmox Host one small, repeatable lifecycle from a local Controller.</p>
    <div class="actions">
      <a class="button" href="{{ '/start.html' | relative_url }}">Start a fresh lab →</a>
      <a class="button button--quiet" href="https://github.com/gofastercloud/boetticher">Browse the source ↗</a>
    </div>
  </div>
  <figure class="hero__art">
    <img src="{{ '/images/workbench-hero.webp' | relative_url }}" alt="Illustrated homelab workbench with a compact server, switch, and control panel">
  </figure>
</section>

## The bits nobody should have to rebuild every weekend

<section class="card-grid">
  <article class="card">
    <h3>A dependable backbone</h3>
    <p>A fixed six-zone network behind an OpenWrt firewall appliance, single-host DNS, DHCP, time, VPN egress, Tailnet access, observability, and optional media.</p>
  </article>
  <article class="card">
    <h3>A small daily loop</h3>
    <p>Bootstrap the Controller, enroll the Host, apply its baseline, storage, and virtual network, then inspect Host status.</p>
  </article>
  <article class="card">
    <h3>Your workloads stay yours</h3>
    <p>Boetticher builds its own platform guests. Your VMs and Linux Containers (LXCs) remain firmly in your Proxmox lane.</p>
  </article>
  <article class="card card--feature">
    <div>
      <h3>A little chemistry-show wink, not a costume party</h3>
      <p>The name is a nod to breaking out the good gear. The aim is wonderfully ordinary: a homelab that feels considered, useful, and fun to come back to.</p>
    </div>
    <img src="{{ '/images/boetticher-cover.jpg' | relative_url }}" alt="Boetticher illustrated project mark">
  </article>
</section>

## Pick the thing in front of you

| When you want to… | Head here |
| --- | --- |
| Build your first lab or learn the everyday rhythm | [Start here](start.html) |
| See how the zones, guests, storage, access, and recovery fit together | [The lab](lab.html) |
| Add observability, protected VPN egress, Tailnet, media, or an AI helper | [Modules](modules.html) |
| Register an existing VM or LXC you already run | [Operator-managed systems](operator-systems.html) |
| Dig into the firewall, DNS/DHCP, or Tailnet contracts | [Firewall](networking/firewall-capability.html) · [Client services](networking/client-services.html) · [Tailnet](networking/tailnet.html) |
| Enable hardware transcoding for the media guest | [Arrstack hardware transcoding](arrstack-hardware-transcoding.html) |
| Prepare the Controller, its Blinkt/StreamDeck, or the lab snapshot portal | [Controller](controller.html) |
| Look up a flag or browse the CLI menu | [Commands](commands.html) |

<aside class="callout">
  <p><strong>Good fit:</strong> a fresh, supported Proxmox VE host on amd64 hardware and a desire for a home lab with less plumbing homework. One Ethernet port is enough to begin; a second port and a VLAN-aware switch unlock a physical LAB trunk later.</p>
</aside>

<aside class="callout">
  <p><strong>The Host boundary:</strong> Host apply owns the Proxmox OS baseline, dedicated storage, and the VLAN-aware <code>vmbr1</code> bridge. Its physical trunk member is added only when you name it with <code>host apply --physical-trunk</code>.</p>
</aside>

## A quick glossary

<dl class="glossary">
  <dt>Proxmox VE</dt>
  <dd>The virtualisation host for your VMs and Linux Containers. Its <a href="https://pve.proxmox.com/pve-docs/">documentation</a> is superb.</dd>
  <dt>VLAN</dt>
  <dd>A virtual local-area network: one physical cable can carry several separate networks. This <a href="https://www.cloudflare.com/learning/network-layer/what-is-a-vlan/">VLAN explainer</a> makes it pleasantly concrete.</dd>
  <dt>Controller</dt>
  <dd>The machine that runs Boetticher, keeps the persistent administrative identity, and owns attached Controller peripherals. The current reference implementation is a Raspberry Pi.</dd>
</dl>

## Built by a lot of clever people

Boetticher is the small connector between a pile of fantastic open-source work. Huge thanks to the maintainers of [Proxmox VE](https://www.proxmox.com/), [Debian](https://www.debian.org/), [Ansible](https://www.ansible.com/), [OpenWrt](https://openwrt.org/), [Stubby](https://github.com/getdnsapi/stubby), [Quad9](https://quad9.net/), [WireGuard](https://www.wireguard.com/), and every project in the [third-party notices](https://github.com/gofastercloud/boetticher/blob/main/THIRD_PARTY_NOTICES.md). They did the hard work; this project is delighted to stand on it.

Boetticher is released under the [MIT License](https://github.com/gofastercloud/boetticher/blob/main/LICENSE).

## Engineering records

These pages are retained as historical records of earlier spikes and reviews.
They describe retired designs and are not current instructions:
[OpenWrt provider spike](networking/openwrt-provider.html),
[focused OpenWrt qualification](networking/openwrt-focused-provider.html),
[OpenWrt AirVPN qualification](networking/openwrt-airvpn.html),
[process review](process-review.html),
[0.5.1 hardening](release-hardening-0.5.1.html), and
[0.5.2 hardening](release-hardening-0.5.2.html).
