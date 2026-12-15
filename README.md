# Nuvochart collector

A small agent you run inside your own network. It reads LLDP and CDP neighbor tables from your
switches, routers, firewalls and access points, and routing (OSPF, BGP, EIGRP, IS-IS and routing
tables) from your routers, over SNMP, and sends them to [Nuvochart](https://nuvochart.com). Nuvochart
then draws your network with its routing on top, lets you check paths on the real routing tables,
and keeps the diagram up to date.

It is open source so you can see exactly what runs in your network and what leaves it.

- **Read only.** It sends only SNMP GET / GETNEXT / GETBULK requests for a fixed list of MIBs
  ([`walkRoots` in snmp.go](snmp.go), [`routingRoots` in routing.go](routing.go)). It never sends a SET.
- **Your credentials stay with you.** SNMP users, passphrases and communities live in your config
  file (mode 0600) or in environment variables. They are never sent to Nuvochart.
- **Outbound only.** It needs no inbound port. It talks to Nuvochart over HTTPS and never follows a
  redirect with its token.
- **Bounded.** It follows neighbors only inside the address ranges you `allow`. Anything in `exclude`
  is never touched, and `max_devices` caps the crawl (500 by default, 1000 at most).
- **Check before you send.** `-dry-run` writes the exact report to a file and sends nothing.

## What it reads

| Data | MIB / object | Why |
|---|---|---|
| Device name and description | SNMPv2-MIB sysName, sysDescr | label and model of each device |
| Interface names | IF-MIB ifName, ifDescr | label the ends of each link |
| LLDP neighbors | LLDP-MIB lldpLocPortId, lldpRemTable, lldpRemManAddrTable | links, and the next device to read |
| Cisco CDP neighbors | CISCO-CDP-MIB cdpCacheTable | the same for Cisco gear without LLDP |
| Interface addresses | IP-MIB ipAddrTable | match routing peers to devices |
| OSPF | OSPF-MIB ospfRouterId, ABR/ASBR flags, ospfIfAreaId, ospfNbrTable (router ID, state) | OSPF adjacencies and areas |
| BGP | BGP4-MIB bgpLocalAs, bgpPeerTable (state, local address, remote AS); for 4-byte AS numbers Cisco CISCO-BGP4-MIB cbgpPeer2Table, Arista ARISTA-BGP4V2-MIB, Juniper BGP4-V2-MIB-JUNIPER | BGP sessions, iBGP or eBGP |
| EIGRP | CISCO-EIGRP-MIB cEigrpPeerTable (address, interface) | EIGRP neighbors |
| IS-IS | ISIS-MIB (or Cisco CISCO-IETF-ISIS-MIB) system ID, isisISAdjTable, isisISAdjIPAddrTable | IS-IS adjacencies and levels |
| Routing table | IP-FORWARD-MIB inetCidrRouteTable (ipCidrRouteTable on older devices): protocol, type, interface | static routes, IGP next hops, and Path check |

It does not read configurations, prefixes advertised to or received from BGP peers, ARP or MAC
tables, or traffic.

**Routing tables are read with limits**, so a router with a full Internet table can't fill your
network or the report: at most 50,000 rows are read per router; BGP routes are left out (except the
default route) when there are more than 5,000 of them; at most 20,000 routes are kept per router and
per report, shared fairly between routers, own, connected, static and IGP routes first. Nuvochart is
told how many routes were left out and says so. BGP sessions always come from the peer tables, never
from routes. A device without OSPF, BGP, EIGRP or IS-IS answers those requests with nothing.

The crawl also follows routing neighbors (OSPF neighbor router IDs, BGP peers, EIGRP and IS-IS
neighbor addresses), but only inside your `allow` ranges, so routers that aren't LLDP or CDP
neighbors (WAN links, BGP over loopbacks) are read too. Your ISP's routers are not, unless you allow them.

Interface names are sent only for ports with a neighbor on them, or that routing names. Besides the values above, a report
holds the collector's version and host name, and for each device that didn't answer, its address
and the error (for example `request timeout`).

## Install

Download a binary for your platform from [Releases](../../releases), and check it against
`checksums.txt` (signed, see [Verify a download](#verify-a-download)). Or use the container image:

```bash
docker pull ghcr.io/nuvochart/nuvochart-collector:latest
```

Or build it yourself with Go 1.24 or later:

```bash
go build -trimpath -o nuvochart-collector .
```

## Set up

1. In Nuvochart, open **Integrations → On-prem collector → Connect** and copy the one-time code.
   The code works once, for 30 minutes.
2. Write a config and edit it (seeds, allow ranges, credentials):

   ```bash
   nuvochart-collector init -config collector.json
   ```

   ```json
   {
     "server": "https://app.nuvochart.com",
     "seeds": ["10.0.0.1"],
     "allow": ["10.0.0.0/16"],
     "exclude": ["10.0.99.0/24"],
     "credentials": [
       { "name": "v3", "version": "3", "username": "nuvochart",
         "auth_protocol": "SHA256", "auth_passphrase": "env:NC_SNMP_AUTH",
         "priv_protocol": "AES", "priv_passphrase": "env:NC_SNMP_PRIV" }
     ]
   }
   ```

   `seeds` are the first devices to read (your core switches). An empty `allow` means "read the
   seeds only". Credential profiles are tried in order on each device. A value written as `env:NAME`
   is read from that environment variable.

3. Enrol. The collector trades the code for its own token and saves it in the config:

   ```bash
   nuvochart-collector enrol -config collector.json -code ncce_…
   ```

4. Try it without sending anything, then run it for real:

   ```bash
   export NC_SNMP_AUTH='…' NC_SNMP_PRIV='…'
   nuvochart-collector run -config collector.json -dry-run report.json
   nuvochart-collector run -config collector.json -every 1h
   ```

The diagram appears in Nuvochart after the first report and updates on every run. One diagram
holds up to 300 devices: for a bigger network, use one collector per site or building (each with its
own `allow` ranges). New devices are
marked new, missing ones fade out, and your own edits to the diagram are kept.

**Networks without internet access:** run `-dry-run report.json` on a machine inside, copy the file
out, then send it from a machine that has internet access:
`nuvochart-collector send -config collector.json report.json`.

**Docker:** the image runs as a non-root user, so pass your own user id: the config is readable by
you alone (mode 0600), and `init` and `enrol` write to it.

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/data" \
  ghcr.io/nuvochart/nuvochart-collector:latest enrol -config /data/collector.json -code ncce_…
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/data" -e NC_SNMP_AUTH -e NC_SNMP_PRIV \
  ghcr.io/nuvochart/nuvochart-collector:latest run -config /data/collector.json -every 1h
```

## SNMP settings

- Use a read-only SNMPv3 user with authPriv: SHA-256 (or SHA-224/384/512) with AES.
- MD5, DES or authNoPriv are refused unless you set `"allow_legacy": true` for old devices.
- SNMP v2c works (`"version": "2c", "community": "env:NC_SNMP_COMMUNITY"`), but the community is sent
  in clear text on your network. Prefer v3.
- Include the routing MIBs above in the SNMP view on routers (for example `snmp-server view` on Cisco).
  Without its vendor BGP MIB, a 4-byte AS number reads as 23456 (AS_TRANS); Nuvochart says so.
- Allow UDP 161 from the collector's address in your device ACLs. Other options are `port`,
  `timeout_seconds` (default 3), `retries` (default 1) and `concurrency` (default 8).

## Revoking access

In Nuvochart, **Disconnect** the collector, or make a **New enrol code**. Either one stops the old
token at once. The token can only post reports for its own connection. It can't read your diagrams
or do anything else.

## Verify a download

Releases include `checksums.txt` and a Sigstore bundle for it, made by this repository's release
workflow (no long-lived signing key):

```bash
sha256sum -c checksums.txt --ignore-missing
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '(?i)https://github.com/nuvochart/nuvochart-collector/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify nuvochart-collector-linux-amd64 --repo nuvochart/nuvochart-collector
```

Container images are signed the same way (`cosign verify ghcr.io/nuvochart/nuvochart-collector:<tag> …`).

## License

[Apache License 2.0](LICENSE).

## Security

Found a vulnerability? Please don't open a public issue.
**[Report a vulnerability privately](https://github.com/Nuvochart/nuvochart-collector/security/advisories/new)**
(GitHub private vulnerability reporting), or email **support@nuvochart.com** with "Security" in the
subject. Published fixes are listed under [Security advisories](https://github.com/Nuvochart/nuvochart-collector/security/advisories).
Our policy: [SECURITY.md](SECURITY.md).
