# Security

## Reporting a problem

Please don't open a public issue for a security problem. Email **support@nuvochart.com** with
"Security" in the subject, or use [Report a vulnerability](https://github.com/Nuvochart/nuvochart-collector/security/advisories/new)
(GitHub private vulnerability reporting) on this repository.
We aim to answer within two business days.

## How the collector is built to be safe

- **Read only:** only SNMP GET/GETNEXT/GETBULK of the fixed list in `snmp.go`. There is no SET code
  path.
- **No inbound ports:** it only makes outbound HTTPS requests to the `server` in its config. Plain
  http is refused, except to localhost for testing. Redirects are never followed, so the token can't
  be sent anywhere else.
- **Credentials stay local:** SNMP credentials are read from the config file or the environment, and
  are never part of a report. The config is written with mode 0600, and the collector warns if
  others can read it.
- **Scoped crawl:** neighbors are followed only inside `allow`, never inside `exclude`, and the crawl
  stops at `max_devices`.
- **Least-privilege token:** enrolment trades a single-use, 30-minute code for a token that can only
  post reports for one connection. Nuvochart stores only a hash of it. Disconnecting, or making a new
  code, revokes it.
- **What is sent:** the raw SNMP values listed in the README, as text. Nuvochart keeps only lines that
  look like SNMP values and ignores anything else. Use `-dry-run` to see the exact report.
- **Supply chain:** releases are built by GitHub Actions from a tag. Binaries carry build provenance
  attestations, `checksums.txt` is signed with Sigstore (keyless), and the container image is signed
  and runs as non-root on a distroless base.
