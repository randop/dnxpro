# dnsmasq compatibility map

What dnsmasq's DNS half does, and what dnxpro does instead. The importer
(`dnxtool import-dnsmasq`) maps a `dnsmasq.conf` to `dnxpro.toml` and
emits every unsupported line as a comment with the reason; the exit code
is non-zero if any unsupported line was found unless `--lenient`.

| dnsmasq option | dnxpro | Status |
|---|---|---|
| `server=`, `server=/dom/ip` | `forward.upstreams`, `[[forward.domain]]` | Supported |
| `local=/dom/` | `local_only = true` | Supported |
| `address=/dom/ip` | `[[local.address]]` / PRE `ANSWER` rule (rules engine later) | Supported |
| `strict-order`, `all-servers` | `forward.mode` | Supported |
| `no-resolv`, `resolv-file` | `forward.resolv_file` | Supported |
| `addn-hosts`, `no-hosts` | `local.hosts_files` | Supported |
| `cache-size` | admin read cache only (bytes, not entries) | Mapped with a different meaning: **upstream answers are never cached** |
| `min-cache-ttl`, `max-cache-ttl` | none; a later rewrite `CLAMP_TTL` rule alters TTLs clients see | **Not supported by design** |
| `neg-ttl`, `no-negcache` | none (nothing from upstream is cached) | **Not supported by design** |
| `local-ttl`, `auth-ttl` | `local.*_ttl` | Supported |
| `bogus-nxdomain` | POST `BOGUS_TO_NXDOMAIN` (rules engine later) | Design kept; v1 config carries the list |
| `stop-dns-rebind`, `rebind-domain-ok` | POST `REBIND_PROTECT` + exceptions (rules engine later) | Design kept |
| `filter-AAAA` | POST `FILTER_AAAA` (rules engine later) | Design kept |
| `domain-needed`, `bogus-priv` | `server.*` | Supported |
| `listen-address`, `interface`, `bind-interfaces` | `server.listen`, bind-device | Supported |
| `port`, `edns-packet-max` | `server.listen`, `edns_udp_max` | Supported |
| `dhcp-*`, `enable-ra`, `tftp-*` | — | **Not supported** (reported by importer) |
| `dnssec*`, `ipset=`, `nftset=`, `conntrack`, `ptr-record` variants | — | Not in v1; importer lists each line explicitly |
| `log-queries`, `log-facility` | `[log]` RAM ring | Different by design (NAND wear) |

## Behavioral differences operators must expect

- **No upstream cache.** Every non-local query is forwarded fresh; the
  upstream's own cache is the only cache for internet names. Latency for
  uncached names is one upstream RTT higher than dnsmasq-with-cache.
- Local/admin data is served from the fully-resident RAM index and never
  expires; TTLs pass through as configured.
- A miss under a registered admin zone is **forwarded upstream** unless
  the zone is flagged `authoritative` (D-22), in which case NXDOMAIN/NODATA
  is answered locally.

`tests/resolver_failover.rs` and `tests/wire_roundtrip.rs` pin the
forwarding and hosts behaviors against this table.
