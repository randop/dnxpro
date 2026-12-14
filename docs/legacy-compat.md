# Legacy resolver compatibility (documentation only)

> Governing rule 8 (rev3): the legacy resolver referenced here is a
> **behavioural reference only**. dnxpro never links, embeds, invokes or
> depends on it, and never mirrors its option/variable/file names in
> identifiers, config keys, proto fields or REST fields. The mapping below
> exists solely so the correspondence can be reviewed. There is no
> legacy-config importer in any binary; operators translate settings by
> hand using this mapping.

| Legacy option (reference only) | dnxpro | Status |
|---|---|---|
| `server=`, `server=/dom/ip` | `forward.upstreams`, `[[forward.domain]]` | Supported |
| `local=/dom/` | `local_only = true` | Supported |
| `address=/dom/ip` | `[[local.address]]` / PRE `ANSWER` rule | Supported |
| `strict-order`, `all-servers` | `forward.mode` | Supported |
| `no-resolv`, `resolv-file` | `forward.resolv_file` | Supported |
| `addn-hosts`, `no-hosts` | `local.hosts_files` | Supported |
| `cache-size` | `admin_index.ram_bytes` (admin records only; bytes, not entries) | Mapped with a different meaning: upstream answers are not cached |
| `min-cache-ttl`, `max-cache-ttl` | none; a later rewrite `CLAMP_TTL` rule alters TTLs seen by clients | **Not supported** by design |
| `neg-ttl`, `no-negcache` | none (nothing from upstream is cached) | **Not supported** by design |
| `local-ttl`, `auth-ttl` | `local.*_ttl` | Supported |
| `bogus-nxdomain` | POST `BOGUS_TO_NXDOMAIN` | Unsupported in v1 (`UNIMPLEMENTED`) |
| `stop-dns-rebind`, `rebind-domain-ok` | POST `REBIND_PROTECT` + exceptions | Unsupported in v1 (`UNIMPLEMENTED`) |
| `filter-AAAA` | POST `FILTER_AAAA` | Unsupported in v1 (`UNIMPLEMENTED`) |
| `domain-needed`, `bogus-priv` | `server.*` | Supported |
| `listen-address`, `interface`, `bind-interfaces` | `server.listen`, bind-device | Supported |
| `port`, `edns-packet-max` | `server.listen`, `edns_udp_max` | Supported |
| `dhcp-*`, `enable-ra`, `tftp-*` | — | **Not supported** (identify and translate manually) |
| `dnssec*`, `ipset=`, `nftset=`, `conntrack`, `ptr-record` variants | — | Not in v1; identify and translate manually |
| `log-queries`, `log-facility` | `[log]` RAM ring | Different by design (NAND) |
