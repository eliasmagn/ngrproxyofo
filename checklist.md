# Checklist

## Completed
- [x] Add OpenWrt-native `http_host` / `stream_host` model.
- [x] Enforce trusted HTTPS upstream policy (SNI + CA + verify on).
- [x] Add stream passthrough flow for encrypted services.
- [x] Add dropdown upstream host selection from:
  - [x] static DHCP leases (`/etc/config/dhcp`)
  - [x] dynamic DHCP leases (`/tmp/dhcp.leases`)
- [x] Keep manual host/IP override path.
- [x] Add LuCI preview helper (upstream link + favicon thumbnail).
- [x] Improve validation feedback text in LuCI for missing cert/CA files.
- [x] Add migration utility for old configs.
- [x] Add OpenWrt SDK package test runner for target releases.
- [x] Add optional screenshot thumbnail endpoint integration.
- [x] Add per-host ACL and optional PROXY protocol support.
- [x] Create `/tmp/ngrproxy` on first render before publishing generated files.
- [x] Add renderer rollback when `nginx -t` rejects candidate generated config.
- [x] Align SDK package test runner with LuCI feed package layout.
- [x] Document enabled-service migration behavior.
- [x] Mark `README.md` as canonical and reduce lowercase `readme.md` drift.
- [x] Harden renderer-side UCI handling with directive-specific validation before nginx config output.

## Next
- [ ] Execute SDK tests on real target SDK directories (23.05 / 24.10 / snapshot).
- [ ] Add backup/export and restoration workflows.
- [ ] Consider moving legacy migration into package install/upgrade flow if pre-enable migration becomes required.
