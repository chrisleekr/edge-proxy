# Changelog

## [1.10.1](https://github.com/chrisleekr/edge-proxy/compare/v1.10.0...v1.10.1) (2026-12-30)


### Bug Fixes

* **admin:** stop wrong guard rollbacks, hung leaders and lost edits ([#86](https://github.com/chrisleekr/edge-proxy/issues/86)) ([cfa0448](https://github.com/chrisleekr/edge-proxy/commit/cfa04483aa147c2778f977ece8ff4b4b51389d68))
* **edge:** tighten shutdown, slow uploads, SSRF guard and rule checks ([#85](https://github.com/chrisleekr/edge-proxy/issues/85)) ([8c1e9ec](https://github.com/chrisleekr/edge-proxy/commit/8c1e9ec32dc9a095d89115df4f8f982f6dbba2bd))

## [1.10.0](https://github.com/chrisleekr/edge-proxy/compare/v1.9.0...v1.10.0) (2026-12-28)


### Features

* **admin:** explain a rule in words on its own page ([#78](https://github.com/chrisleekr/edge-proxy/issues/78)) ([d37146e](https://github.com/chrisleekr/edge-proxy/commit/d37146ea19bac1c5884e7972279bb8b4bada3d5c))
* let people ban IPs and manage every ban on a Banned IPs page ([#77](https://github.com/chrisleekr/edge-proxy/issues/77)) ([060ee0b](https://github.com/chrisleekr/edge-proxy/commit/060ee0be237b62d0095ec36a7d73fbd8edb4fd5d))
* share rule bans between every edge and allow bans up to 30 days ([#76](https://github.com/chrisleekr/edge-proxy/issues/76)) ([17c8ebd](https://github.com/chrisleekr/edge-proxy/commit/17c8ebdb4ecb685a69712c7b31a17d8627f98a7a))
* test a rule against live and past requests before publishing it ([#79](https://github.com/chrisleekr/edge-proxy/issues/79)) ([86f2c05](https://github.com/chrisleekr/edge-proxy/commit/86f2c0549c6d5d528ebeffb9de2b4990961847f6))


### Bug Fixes

* **admin:** show the new-rule note for the rule ID that was checked ([#82](https://github.com/chrisleekr/edge-proxy/issues/82)) ([b9ca992](https://github.com/chrisleekr/edge-proxy/commit/b9ca99289c2c80afe81e446121300ae67a2fd3c8))

## [1.9.0](https://github.com/chrisleekr/edge-proxy/compare/v1.8.0...v1.9.0) (2026-12-22)


### Features

* **admin:** record why a rule changed and draw what a rule does ([#72](https://github.com/chrisleekr/edge-proxy/issues/72)) ([37668c2](https://github.com/chrisleekr/edge-proxy/commit/37668c248a0fcc8d03d7ac579e15d0845ebde31d))
* **autopilot:** default to Claude Opus 5.6 and update dependencies ([#75](https://github.com/chrisleekr/edge-proxy/issues/75)) ([ed0af88](https://github.com/chrisleekr/edge-proxy/commit/ed0af888e574ae347c267bab49ebba16e6e6d78c))
* count rate limits by body fields and match decoded query and body ([#71](https://github.com/chrisleekr/edge-proxy/issues/71)) ([66d1af4](https://github.com/chrisleekr/edge-proxy/commit/66d1af4330c12b744eecb1807048146df58074af))

## [1.8.0](https://github.com/chrisleekr/edge-proxy/compare/v1.7.0...v1.8.0) (2026-12-12)


### Features

* scope rules to hosts and let a host rule replace a shared rate limit ([#67](https://github.com/chrisleekr/edge-proxy/issues/67)) ([65b7988](https://github.com/chrisleekr/edge-proxy/commit/65b7988cbdda072490d0842ba8075179f4c4c851))

## [1.7.0](https://github.com/chrisleekr/edge-proxy/compare/v1.6.0...v1.7.0) (2026-12-07)


### Features

* **edge:** match rules on JSON and form request body fields ([#63](https://github.com/chrisleekr/edge-proxy/issues/63)) ([78302d5](https://github.com/chrisleekr/edge-proxy/commit/78302d5a2c58c934cb6351a9babfe130d14cffa3))

## [1.6.0](https://github.com/chrisleekr/edge-proxy/compare/v1.5.0...v1.6.0) (2026-12-05)


### Features

* **admin:** add a read-only admin UI demo on the docs site, and MCP client docs ([#55](https://github.com/chrisleekr/edge-proxy/issues/55)) ([561e681](https://github.com/chrisleekr/edge-proxy/commit/561e6816913d118fbc41cc91366ede89877c818c))
* **admin:** sign in with OpenID Connect providers, and add the Edge Proxy logo ([#54](https://github.com/chrisleekr/edge-proxy/issues/54)) ([b228c2d](https://github.com/chrisleekr/edge-proxy/commit/b228c2d695eab61dbf7b5396cee5624a5e735748))


### Bug Fixes

* **autopilot:** match replayed calls that differ only in schema defaults ([#60](https://github.com/chrisleekr/edge-proxy/issues/60)) ([93447c7](https://github.com/chrisleekr/edge-proxy/commit/93447c71351122350ceb496c569e548e37562d94))

## [1.5.0](https://github.com/chrisleekr/edge-proxy/compare/v1.4.0...v1.5.0) (2026-11-27)


### Features

* pick a template body by Accept, warn on CORS origins browsers never send, and trim request-path work ([#47](https://github.com/chrisleekr/edge-proxy/issues/47)) ([fdc197c](https://github.com/chrisleekr/edge-proxy/commit/fdc197ccaa698cf5d9f0ea63b1b65161957b34a3))

## [1.4.0](https://github.com/chrisleekr/edge-proxy/compare/v1.3.0...v1.4.0) (2026-11-21)


### Features

* add IP lists, client.ip_lists and per-edge bans for trap rules ([#37](https://github.com/chrisleekr/edge-proxy/issues/37)) ([7c0907f](https://github.com/chrisleekr/edge-proxy/commit/7c0907fd8e1c7b32d7c784c2e2e1c1adf478e91a))
* add value lists, a Value lists page and a Policy nav group for IP lists ([#41](https://github.com/chrisleekr/edge-proxy/issues/41)) ([3af4817](https://github.com/chrisleekr/edge-proxy/commit/3af4817db1d1022aca501b07e8b6ae80a843de9f))
* **admin:** replace the Traffic map with a full-screen War room ([#43](https://github.com/chrisleekr/edge-proxy/issues/43)) ([eb813f8](https://github.com/chrisleekr/edge-proxy/commit/eb813f8d330c723055651003f6418870696d1f8c))
* **autopilot:** split the verdict into summary, needs_you and details, and scope CI ([#35](https://github.com/chrisleekr/edge-proxy/issues/35)) ([f2df6bf](https://github.com/chrisleekr/edge-proxy/commit/f2df6bf5d0cd31119d34065faf344c1b8eb88d67))
* **edge:** add browser floor, CDN header signals and a shared-key guard for autopilot ([#36](https://github.com/chrisleekr/edge-proxy/issues/36)) ([bb51830](https://github.com/chrisleekr/edge-proxy/commit/bb518306679a5660d15f931f84335cc49a0bbdd7))
* name log-only counts logged and list matched rules, action and decided_by in the access log ([#42](https://github.com/chrisleekr/edge-proxy/issues/42)) ([0aa7caf](https://github.com/chrisleekr/edge-proxy/commit/0aa7cafc7c144e394782006532b309e187d143f5))
* rename denylists to IP lists, add typed IP lists and always-allow rules ([#40](https://github.com/chrisleekr/edge-proxy/issues/40)) ([ab4aa66](https://github.com/chrisleekr/edge-proxy/commit/ab4aa6640c4263319e62285d1cb2b9d6828a708d))

## [1.3.0](https://github.com/chrisleekr/edge-proxy/compare/v1.2.0...v1.3.0) (2026-11-14)


### Features

* **admin:** add a Traffic map of requests by viewer country ([#30](https://github.com/chrisleekr/edge-proxy/issues/30)) ([9d91308](https://github.com/chrisleekr/edge-proxy/commit/9d91308d56d38adfb47a368428c3b9b9b338558e))
* **admin:** show crawler range refresh status and alert when a source goes stale ([#29](https://github.com/chrisleekr/edge-proxy/issues/29)) ([3ce021b](https://github.com/chrisleekr/edge-proxy/commit/3ce021b93cf84bc13936c8882e98b5db763c8237))

## [1.2.0](https://github.com/chrisleekr/edge-proxy/compare/v1.1.0...v1.2.0) (2026-11-10)


### Features

* **admin:** add attention acks, autopilot case switches and DRAIN_DELAY ([#24](https://github.com/chrisleekr/edge-proxy/issues/24)) ([b87d807](https://github.com/chrisleekr/edge-proxy/commit/b87d807fac7aafe5a72c5654b19e96a2db375e4f))
* **edge:** add trusted client allowlist (snapshot schema 6) ([#23](https://github.com/chrisleekr/edge-proxy/issues/23)) ([78673bd](https://github.com/chrisleekr/edge-proxy/commit/78673bd62e14c578a6fb42e3ecc1e7ed6540675a))
* **ui:** rework admin navigation and add allowlist, autopilot and attention controls ([#25](https://github.com/chrisleekr/edge-proxy/issues/25)) ([c4a5d07](https://github.com/chrisleekr/edge-proxy/commit/c4a5d0778533a351465f8c37850106f489b0674c))


### Bug Fixes

* **loadtest:** replace config_rules in the autopilot load-full setup ([#21](https://github.com/chrisleekr/edge-proxy/issues/21)) ([feeabbb](https://github.com/chrisleekr/edge-proxy/commit/feeabbb27e5fb5baf6719ae1485952859ea95005))

## [1.1.0](https://github.com/chrisleekr/edge-proxy/compare/v1.0.0...v1.1.0) (2026-11-03)


### Features

* **admin:** add anomaly notifications, overlay rules and the autopilot API ([#16](https://github.com/chrisleekr/edge-proxy/issues/16)) ([2cd041f](https://github.com/chrisleekr/edge-proxy/commit/2cd041ff145ce07542ff09802e5f0abdddeb38f5))
* **autopilot:** add the autopilot runner with its image, CI and load tests ([#17](https://github.com/chrisleekr/edge-proxy/issues/17)) ([eac3096](https://github.com/chrisleekr/edge-proxy/commit/eac30964b7d67c7fccb163cc37ce0e8f67201ace))
* **edge:** add client signals, distinct and response-count limits, and rule expiry ([#15](https://github.com/chrisleekr/edge-proxy/issues/15)) ([8bbe37e](https://github.com/chrisleekr/edge-proxy/commit/8bbe37efe921a2b8c361bf6dded78b15fc397b6b))
* **tracing:** add OpenTelemetry tracing to edge and admin ([#12](https://github.com/chrisleekr/edge-proxy/issues/12)) ([1910976](https://github.com/chrisleekr/edge-proxy/commit/1910976f4847e9a45c8fe64e693163e6642c98a2))
* **ui:** add autopilot, memory, notifications, find and client pages to the admin UI ([#18](https://github.com/chrisleekr/edge-proxy/issues/18)) ([a327bcc](https://github.com/chrisleekr/edge-proxy/commit/a327bccf00d9ea457d57f8d0b7af3d7ac5119190))

## 1.0.0 (2026-10-22)


### Features

* single UPSTREAM_URL edge, observed routes, and admin bootstrap (backend) ([#2](https://github.com/chrisleekr/edge-proxy/issues/2)) ([a425126](https://github.com/chrisleekr/edge-proxy/commit/a425126b8293a21fac32b020f5aa7211089bc183))
* **ui:** redesign admin UI with dashboard, routes view and docs screenshot gate ([#3](https://github.com/chrisleekr/edge-proxy/issues/3)) ([ed1964d](https://github.com/chrisleekr/edge-proxy/commit/ed1964dcd7a5f0dbcd251866af00b4ec55d0c2cf))
