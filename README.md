# ElysiumX² for Android

**ElysiumX² for Android** is a mobile Android browser delivered as a Google Play Services-free APK, and an open-source browser built as a post-quantum browser, a private web browser, and a zero-tracking browser. It secures every connection with NIST FIPS 203 ML-KEM and NIST FIPS 204 ML-DSA-65 over TLS 1.3 hybrid PQC, making it an anti-MITM browser whose Green Lock relies on a self-signed PQC keyring, IPFS certificate verification, an endpoint certificate firewall, and IPv6 security checks. Everyday browsing gets a built-in ad blocker, a privacy-first search engine with multi-DNS search across 15 public resolvers, an encrypted cookie vault, a Private Mode toggle with zero disk writes, and a URL-bound PQC password vault—part of a free Cloudflare alternative ecosystem.

## Key Browser Capabilities

- **Post-Quantum Green Lock (3-Tier Coherence):** Click the address-bar lock to inspect TLS + hybrid PQC handshake status, endpoint Cert-Firewall verification across the 15-resolver DNS TXT quorum, Taproot curve-merge binding, and IPFS anchor verification with seamless skipped-epoch chain progression.
- **1 + 5 + 55 + 2 Organic Search & Local Predictive Text:** Embedded search and integration engine (one orchestrator, five stages: Perceive, Integrate, Reason, Generate, Reflect; 55 recursive channels; and two capstones) with BM25 + semantic hybrid ranking, Gopher directory navigation, Web-to-Organic metadata correlation, and 100%-local predictive text autocomplete.
- **Private Mode (`⋮` Menu Toggle):** Enable **Private Mode** directly from the `⋮` menu to display the active `PRIVATE` indicator and enforce zero disk writes and zero metadata or search history persistence.
- **15-Resolver Multi-DNS & Shield:** Intercepts GET and HEAD requests with OkHttp, resolves hosts across 15 public DNS resolvers simultaneously, blocks ad/tracker domains at the network layer, and strips `X-Client-Data` and cross-origin `Referer` headers before egress.
- **Hardened WebView & Credential Isolation:** Strictly isolates the internal native bridge to `https://elysium.local`, enforces `SameSite`, `Secure`, `Path`, `Domain`, and `HttpOnly` on PQC-sealed cookies, blocks `https` → `http` redirect downgrades on public hosts, disables file/content/mixed-content WebView access, and binds password vault autofill to exact HTTPS origins.
- **URL-Bound Password Vault:** Stores site passwords encrypted and isolated from TLS session keys, sealed cookies, and sync keys, with exact HTTPS origin verification before autofill.
- **Optional DNIS Distributed Address Network ID & BusyBox Container (Additive):** Resolve pure distributed network IDs (`<label>.<14-char-Base58-ID>`) over `https://`, `gopher://`, `elysium-irc://`, and `dnis://`, verified locally by the internal High-Level ZK-TLS Green / Amber / Red padlock against the dual-matched PCHMessageStart and the offline Dec 23, 2026 Genesis Anchor. An optional DNIS daemon (off by default) uses a zero-IP-leak intermittent reconnect protocol that fails closed with no clearnet fallback, and the `elysium://dnis` page (⋮ menu → DNIS & BusyBox Container) guides a 6-step onboarding through the network-wide token, self-unique name registration, signed container import, the localhost BusyBox SSH credential pack (including a Termux ProxyCommand), and a ready-to-paste flavor install command. See [mickpister/elysiumx2-dnis-container](https://github.com/mickpister/elysiumx2-dnis-container).

## Internal Browser Pages

- `elysium://newtab` — New tab & local organic search
- `elysium://search?q=...` — Hybrid organic & compare search
- `elysium://gopher` — Gopher directory browser
- `elysium://wiki` — Built-in search & security guide
- `elysium://dns` — 15-resolver DNS status
- `elysium://shield` — Tracker & ad-blocking shield
- `elysium://pqc` — Post-quantum connection & lock inspector
- `elysium://cookies` — Sealed cookie vault inspector
- `elysium://model` — Live 1+5+55+2 execution trace (Developer Mode)
- `elysium://dnis` — Optional DNIS daemon, Genesis Anchor, guided 6-step BusyBox onboarding & SSH credential pack

## Building & Testing (Android)

### Requirements

- JDK 17+ (JDK 21 recommended) and Android SDK 34
- No Google Play Services required

### Commands

```bash
cd apps/android
./gradlew testDebugUnitTest
./gradlew assembleDebug
./gradlew assembleRelease
```

- Debug APK: `apps/android/app/build/outputs/apk/debug/app-debug.apk`
- Release APK: `apps/android/app/build/outputs/apk/release/app-release-unsigned.apk`

## Server-Side PQC Hosting (ElysiumX² PQC Certbot)

Websites that want to display the ElysiumX² post-quantum Green Lock can deploy **ElysiumX² PQC Certbot** on their server, an open-source server-side wrapper and wizard that automates hybrid post-quantum key provisioning, DNS TXT quorum publishing, endpoint certificate firewalling, and optional IPFS root anchoring. For full server setup instructions, documentation, and the operator Wiki, see [mickpister/elysiumx2-pqc-certbot](https://github.com/mickpister/elysiumx2-pqc-certbot).
