# Third-Party Notices & Open Source Licenses

Vane DPI (`GPL-3.0-only`) includes third-party software components and native binaries subject to open source license agreements. Full license texts for `GPL-3.0-only` are distributed in [`LICENSE`](LICENSE).

---

## 1. Native Bundled Artifacts

### Zapret (`winws` and `nfqws`) — `v1.6.2`
- **Upstream Project & Source:** [https://github.com/bol-van/zapret/releases/tag/v1.6.2](https://github.com/bol-van/zapret/releases/tag/v1.6.2)
- **License:** GNU General Public License v3.0 (GPL-3.0-or-later)
- **Corresponding Source:** Available from the upstream tagged release above and via the repository provenance record in `docs/security/native-artifact-provenance.md`.

### WinDivert (`WinDivert.dll` and `WinDivert64.sys`) — `v2.2.0`
- **Upstream Project & Source:** [https://github.com/basil00/Divert/releases/tag/v2.2.0](https://github.com/basil00/Divert/releases/tag/v2.2.0)
- **License:** GNU Lesser General Public License v3.0 (LGPL-3.0-or-later) — full text at [https://www.gnu.org/licenses/lgpl-3.0.txt](https://www.gnu.org/licenses/lgpl-3.0.txt)
- **Notice:** Unmodified upstream binaries; users may replace `WinDivert.dll` / `WinDivert64.sys` with compatible LGPL-3.0 builds.

### Cygwin POSIX Emulation Library (`cygwin1.dll`) — `v3.4.6`
- **Upstream Project & Source:** [https://cygwin.com](https://cygwin.com) (Cygwin `3.4.6` source archive)
- **License:** GNU General Public License v3.0 (GPL-3.0-or-later)
- **Corresponding Source:** Available from the Cygwin project source mirrors for release `3.4.6`.

---

## 2. Rust & Node.js Dependencies

All Rust crates and npm dependencies are pinned in `Cargo.lock` and `package-lock.json` and generated SBOMs are published with releases. Dependency licenses include:
- **Permissive:** `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CDLA-Permissive-2.0` (`webpki-roots`, `webpki-root-certs`), `Unicode-3.0`.
- **Weak Copyleft:** `MPL-2.0` (e.g., Rust crates `cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext`, `selectors`, and transitive npm packages documented in the release SBOM). Source code for MPL-2.0 components is available from their respective upstream repositories; no MPL-2.0-covered files are modified by Vane.
