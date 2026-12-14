# OpenDKIM 2.11.0~beta2-9.1+local2 for Debian 13 (trixie)

Patch set applied to the Debian `opendkim` 2.11.0~beta2-9.1 source package
on a Debian 13 (trixie) mail server. All six patches are new fixes written
for this build; there is no backport from a released upstream version.

Apply them in order with `patch -p1` after the Debian quilt patches have
been applied (see "Build").

## Fixes

| Patch | Fix | Reference |
|---|---|---|
| `0001-canon-selecthdrs-bounds.patch` | stop before `lhdrs[shcnt]` when `shcnt >= nptrs` (remote OOB write via `h=`) | **CVE-2026-100888**, PR #443 |
| `0002-qp-decode-nul-terminator.patch` | use `q < end` in `dkim_qp_decode` to keep the NUL terminator (OOB read in `dkim_sig_domainok`) | **CVE-2026-100889**, PR #443 |
| `0003-t-test132-qp-truncation.patch` | update the old test expectation for the corrected decoder | test only |
| `0004-dkim-keys-dns-txt-bounds.patch` | stop the TXT character-string copy at the end of the message, reject lengths past RDLENGTH, clamp the resolver-reported answer length | issue #441 / #434 part 1, PR #443 |
| `0005-opendkim-remove-unparseable-ar.patch` | remove an `Authentication-Results` field that `ares_parse()` rejects instead of keeping it | issue #434 part 2, PR #445 |
| `0006-opendkim-identity-alg-report.patch` | parse the AUID domain after the **last** `@` (quoted-string local parts, escaped `@`) and tolerate trailing dots in `d=`/`i=`; omit `header.a` when `a=` was never parsed | **CVE-2026-101277** |

Debian already carries the CVE-2022-48521 fix
(`debian/patches/rev-ares-deletion.patch`); CVE-2020-35766 is a local
test-suite issue and is not relevant here.

## Build (trixie)

The patches are written against the **Debian source tree with its quilt
patches applied**.

```sh
sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
apt-get update
apt-get build-dep -y opendkim
apt-get install -y quilt

mkdir -p ~/cve-build && cd ~/cve-build
apt-get source opendkim
cd opendkim-2.11.0~beta2
quilt push -a

for p in /path/to/debian-2.11.0-local2/patches/*.patch; do
	patch -p1 < "$p" || exit 1
done

sed -i '1s/2\.11\.0~beta2-9\.1/2.11.0~beta2-9.1+local2/' debian/changelog
dpkg-buildpackage -us -uc -b
```

Install and hold:

```sh
sudo dpkg -i libopendkim11_*.deb librbl1_*.deb libvbr2_*.deb \
             opendkim_*.deb opendkim-tools_*.deb
sudo apt-mark hold opendkim opendkim-tools libopendkim11 librbl1 libvbr2
sudo systemctl restart opendkim
sudo postfix reload
```


## Build from upstream develop (non-Debian)

```sh
git clone https://github.com/trusteddomainproject/OpenDKIM
cd OpenDKIM
git checkout develop

git remote add fork https://github.com/ovidiurg/OpenDKIM
git fetch fork security/tag-parser-identity
git merge fork/security/tag-parser-identity

autoreconf -fi
./configure --with-lua --with-unbound
make -j"$(nproc)"
cd libopendkim && make check && cd ..
sudo make install
```

The other fixes (CVE-2026-100888/100889, #441/#434) are carried in the
`security/cve-2026-100888-100889` and `security/ar-unparseable` branches
and are proposed upstream as PR #443 and PR #445. `--with-lua` is needed
for the miltertest-based tests; `./configure --disable-live-testing`
skips tests that query live DNS.

## Validation

- Upstream `develop` suite on the patched branches: **175/175**
  (`libopendkim`), plus `t-test212` **11/11** against the Debian-built
  `+local2` library.
- The milter test `t-verify-ss-no-alg` passes on the patched tree and
  fails on unpatched `develop`: a mismatched `i=` produces no
  `header.a`, a quoted `i=` reports `header.a=rsa-sha256`.
- Behavioural check: a message with `i=user@evil.example` and
  `d=example.com` produced `dkim=permerror` **without** `header.a`; a
  message with `i="x@y"@example.com` reported `header.a=rsa-sha256`.

## Packages

Prebuilt packages: [debian-2.11.0-beta2-9.1-local2-trixie](https://github.com/ovidiurg/OpenDKIM/releases/tag/debian-2.11.0-beta2-9.1-local2-trixie).

The GitHub release carries unsigned amd64 packages built on Debian 13
from the Debian source package plus these patches:

- `opendkim_2.11.0~beta2-9.1+local2_amd64.deb`
- `opendkim-tools_2.11.0~beta2-9.1+local2_amd64.deb`
- `libopendkim11_2.11.0~beta2-9.1+local2_amd64.deb`
- `librbl1_2.11.0~beta2-9.1+local2_amd64.deb`
- `libvbr2_2.11.0~beta2-9.1+local2_amd64.deb`
- debug symbols for the same packages

GitHub replaces `~` with `.` in asset filenames, so the downloaded
OpenDKIM files are named `2.11.0.beta2-9.1+local2_...`; the package
version inside them is still `2.11.0~beta2-9.1+local2`. `SHA256SUMS` lists
the hosted names.

Verify with the attached `SHA256SUMS`. The packages are not signed and are
not a substitute for a Debian security update.
