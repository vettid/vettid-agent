# Stock polkit rules, as test fixtures

The `.rules` files that the packages of a stock desktop install of Ubuntu 24.04
(noble) and Fedora 45 put in `/usr/share/polkit-1/rules.d` (or, for the one
file of `polkit-pkla-compat`, `/etc/polkit-1/rules.d`). They are upstream text,
unmodified, extracted from the packages with `dpkg-deb --fsys-tarfile` and
`rpm2cpio`, and are read by `stock_test.go` only. A file that polkit does not
load (it must end in `.rules`) is not here: systemd's
`10-systemd-logind-root-ignore-inhibitors.rules.example`.

One file is read through a link. On a desktop (workstation, silverblue, kde,
kinoite) the `%posttrans` scriptlet of Fedora's `firewalld` 2.5.2-1.fc45 runs
`ln -sf org.fedoraproject.FirewallD1.desktop.rules.choice
/usr/share/polkit-1/rules.d/org.fedoraproject.FirewallD1.rules`: a relative
link with a plain name, in the same folder, made by the scriptlet (the package
payload holds an empty placeholder with that name, mode 000, and the `.choice`
file). On other editions the scriptlet removes the name. The fixture
`fedora-45/firewalld/org.fedoraproject.FirewallD1.desktop.rules.choice` is the
link's target; `stock_test.go` loads its bytes under the link's name, and
`source_linux_test.go` makes the link on disk. The server variant has no rules
file (the scriptlet says "no extra rules choice here (yet)").

Committed are the files of the four desktop sets of `stock_test.go`, and the
three that are not in a desktop set but are on the list of `listed.go`
(Ubuntu arctica-greeter, unity-greeter and polkitd-pkla). Each is a test of the
whitelist (strict: undecided or clear) and of the list (the file is accepted by
its sha256). The other
packages of each distribution that ship a rules file (35 Ubuntu packages in
all, 41 Fedora packages in all) were measured too, and are not kept.

## Files added for the list (not in a desktop set above)

Three more texts are kept because `listed.go` lists them, each collected from a
stock install of the distribution in a VM, unmodified, from the package that owns
the file in `/usr/share/polkit-1/rules.d`:

- `debian-13/gdm3/20-gdm.rules`: gdm3 48.0-2 (Debian 13), sha256 `4b5c4ab8...`.
- `ubuntu-26.04/gnome-initial-setup/20-gnome-initial-setup.rules`:
  gnome-initial-setup 50.0-0ubuntu7.1 (Ubuntu 26.04), sha256 `23c73650...`.
- `fedora-44/gnome-initial-setup/20-gnome-initial-setup.rules`:
  gnome-initial-setup 50.1-1.fc44 (Fedora 44), sha256 `6241e147...`.

`ubuntu-26.04/libmalcontent-common/com.endlessm.ParentalControls.rules` (sha256 `78a56355...`)
is kept as a fixture of the reach question: it uses `subject.system_unit` only as a grant. `fedora-45/gdm/20-gdm.rules` (gdm 51.2-1.fc45) and
`fedora-45/gnome-initial-setup/20-gnome-initial-setup.rules` were already here;
the first's text is the same as Ubuntu 26.04's gdm3 50.3-0ubuntu0.2 and Fedora 44's
gdm 50.3-1.fc44 (sha256 `134e91ed...`). The two `gnome-initial-setup` texts of GNOME
50 and 51 are listed for reaching the process only (they return `auth_admin` under
a group test); the others are listed for both properties (`listed.go`).

## How the sets were found

- Ubuntu: `apt-file search --regexp '^/(usr/share|etc|usr/local/share)/polkit-1/rules.d/'`
  on noble (release pocket, main and universe), then `apt-get download` of each
  package. The set of a desktop is the packages that ship such a file within
  `apt-get -s -o Dir::State::status=<empty file> install kubuntu-desktop`
  (and `ubuntu-desktop`), that is, the dependency and recommends closure from
  an empty system. Seeds that are not dependencies of the metapackage
  (`ubuntu-standard`, the installer's extras) are not in it.
- Fedora 45: `dnf repoquery --whatprovides '/usr/share/polkit-1/rules.d/*'`
  (and `/etc/...`), then `dnf download`. The set of a desktop is the packages
  that ship such a file within
  `dnf --installroot=<empty> install --assumeno @kde-desktop-environment`
  (and `@workstation-product-environment`), default and mandatory members and
  weak dependencies.

## Sets (the packages with a loaded rules file)

- Kubuntu 24.04 (`kubuntu-desktop` 1.451.2): bolt, fwupd, geoclue-2.0,
  network-manager, packagekit, policykit-desktop-privileges, polkitd, systemd.
- Ubuntu 24.04 desktop (`ubuntu-desktop`): the same, and brltty, gamemode-daemon,
  gnome-control-center-data, gnome-initial-setup, gnome-remote-desktop,
  gvfs-backends, sssd-common.
- Fedora 45 KDE (`@kde-desktop-environment`): bolt, brltty, fedora-third-party,
  flatpak, fwupd, geoclue2, kde-settings, NetworkManager, PackageKit,
  plasma-setup, polkit, polkit-pkla-compat, sssd-common, systemd,
  systemd-networkd, upower.
- Fedora 45 Workstation (`@workstation-product-environment`): bolt, brltty,
  dnf5daemon-server-polkit, fedora-third-party, flatpak, fwupd, gamemode, gdm,
  geoclue2, gnome-control-center, gnome-initial-setup, gnome-remote-desktop,
  gvfs, libvirt-daemon-common, malcontent, NetworkManager, PackageKit, polkit,
  polkit-pkla-compat, sssd-common, systemd, systemd-networkd, upower.

## Licenses

Each file is unmodified third-party text, kept here as test input under its
own license terms. None is compiled into, linked with or shipped in the
agent; the repository's AGPL-3.0 does not apply to them and does not
relicense them. Where a file carries a notice the license is the file's. Where
it does not, the entry gives the license metadata of the package (the Debian
copyright file's, or the RPM's License tag) and says so: for a package with
several licenses the metadata doesn't say which covers the file, and the
tag is a list of the Rust dependencies' licenses and is not repeated.

| File | Package | License of the file | Basis |
|---|---|---|---|
| ubuntu-24.04/arctica-greeter/50-org.Arctica-Project.arctica-greeter.rules | arctica-greeter 0.99.5.0-3ubuntu2 | CC-BY-SA-4.0 or GPL-2+ (the package; see its copyright file) | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/bolt/org.freedesktop.bolt.rules | bolt 0.9.7-1 | LGPL-2.1+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/brltty/org.a11y.brlapi.rules | brltty 6.6-4ubuntu5 | LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/fwupd/org.freedesktop.fwupd.rules | fwupd 2.0.20-1ubuntu2~24.04.2 | CC0-1.0;LGPL-2.1-or-later; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/gamemode-daemon/gamemode.rules | gamemode-daemon 1.8.1-2build1 | BSD-3-clause;FSFAP; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/geoclue-2.0/org.freedesktop.GeoClue2.rules | geoclue-2.0 2.7.0-3ubuntu7 | GFDL-NIV-1.1+;GPL-2+;LGPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/gnome-control-center-data/gnome-control-center.rules | gnome-control-center-data 1:46.7-0ubuntu0.24.04.7 | CC0-1.0;Expat;GPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/gnome-initial-setup/20-gnome-initial-setup.rules | gnome-initial-setup 46.3-1ubuntu3~24.04.2 | GPL-2+;public-domain; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/gnome-remote-desktop/20-gnome-remote-desktop.rules | gnome-remote-desktop 46.3-0ubuntu1.2 | GPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/gvfs-backends/org.gtk.vfs.file-operations.rules | gvfs-backends 1.54.4-0ubuntu1~24.04.5 | GPL-2+;GPL-3+;LGPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/network-manager/org.freedesktop.NetworkManager.rules | network-manager 1.46.0-1ubuntu2.9 | GFDL-NIV-1.1+;GPL-2+;LGPL-2.1+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/packagekit/org.freedesktop.packagekit.rules | packagekit 1.2.8-2ubuntu1.5 | FSFAP;GPL-2+;GPL-2+ and LGPL-2.1+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/policykit-desktop-privileges/com.ubuntu.desktop.rules | policykit-desktop-privileges 0.22 | GPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/polkitd/49-ubuntu-admin.rules | polkitd 124-2ubuntu1.24.04.4 | Apache-2.0;Expat;LGPL-2.0+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/polkitd/50-default.rules | polkitd 124-2ubuntu1.24.04.4 | Apache-2.0;Expat;LGPL-2.0+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/polkitd-pkla/49-polkit-pkla-compat.rules | polkitd-pkla 124-2ubuntu1.24.04.4 | Apache-2.0; Expat; LGPL-2.0+ | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/sssd-common/sssd-pcsc.rules | sssd-common 2.9.4-1.1ubuntu6.12 | GPL-3.0-or-later (the package; parts LGPL-3+, LGPL-2.1+, ISC, BSD-3-clause) | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/systemd/systemd-networkd.rules | systemd 255.4-1ubuntu8.19 | LGPL-2.1-or-later | as systemd above (the file says it is part of systemd) |
| ubuntu-24.04/unity-greeter/01-unity-greeter.rules | unity-greeter 24.04.1-0ubuntu1 | GPL-3 | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/firewalld/org.fedoraproject.FirewallD1.desktop.rules.choice | firewalld 2.5.2-1.fc45 | GPL-2.0-or-later | package license metadata; the file has no notice of its own |
| fedora-45/NetworkManager/org.freedesktop.NetworkManager.rules | NetworkManager 1.58.1-4.fc45 | GPL-2.0-or-later AND LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/PackageKit/org.freedesktop.packagekit.rules | PackageKit 1.4.1-2.fc45 | GPL-2.0-or-later AND LGPL-2.1-or-later AND FSFAP | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/bolt/org.freedesktop.bolt.rules | bolt 0.9.11-2.fc45 | LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/brltty/org.a11y.brlapi.rules | brltty 6.9.1-9.fc45 | LGPL-2.0-or-later AND LGPL-2.1-or-later AND GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/dnf5daemon-server-polkit/org.rpm.dnf.v0.rules | dnf5daemon-server-polkit 5.4.10.0-1.fc45 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/fedora-third-party/org.fedoraproject.thirdparty.rules | fedora-third-party 0.11-1.fc45 | MIT | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/flatpak/org.freedesktop.Flatpak.rules | flatpak 1.19.0^really1.18.6-1.fc45 | LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/fwupd/org.freedesktop.fwupd.rules | fwupd 2.1.10-1.fc45 | LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/gamemode/gamemode.rules | gamemode 1.8.2-5.fc45 | BSD-3-Clause | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/gdm/20-gdm.rules | gdm 51.2-1.fc45 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/geoclue2/org.freedesktop.GeoClue2.rules | geoclue2 2.8.2-2.fc45 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/gnome-control-center/gnome-control-center.rules | gnome-control-center 51.2.1-2.fc45 | GPL-2.0-or-later AND CC0-1.0 | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/gnome-initial-setup/20-gnome-initial-setup.rules | gnome-initial-setup 51.1-1.fc45 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/gnome-remote-desktop/20-gnome-remote-desktop.rules | gnome-remote-desktop 51.1-1.fc45 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/gvfs/org.gtk.vfs.file-operations.rules | gvfs 1.62.0-4.fc45 | LGPL-2.0-or-later AND GPL-3.0-only AND MPL-2.0 AND BSD-3-Clause-Sun | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/kde-settings/11-fedora-kde-policy.rules | kde-settings 44.0-1.fc45 | MIT | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/libvirt-daemon-common/50-libvirt.rules | libvirt-daemon-common 12.6.0-4.fc45 | GPL-2.0-or-later AND LGPL-2.1-only AND LGPL-2.1-or-later AND OFL-1.1 | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/malcontent/com.endlessm.ParentalControls.rules | malcontent 0.14.0-8.fc45 | LGPL-2.1-or-later | the notice in the file |
| fedora-45/plasma-setup/plasma-setup-polkit.rules | plasma-setup 6.8.4-2.fc45 | LGPL-2.1-or-later | SPDX-License-Identifier in the file |
| fedora-45/polkit/50-default.rules | polkit 127-5.fc45 | LGPL-2.0-or-later | no notice in the file; the package's License tag (polkit is one project) |
| fedora-45/polkit-pkla-compat/49-polkit-pkla-compat.rules | polkit-pkla-compat 0.1-33.fc45 | LGPL-2.0-or-later | no notice in the file; the package's License tag (one project) |
| fedora-45/sssd-common/sssd-pcsc.rules | sssd-common 2.13.2-2.fc45 | GPL-3.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/sssd-common/sssd-realmd.rules | sssd-common 2.13.2-2.fc45 | GPL-3.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-45/systemd/empower.rules | systemd 262.2-1.fc45 | LGPL-2.1-or-later | no notice in the file; systemd's README: LGPL-2.1-or-later for all code but the exceptions of its LICENSES/README.md, none of which names this file |
| fedora-45/systemd-networkd/systemd-networkd.rules | systemd-networkd 262.2-1.fc45 | LGPL-2.1-or-later | as systemd above (the file says it is part of systemd) |
| debian-13/gdm3/20-gdm.rules | gdm3 48.0-2 | not recorded here: the package's copyright file | no notice in the file; license metadata not re-read for this entry |
| ubuntu-26.04/gnome-initial-setup/20-gnome-initial-setup.rules | gnome-initial-setup 50.0-0ubuntu7.1 | as the 24.04 entry above (GPL-2+) | no notice in the file; license metadata not re-read for this entry |
| fedora-44/gnome-initial-setup/20-gnome-initial-setup.rules | gnome-initial-setup 50.1-1.fc44 | as the Fedora 45 entry (GPL-2.0-or-later) | no notice in the file; license metadata not re-read for this entry |
| ubuntu-26.04/libmalcontent-common/com.endlessm.ParentalControls.rules | libmalcontent-common 0.14.0-0ubuntu1.2 (Ubuntu 26.04) | LGPL-2.1-or-later | the notice in the file |
| fedora-45/upower/org.freedesktop.upower.rules | upower 1.91.6-1.fc45 | GPL-2.0-or-later | the notice in the file |

## sha256sum of each file

```
24aa3870af48cb4168b59e0093df2f6148a015bbf272bc8c79a56b8dfd1058d2 testdata/stock/fedora-45/bolt/org.freedesktop.bolt.rules
f8f1dc555dfc72fd95263e107cd87f44b3d1ce899dbdc0f11b7dfbccaa92a434 testdata/stock/fedora-45/brltty/org.a11y.brlapi.rules
50bc559dd1a0aec638d442ac501fa32d2b5e108e2041fb565acd9b12bda5d3f5 testdata/stock/fedora-45/dnf5daemon-server-polkit/org.rpm.dnf.v0.rules
2f35bdf13bd00f25270c10fdab5fae77993acc21642badaf088e10954962b7d5 testdata/stock/fedora-45/fedora-third-party/org.fedoraproject.thirdparty.rules
1bed8cc29dc779cf137d0a050117ea9c394532e0c71cb70ae2a72a34bd497a28 testdata/stock/fedora-45/flatpak/org.freedesktop.Flatpak.rules
304d1a98c5f5aaefb2ad9e31bb503644cbbac5006b8bdc10b0e3fa450bdda12b testdata/stock/fedora-45/fwupd/org.freedesktop.fwupd.rules
9e12a279a21d11c92a41ccd818edcb9b7c89a162984a6e1ca5609b9bbcbbf989 testdata/stock/fedora-45/gamemode/gamemode.rules
134e91ed394511cda9e7aec31d95922cb4cd268314688ecd06fe4c11b1e9ae62 testdata/stock/fedora-45/gdm/20-gdm.rules
392e205d6b993b8e629c35ddd2307ad8460bd41ff893801028c2e530fe816567 testdata/stock/fedora-45/geoclue2/org.freedesktop.GeoClue2.rules
fcb3039801380fe8b8c37244c12204051698f7edf13b51fc25cb60d2cc64de53 testdata/stock/fedora-45/gnome-control-center/gnome-control-center.rules
97fe618c0987ec5fa08367a9ad934e86cd173be4ef05c4f4f7edebe6df566465 testdata/stock/fedora-45/gnome-initial-setup/20-gnome-initial-setup.rules
9d2c94c73e8aad7bb021eb510a4a0a3803256490422cfda66c2e0588f63f575a testdata/stock/fedora-45/gnome-remote-desktop/20-gnome-remote-desktop.rules
3e7c25bb299fde2e652af6e3d445d33e0d88b47b9867410f75559b78ea7c4dbf testdata/stock/fedora-45/gvfs/org.gtk.vfs.file-operations.rules
8c42c743dd285cb86a6872db69c00269f05bab13a5b85906e7c89553e1c759a9 testdata/stock/fedora-45/kde-settings/11-fedora-kde-policy.rules
18ecc523dec42f91c679143043c9b28ef82eac68d1729a21d371c18eb93f2a18 testdata/stock/fedora-45/libvirt-daemon-common/50-libvirt.rules
d1e5b937101b011b02237670cb5d63cfc4ed662274c0b0b9a4b782c057f09584 testdata/stock/fedora-45/malcontent/com.endlessm.ParentalControls.rules
088713232069609bfc9573bbb1d8cb723963064bb6a6957933db72d0765fe31e testdata/stock/fedora-45/NetworkManager/org.freedesktop.NetworkManager.rules
5adff8c575b1b354ffa35425b4767956e3294c66334cfabffc79567e72f413b8 testdata/stock/fedora-45/PackageKit/org.freedesktop.packagekit.rules
04576635bb9f04c663b72170797a8ebe145acb1f08222b0d5f0443ed82e216a6 testdata/stock/fedora-45/plasma-setup/plasma-setup-polkit.rules
43fb533d3b2c548fd43b4f14b9d1f1a76a33db16d6e88299e1aab21859ec7f7d testdata/stock/fedora-45/polkit-pkla-compat/49-polkit-pkla-compat.rules
4192b104907809623aa7ca4c58e1527da19710bae6278abe96f88d9f2d6430e9 testdata/stock/fedora-45/polkit/50-default.rules
c887e7fea560b591305bfb90cd9e1adad6b39db980dae493b77d8f496a785ead testdata/stock/fedora-45/sssd-common/sssd-pcsc.rules
fb2bcf81da84890c74de32b1f4dd6d829058a43bbef9ae7862b92372efe4ddc0 testdata/stock/fedora-45/sssd-common/sssd-realmd.rules
682272c73e766dfb6e1f45cd6e0773d57e96da4073a329c24d42d261907ba52c testdata/stock/fedora-45/systemd-networkd/systemd-networkd.rules
d9a62ab1ec477a4be1657769dfd194c75d1a07a4357e7717aa19ad5c07c3fc26 testdata/stock/fedora-45/systemd/empower.rules
d0462339afb91caaa9585bf275763fd00e868b52932b4a7d4561c34ea7156515 testdata/stock/fedora-45/upower/org.freedesktop.upower.rules
5d740c23d0f2376355b7f9457ca9b803f77fa25e34d4d5235cb55e6058ba248f testdata/stock/ubuntu-24.04/arctica-greeter/50-org.Arctica-Project.arctica-greeter.rules
16da883b6ec384e0018b7e955efef1726e6470c2b4f72bfc23f9aadbec0709ca testdata/stock/ubuntu-24.04/bolt/org.freedesktop.bolt.rules
f8f1dc555dfc72fd95263e107cd87f44b3d1ce899dbdc0f11b7dfbccaa92a434 testdata/stock/ubuntu-24.04/brltty/org.a11y.brlapi.rules
f78e67e4e002dfd135d5bd8cb8d7b66c174d795316a1cd7bf0f3e021b85ee3a0 testdata/stock/ubuntu-24.04/fwupd/org.freedesktop.fwupd.rules
9e12a279a21d11c92a41ccd818edcb9b7c89a162984a6e1ca5609b9bbcbbf989 testdata/stock/ubuntu-24.04/gamemode-daemon/gamemode.rules
392e205d6b993b8e629c35ddd2307ad8460bd41ff893801028c2e530fe816567 testdata/stock/ubuntu-24.04/geoclue-2.0/org.freedesktop.GeoClue2.rules
e8006001eae0c8beefc6aeeed185d28a260d78e6beeceb3560da4707cbca778d testdata/stock/ubuntu-24.04/gnome-control-center-data/gnome-control-center.rules
e8d930c2f4ef56727ab4e64ebe21c98e3ab7aaf3a4079d15ddc6acf324a5a412 testdata/stock/ubuntu-24.04/gnome-initial-setup/20-gnome-initial-setup.rules
559f983aa50bbea8f4927fa96dc06a4e0f781617495339155b2bd4d077ec4607 testdata/stock/ubuntu-24.04/gnome-remote-desktop/20-gnome-remote-desktop.rules
bad48ec3f61a07480c4f52749f3be5757d70d1fa30caa4ada09cbf20304adc1a testdata/stock/ubuntu-24.04/gvfs-backends/org.gtk.vfs.file-operations.rules
c9c419a58f716c4de1f469a362dbb00745c0d35ae3077857b03168bdd9b06ee0 testdata/stock/ubuntu-24.04/network-manager/org.freedesktop.NetworkManager.rules
06c328a41876929d46dfc8c33cfd963ec5b26f0bbe0d0345ea407ba10b6bc9e5 testdata/stock/ubuntu-24.04/packagekit/org.freedesktop.packagekit.rules
67b040fac7c4bd07e050aca9d7645a5714f9170d14cbd9e8fcd79b2e825c556e testdata/stock/ubuntu-24.04/policykit-desktop-privileges/com.ubuntu.desktop.rules
774575a41c374979902e4d775db9b4eae8f34cd65df690cca490f13a68a544c1 testdata/stock/ubuntu-24.04/polkitd-pkla/49-polkit-pkla-compat.rules
543995005caa05d096b9781b27a48e2369ef61e39a8a52234d2d271b6d0a9c1e testdata/stock/ubuntu-24.04/polkitd/49-ubuntu-admin.rules
29f073ed9a8a6996b62f718e2bec962d5c84d311d23bb874830b4f9887eeabbf testdata/stock/ubuntu-24.04/polkitd/50-default.rules
4e59b69d75db5df9e679b9c6abc7dd9712fa8216cb5c0589a991e70c8ee4f0bf testdata/stock/ubuntu-24.04/sssd-common/sssd-pcsc.rules
f199e386a9297858331b00df07ed0b0ee5fcf4bea67f6c0bccc8a92b7e310bbd testdata/stock/ubuntu-24.04/systemd/systemd-networkd.rules
c2f31790da082bd2afc09206a0785ac92fa18437b59476909828fa9c9f9f9a7b testdata/stock/ubuntu-24.04/unity-greeter/01-unity-greeter.rules
4b5c4ab810923eacab94cefd3bf91661a3ea656e13be9abdc71fc18cdf14fcf9 testdata/stock/debian-13/gdm3/20-gdm.rules
6241e147d107fbc2f786b7149c26abb75185cf9db5d921401e310f78f4e8bced testdata/stock/fedora-44/gnome-initial-setup/20-gnome-initial-setup.rules
23c736505b58fa915009a4bb6fe2b80bd72116b16d90e1993326564edf14a78d testdata/stock/ubuntu-26.04/gnome-initial-setup/20-gnome-initial-setup.rules
78a563551d252afa918f248c46737d40c8049881f997bfb31b7c1a326b63266b testdata/stock/ubuntu-26.04/libmalcontent-common/com.endlessm.ParentalControls.rules
9f54043fa031fafdee3d66f78154f0be99799b5beebf5b65370cc0212209a016  testdata/stock/fedora-45/firewalld/org.fedoraproject.FirewallD1.desktop.rules.choice
```
