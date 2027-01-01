# Stock polkit rules, as test fixtures

The `.rules` files that the packages of a stock desktop install of Ubuntu 24.04
(noble) and Fedora 45 put in `/usr/share/polkit-1/rules.d` (or, for the one
file of `polkit-pkla-compat`, `/etc/polkit-1/rules.d`). They are upstream text,
unmodified, extracted from the packages with `dpkg-deb --fsys-tarfile` and
`rpm2cpio`, and are read by `stock_test.go`, `stock_desktops_test.go` and a test of `internal/checker` only. A file that polkit does not
load (it must end in `.rules`) is not here, but for one: the target of a link
(see "The six desktops of the real pass"), systemd's
`10-systemd-logind-root-ignore-inhibitors.rules.example` of Ubuntu 26.04. The
same file of Fedora 44 and 45 is not kept.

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
| almalinux-10/NetworkManager/org.freedesktop.NetworkManager.rules | NetworkManager 1.58.0-4.el10_3 | GPL-2.0-or-later AND LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| almalinux-10/fwupd/org.freedesktop.fwupd.rules | fwupd 2.1.6-1.el10 | LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| almalinux-10/polkit/50-default.rules | polkit 125-6.el10 | LGPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| almalinux-10/sssd-common/sssd-pcsc.rules | sssd-common 2.13.1-3.el10_3 | GPL-3.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| almalinux-10/sssd-common/sssd-realmd.rules | sssd-common 2.13.1-3.el10_3 | GPL-3.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/bolt/org.freedesktop.bolt.rules | bolt 0.9.8-1+b1 | LGPL-2.1+; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/flatpak/org.freedesktop.Flatpak.rules | flatpak 1.16.6-1~deb13u4 | LGPL-2+ and LGPL-2.1+;bzip2-1.0.6;LGPL-2.1+;LGPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/fwupd/org.freedesktop.fwupd.rules | fwupd 2.0.20-1~deb13u1 | LGPL-2.1-or-later;CC0-1.0; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/geoclue-2.0/org.freedesktop.GeoClue2.rules | geoclue-2.0 2.7.2-2 | GPL-2+;GFDL-NIV-1.1+;LGPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/gnome-control-center-data/gnome-control-center.rules | gnome-control-center-data 1:48.4-1~deb13u1 | GPL-2+ and GPL-3+ and LGPL-2.1+ and LGPL-2+ and Expat and CC0-1.0;tzdb-public-domain;GPL-2+;GPL-3+;Expat;LGPL-2+;LGPL-2.1+;CC0-1.0; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/gnome-remote-desktop/20-gnome-remote-desktop.rules | gnome-remote-desktop 48.1-4 | GPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/gvfs-backends/org.gtk.vfs.file-operations.rules | gvfs-backends 1.57.2-2+deb13u1 | LGPL-2+;GPL-3+;GPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/libvirt-daemon-common/60-libvirt.rules | libvirt-daemon-common 11.3.0-3+deb13u3 | LGPL-2.1+;GPL-3.0+;AS-IS-I;GPL-2.0+;SIL-1.1;GPL-2.0+ or BSD-3-clause;BSD-3-Clause; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/malcontent/com.endlessm.ParentalControls.rules | malcontent 0.13.0-2+deb13u1 | LGPL-2.1-or-later | the notice in the file |
| debian-13/network-manager/org.freedesktop.NetworkManager.rules | network-manager 1.52.1-1 | GPL-2+;LGPL-2.1+;GFDL-NIV-1.1+; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/packagekit/org.freedesktop.packagekit.rules | packagekit 1.3.1-1+deb13u1 | GPL-2+ and LGPL-2.1+;GPL-2+;LGPL-2.1+;FSFAP; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/polkitd/50-default.rules | polkitd 126-2 | LGPL-2.0+ and Expat;LGPL-2.0+;Expat; | no notice in the file; the package's license metadata (not tied to this file) |
| debian-13/systemd/systemd-networkd.rules | systemd 257.13-1~deb13u1 | LGPL-2.1-or-later | as systemd above (the file says it is part of systemd) |
| fedora-44/NetworkManager/org.freedesktop.NetworkManager.rules | NetworkManager 1.56.0-1.fc44 | GPL-2.0-or-later AND LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/PackageKit/org.freedesktop.packagekit.rules | PackageKit 1.4.0-3.fc44 | GPL-2.0-or-later AND LGPL-2.1-or-later AND FSFAP | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/bolt/org.freedesktop.bolt.rules | bolt 0.9.11-1.fc44 | LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/brltty/org.a11y.brlapi.rules | brltty 6.8-8.fc44 | LGPL-2.0-or-later AND LGPL-2.1-or-later AND GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/dnf5daemon-server-polkit/org.rpm.dnf.v0.rules | dnf5daemon-server-polkit 5.4.8.0-2.fc44 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/fedora-third-party/org.fedoraproject.thirdparty.rules | fedora-third-party 0.10-16.fc44 | MIT | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/flatpak/org.freedesktop.Flatpak.rules | flatpak 1.18.4-1.fc44 | LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/fwupd/org.freedesktop.fwupd.rules | fwupd 2.1.9-1.fc44 | LGPL-2.1-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/gamemode/gamemode.rules | gamemode 1.8.2-4.fc44 | BSD-3-Clause | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/gdm/20-gdm.rules | gdm 50.3-1.fc44 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/geoclue2/org.freedesktop.GeoClue2.rules | geoclue2 2.8.2-1.fc44 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/gnome-control-center/gnome-control-center.rules | gnome-control-center 50.4-1.fc44 | GPL-2.0-or-later AND CC0-1.0 | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/gnome-remote-desktop/20-gnome-remote-desktop.rules | gnome-remote-desktop 50.2-2.fc44 | GPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/gvfs/org.gtk.vfs.file-operations.rules | gvfs 1.60.3-1.fc44 | LGPL-2.0-or-later AND GPL-3.0-only AND MPL-2.0 AND BSD-3-Clause-Sun | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/libvirt-daemon-common/50-libvirt.rules | libvirt-daemon-common 12.0.0-6.fc44 | GPL-2.0-or-later AND LGPL-2.1-only AND LGPL-2.1-or-later AND OFL-1.1 | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/malcontent/com.endlessm.ParentalControls.rules | malcontent 0.14.0-1.fc44 | LGPL-2.1-or-later | the notice in the file |
| fedora-44/polkit-pkla-compat/49-polkit-pkla-compat.rules | polkit-pkla-compat 0.1-32.fc44 | LGPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/polkit/50-default.rules | polkit 127-2.fc44.2 | LGPL-2.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/sssd-common/sssd-pcsc.rules | sssd-common 2.12.0-4.fc44 | GPL-3.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/sssd-common/sssd-realmd.rules | sssd-common 2.12.0-4.fc44 | GPL-3.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| fedora-44/systemd-networkd/systemd-networkd.rules | systemd-networkd 259.5-1.fc44 | LGPL-2.1-or-later | as systemd above (the file says it is part of systemd) |
| fedora-44/systemd/empower.rules | systemd 259.5-1.fc44 | LGPL-2.1-or-later | no notice in the file; systemd's README: LGPL-2.1-or-later for all code but the exceptions of its LICENSES/README.md, none of which names this file |
| fedora-44/upower/org.freedesktop.upower.rules | upower 1.91.5-1.fc44 | GPL-2.0-or-later | the notice in the file |
| fedora-45/sssd-common-2.13.1-7.fc45/sssd-pcsc.rules | sssd-common 2.13.1-7.fc45 | GPL-3.0-or-later | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/flatpak/org.freedesktop.Flatpak.rules | flatpak 1.14.6-1ubuntu0.1 | LGPL-2+ and LGPL-2.1+;Autoconf-permissive;GPL-2+ with Autoconf exception;bzip2-1.0.6;LGPL-2.1+;LGPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-24.04/libvirt-daemon-system/60-libvirt.rules | libvirt-daemon-system 10.0.0-2ubuntu8.20 | LGPL-2.1+;GPL-3.0+;AS-IS-I;GPL-2.0+;SIL-1.1;GPL-2.0+ or BSD-3-clause;BSD-3-Clause; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/bolt/org.freedesktop.bolt.rules | bolt 0.9.10-1 | LGPL-2.1+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/brltty/org.a11y.brlapi.rules | brltty 6.7-1ubuntu6 | as the 24.04 entry above (LGPL-2.1-or-later) | no notice in the file; license metadata not re-read for this entry |
| ubuntu-26.04/flatpak/org.freedesktop.Flatpak.rules | flatpak 1.16.6-1 | LGPL-2+ and LGPL-2.1+;bzip2-1.0.6;LGPL-2.1+;LGPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/fwupd/org.freedesktop.fwupd.rules | fwupd 2.1.6-3ubuntu4~26.04.1 | LGPL-2.1-or-later;CC0-1.0; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/gamemode-daemon/gamemode.rules | gamemode-daemon 1.8.2-2build1 | BSD-3-clause;FSFAP; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/gdm3/20-gdm.rules | gdm3 50.3-0ubuntu0.2 | not recorded here: the package's copyright file | no notice in the file; license metadata not re-read for this entry |
| ubuntu-26.04/geoclue-2.0/org.freedesktop.GeoClue2.rules | geoclue-2.0 2.7.2-2ubuntu3 | GPL-2+;GFDL-NIV-1.1+;LGPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/gnome-control-center-data/gnome-control-center.rules | gnome-control-center-data 1:50.3-0ubuntu0.3 | GPL-2+ and GPL-3+ and LGPL-2.1+ and LGPL-2+ and Expat and CC0-1.0;tzdb-public-domain;GPL-2+;GPL-3+;Expat;LGPL-2+;LGPL-2.1+;CC0-1.0; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/gnome-remote-desktop/20-gnome-remote-desktop.rules | gnome-remote-desktop 50.2-0ubuntu0.1 | GPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/gvfs-backends/org.gtk.vfs.file-operations.rules | gvfs-backends 1.60.0-1ubuntu0.2 | LGPL-2+;GPL-3+;GPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/libvirt-daemon-common/60-libvirt.rules | libvirt-daemon-common 12.0.0-1ubuntu5.7 | LGPL-2.1+;GPL-3.0+;AS-IS-I;GPL-2.0+;SIL-1.1;GPL-2.0+ or BSD-3-clause;BSD-3-Clause; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/network-manager/org.freedesktop.NetworkManager.rules | network-manager 1.54.3-2ubuntu3.2 | GPL-2+;LGPL-2.1+;GFDL-NIV-1.1+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/packagekit/org.freedesktop.packagekit.rules | packagekit 1.3.4-3ubuntu1.2 | GPL-2+ and LGPL-2.1+;GPL-2+;LGPL-2.1+;FSFAP; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/policykit-desktop-privileges/com.ubuntu.desktop.rules | policykit-desktop-privileges 0.22build1 | GPL-2+; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/polkitd/49-ubuntu-admin.rules | polkitd 127-2ubuntu1.1 | LGPL-2.0+ and Expat;LGPL-2.0+;Expat; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/polkitd/50-default.rules | polkitd 127-2ubuntu1.1 | LGPL-2.0+ and Expat;LGPL-2.0+;Expat; | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/sssd-common/sssd-pcsc.rules | sssd-common 2.12.0-1ubuntu5.8 | LGPL3 or later - see `/usr/share/common-licenses/LGPL-3'.;LGPL (v2.1 or later);ISC;BSD (3 clause); | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/sssd-common/sssd-realmd.rules | sssd-common 2.12.0-1ubuntu5.8 | LGPL3 or later - see `/usr/share/common-licenses/LGPL-3'.;LGPL (v2.1 or later);ISC;BSD (3 clause); | no notice in the file; the package's license metadata (not tied to this file) |
| ubuntu-26.04/systemd/10-systemd-logind-root-ignore-inhibitors.rules.example | systemd 259.9-0ubuntu0.1 | MIT-0 (its SPDX line) | the notice in the file |
| ubuntu-26.04/systemd/empower.rules | systemd 259.9-0ubuntu0.1 | LGPL-2.1-or-later | no notice in the file; systemd's README: LGPL-2.1-or-later for all code but the exceptions of its LICENSES/README.md, none of which names this file |
| ubuntu-26.04/systemd/systemd-networkd.rules | systemd 259.9-0ubuntu0.1 | LGPL-2.1-or-later | as systemd above (the file says it is part of systemd) |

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
088713232069609bfc9573bbb1d8cb723963064bb6a6957933db72d0765fe31e testdata/stock/almalinux-10/NetworkManager/org.freedesktop.NetworkManager.rules
772f93e3288f17e8a866aa58e0068f8f1c0af876e7058b0dddcf8d75c9e59ce1 testdata/stock/almalinux-10/fwupd/org.freedesktop.fwupd.rules
4192b104907809623aa7ca4c58e1527da19710bae6278abe96f88d9f2d6430e9 testdata/stock/almalinux-10/polkit/50-default.rules
c887e7fea560b591305bfb90cd9e1adad6b39db980dae493b77d8f496a785ead testdata/stock/almalinux-10/sssd-common/sssd-pcsc.rules
fb2bcf81da84890c74de32b1f4dd6d829058a43bbef9ae7862b92372efe4ddc0 testdata/stock/almalinux-10/sssd-common/sssd-realmd.rules
16da883b6ec384e0018b7e955efef1726e6470c2b4f72bfc23f9aadbec0709ca testdata/stock/debian-13/bolt/org.freedesktop.bolt.rules
14da68d2c186a89774cd683a28407cf04c98b594e680596005c5ab2515fb762e testdata/stock/debian-13/flatpak/org.freedesktop.Flatpak.rules
f78e67e4e002dfd135d5bd8cb8d7b66c174d795316a1cd7bf0f3e021b85ee3a0 testdata/stock/debian-13/fwupd/org.freedesktop.fwupd.rules
392e205d6b993b8e629c35ddd2307ad8460bd41ff893801028c2e530fe816567 testdata/stock/debian-13/geoclue-2.0/org.freedesktop.GeoClue2.rules
e8006001eae0c8beefc6aeeed185d28a260d78e6beeceb3560da4707cbca778d testdata/stock/debian-13/gnome-control-center-data/gnome-control-center.rules
559f983aa50bbea8f4927fa96dc06a4e0f781617495339155b2bd4d077ec4607 testdata/stock/debian-13/gnome-remote-desktop/20-gnome-remote-desktop.rules
bad48ec3f61a07480c4f52749f3be5757d70d1fa30caa4ada09cbf20304adc1a testdata/stock/debian-13/gvfs-backends/org.gtk.vfs.file-operations.rules
18ecc523dec42f91c679143043c9b28ef82eac68d1729a21d371c18eb93f2a18 testdata/stock/debian-13/libvirt-daemon-common/60-libvirt.rules
0bae11b16dc4729f0b4f7b0122d4f224069ee20d3282f1555fc5d4504497d70b testdata/stock/debian-13/malcontent/com.endlessm.ParentalControls.rules
c9c419a58f716c4de1f469a362dbb00745c0d35ae3077857b03168bdd9b06ee0 testdata/stock/debian-13/network-manager/org.freedesktop.NetworkManager.rules
06c328a41876929d46dfc8c33cfd963ec5b26f0bbe0d0345ea407ba10b6bc9e5 testdata/stock/debian-13/packagekit/org.freedesktop.packagekit.rules
29f073ed9a8a6996b62f718e2bec962d5c84d311d23bb874830b4f9887eeabbf testdata/stock/debian-13/polkitd/50-default.rules
f199e386a9297858331b00df07ed0b0ee5fcf4bea67f6c0bccc8a92b7e310bbd testdata/stock/debian-13/systemd/systemd-networkd.rules
088713232069609bfc9573bbb1d8cb723963064bb6a6957933db72d0765fe31e testdata/stock/fedora-44/NetworkManager/org.freedesktop.NetworkManager.rules
5adff8c575b1b354ffa35425b4767956e3294c66334cfabffc79567e72f413b8 testdata/stock/fedora-44/PackageKit/org.freedesktop.packagekit.rules
24aa3870af48cb4168b59e0093df2f6148a015bbf272bc8c79a56b8dfd1058d2 testdata/stock/fedora-44/bolt/org.freedesktop.bolt.rules
f8f1dc555dfc72fd95263e107cd87f44b3d1ce899dbdc0f11b7dfbccaa92a434 testdata/stock/fedora-44/brltty/org.a11y.brlapi.rules
50bc559dd1a0aec638d442ac501fa32d2b5e108e2041fb565acd9b12bda5d3f5 testdata/stock/fedora-44/dnf5daemon-server-polkit/org.rpm.dnf.v0.rules
2f35bdf13bd00f25270c10fdab5fae77993acc21642badaf088e10954962b7d5 testdata/stock/fedora-44/fedora-third-party/org.fedoraproject.thirdparty.rules
1bed8cc29dc779cf137d0a050117ea9c394532e0c71cb70ae2a72a34bd497a28 testdata/stock/fedora-44/flatpak/org.freedesktop.Flatpak.rules
304d1a98c5f5aaefb2ad9e31bb503644cbbac5006b8bdc10b0e3fa450bdda12b testdata/stock/fedora-44/fwupd/org.freedesktop.fwupd.rules
9e12a279a21d11c92a41ccd818edcb9b7c89a162984a6e1ca5609b9bbcbbf989 testdata/stock/fedora-44/gamemode/gamemode.rules
134e91ed394511cda9e7aec31d95922cb4cd268314688ecd06fe4c11b1e9ae62 testdata/stock/fedora-44/gdm/20-gdm.rules
392e205d6b993b8e629c35ddd2307ad8460bd41ff893801028c2e530fe816567 testdata/stock/fedora-44/geoclue2/org.freedesktop.GeoClue2.rules
fcb3039801380fe8b8c37244c12204051698f7edf13b51fc25cb60d2cc64de53 testdata/stock/fedora-44/gnome-control-center/gnome-control-center.rules
4cbe3c8b9fac5eb9d5eb7a32b7f0e57bdbcf460fde7bc1994d3746ad46a8a446 testdata/stock/fedora-44/gnome-remote-desktop/20-gnome-remote-desktop.rules
3e7c25bb299fde2e652af6e3d445d33e0d88b47b9867410f75559b78ea7c4dbf testdata/stock/fedora-44/gvfs/org.gtk.vfs.file-operations.rules
18ecc523dec42f91c679143043c9b28ef82eac68d1729a21d371c18eb93f2a18 testdata/stock/fedora-44/libvirt-daemon-common/50-libvirt.rules
d1e5b937101b011b02237670cb5d63cfc4ed662274c0b0b9a4b782c057f09584 testdata/stock/fedora-44/malcontent/com.endlessm.ParentalControls.rules
43fb533d3b2c548fd43b4f14b9d1f1a76a33db16d6e88299e1aab21859ec7f7d testdata/stock/fedora-44/polkit-pkla-compat/49-polkit-pkla-compat.rules
4192b104907809623aa7ca4c58e1527da19710bae6278abe96f88d9f2d6430e9 testdata/stock/fedora-44/polkit/50-default.rules
aa07dbae7abe641bcaec03c5b04da0695a4a49f2d01e486b4c5de61819ebcb70 testdata/stock/fedora-44/sssd-common/sssd-pcsc.rules
fb2bcf81da84890c74de32b1f4dd6d829058a43bbef9ae7862b92372efe4ddc0 testdata/stock/fedora-44/sssd-common/sssd-realmd.rules
f199e386a9297858331b00df07ed0b0ee5fcf4bea67f6c0bccc8a92b7e310bbd testdata/stock/fedora-44/systemd-networkd/systemd-networkd.rules
d9a62ab1ec477a4be1657769dfd194c75d1a07a4357e7717aa19ad5c07c3fc26 testdata/stock/fedora-44/systemd/empower.rules
1aa33227c8c09f21c970bb7b3db03fc10710419d7b4b2aa923762dccf38d4633 testdata/stock/fedora-44/upower/org.freedesktop.upower.rules
aa07dbae7abe641bcaec03c5b04da0695a4a49f2d01e486b4c5de61819ebcb70 testdata/stock/fedora-45/sssd-common-2.13.1-7.fc45/sssd-pcsc.rules
14da68d2c186a89774cd683a28407cf04c98b594e680596005c5ab2515fb762e testdata/stock/ubuntu-24.04/flatpak/org.freedesktop.Flatpak.rules
18ecc523dec42f91c679143043c9b28ef82eac68d1729a21d371c18eb93f2a18 testdata/stock/ubuntu-24.04/libvirt-daemon-system/60-libvirt.rules
16da883b6ec384e0018b7e955efef1726e6470c2b4f72bfc23f9aadbec0709ca testdata/stock/ubuntu-26.04/bolt/org.freedesktop.bolt.rules
f8f1dc555dfc72fd95263e107cd87f44b3d1ce899dbdc0f11b7dfbccaa92a434 testdata/stock/ubuntu-26.04/brltty/org.a11y.brlapi.rules
14da68d2c186a89774cd683a28407cf04c98b594e680596005c5ab2515fb762e testdata/stock/ubuntu-26.04/flatpak/org.freedesktop.Flatpak.rules
b820598196f1c1b0a7b61aa5922bb0ea082d12c2491a1dc7b694b4a9e4f5e433 testdata/stock/ubuntu-26.04/fwupd/org.freedesktop.fwupd.rules
9e12a279a21d11c92a41ccd818edcb9b7c89a162984a6e1ca5609b9bbcbbf989 testdata/stock/ubuntu-26.04/gamemode-daemon/gamemode.rules
134e91ed394511cda9e7aec31d95922cb4cd268314688ecd06fe4c11b1e9ae62 testdata/stock/ubuntu-26.04/gdm3/20-gdm.rules
392e205d6b993b8e629c35ddd2307ad8460bd41ff893801028c2e530fe816567 testdata/stock/ubuntu-26.04/geoclue-2.0/org.freedesktop.GeoClue2.rules
5f30be9940b0b224d137fb89a56df6dd655ec2bd0accd8f3b4ee9ee55fe27bcb testdata/stock/ubuntu-26.04/gnome-control-center-data/gnome-control-center.rules
4cbe3c8b9fac5eb9d5eb7a32b7f0e57bdbcf460fde7bc1994d3746ad46a8a446 testdata/stock/ubuntu-26.04/gnome-remote-desktop/20-gnome-remote-desktop.rules
bad48ec3f61a07480c4f52749f3be5757d70d1fa30caa4ada09cbf20304adc1a testdata/stock/ubuntu-26.04/gvfs-backends/org.gtk.vfs.file-operations.rules
18ecc523dec42f91c679143043c9b28ef82eac68d1729a21d371c18eb93f2a18 testdata/stock/ubuntu-26.04/libvirt-daemon-common/60-libvirt.rules
c9c419a58f716c4de1f469a362dbb00745c0d35ae3077857b03168bdd9b06ee0 testdata/stock/ubuntu-26.04/network-manager/org.freedesktop.NetworkManager.rules
d22e59e890fd6726eaf02aded197fdc40da11bbc11fc2184d581e14e0a0437e6 testdata/stock/ubuntu-26.04/packagekit/org.freedesktop.packagekit.rules
67b040fac7c4bd07e050aca9d7645a5714f9170d14cbd9e8fcd79b2e825c556e testdata/stock/ubuntu-26.04/policykit-desktop-privileges/com.ubuntu.desktop.rules
543995005caa05d096b9781b27a48e2369ef61e39a8a52234d2d271b6d0a9c1e testdata/stock/ubuntu-26.04/polkitd/49-ubuntu-admin.rules
29f073ed9a8a6996b62f718e2bec962d5c84d311d23bb874830b4f9887eeabbf testdata/stock/ubuntu-26.04/polkitd/50-default.rules
aa07dbae7abe641bcaec03c5b04da0695a4a49f2d01e486b4c5de61819ebcb70 testdata/stock/ubuntu-26.04/sssd-common/sssd-pcsc.rules
fb2bcf81da84890c74de32b1f4dd6d829058a43bbef9ae7862b92372efe4ddc0 testdata/stock/ubuntu-26.04/sssd-common/sssd-realmd.rules
0dcb4cdb6a4b43f23c4dc798e729ab605c3c0c470fe1c90f2db6351e4ae47418 testdata/stock/ubuntu-26.04/systemd/10-systemd-logind-root-ignore-inhibitors.rules.example
d9a62ab1ec477a4be1657769dfd194c75d1a07a4357e7717aa19ad5c07c3fc26 testdata/stock/ubuntu-26.04/systemd/empower.rules
682272c73e766dfb6e1f45cd6e0773d57e96da4073a329c24d42d261907ba52c testdata/stock/ubuntu-26.04/systemd/systemd-networkd.rules
```

## The six desktops of the real pass

Six stock installs in VMs were read as polkitd reads them: every entry of the four
`rules.d` folders, with its owning package and version and the sha256 of its bytes. Each loaded file is a fixture (`stock_desktops_test.go` reads the table
below as its own list and checks the count of each desktop). A name that polkit does not load (not ending in `.rules`) is not in the tables:
systemd's `10-systemd-logind-root-ignore-inhibitors.rules.example` (Ubuntu 26.04, Fedora 44, Fedora 45) and Fedora's `org.fedoraproject.FirewallD1.desktop.rules.choice`
(Fedora 44 and 45; these images have no link to it, so no `org.fedoraproject.FirewallD1.rules` is loaded). Every loaded file is owned by a package. The pass added 64 `.rules` fixtures and one `.example` (the link's target), 65 files; the others were already here.
Where a fixture already existed with other bytes (`sssd-pcsc.rules` of the Fedora 45 package, an earlier version), the new text is under a folder named with the package version.
On Ubuntu 26.04 `10-systemd-logind-root-ignore-inhibitors.rules` is a link (package `systemd`) to `10-systemd-logind-root-ignore-inhibitors.rules.example`, in the same folder:
its target's bytes are the fixture `ubuntu-26.04/systemd/10-systemd-logind-root-ignore-inhibitors.rules.example`, loaded under the link's name.

### Ubuntu 26.04: Ubuntu 26.04.1 LTS (23 loaded files)

| folder | name | package | version | sha256 | fixture |
|---|---|---|---|---|---|
| `/usr/share` | `10-systemd-logind-root-ignore-inhibitors.rules` (link) | systemd | 259.9-0ubuntu0.1 | `0dcb4cdb` | `ubuntu-26.04/systemd/10-systemd-logind-root-ignore-inhibitors.rules.example` |
| `/usr/share` | `20-gdm.rules` | gdm3 | 50.3-0ubuntu0.2 | `134e91ed` | `ubuntu-26.04/gdm3/20-gdm.rules` |
| `/usr/share` | `20-gnome-initial-setup.rules` | gnome-initial-setup | 50.0-0ubuntu7.1 | `23c73650` | `ubuntu-26.04/gnome-initial-setup/20-gnome-initial-setup.rules` |
| `/usr/share` | `20-gnome-remote-desktop.rules` | gnome-remote-desktop | 50.2-0ubuntu0.1 | `4cbe3c8b` | `ubuntu-26.04/gnome-remote-desktop/20-gnome-remote-desktop.rules` |
| `/usr/share` | `49-ubuntu-admin.rules` | polkitd | 127-2ubuntu1.1 | `54399500` | `ubuntu-26.04/polkitd/49-ubuntu-admin.rules` |
| `/usr/share` | `50-default.rules` | polkitd | 127-2ubuntu1.1 | `29f073ed` | `ubuntu-26.04/polkitd/50-default.rules` |
| `/usr/share` | `60-libvirt.rules` | libvirt-daemon-common | 12.0.0-1ubuntu5.7 | `18ecc523` | `ubuntu-26.04/libvirt-daemon-common/60-libvirt.rules` |
| `/usr/share` | `com.endlessm.ParentalControls.rules` | libmalcontent-common | 0.14.0-0ubuntu1.2 | `78a56355` | `ubuntu-26.04/libmalcontent-common/com.endlessm.ParentalControls.rules` |
| `/usr/share` | `com.ubuntu.desktop.rules` | policykit-desktop-privileges | 0.22build1 | `67b040fa` | `ubuntu-26.04/policykit-desktop-privileges/com.ubuntu.desktop.rules` |
| `/usr/share` | `empower.rules` | systemd | 259.9-0ubuntu0.1 | `d9a62ab1` | `ubuntu-26.04/systemd/empower.rules` |
| `/usr/share` | `gamemode.rules` | gamemode-daemon | 1.8.2-2build1 | `9e12a279` | `ubuntu-26.04/gamemode-daemon/gamemode.rules` |
| `/usr/share` | `gnome-control-center.rules` | gnome-control-center-data | 1:50.3-0ubuntu0.3 | `5f30be99` | `ubuntu-26.04/gnome-control-center-data/gnome-control-center.rules` |
| `/usr/share` | `org.a11y.brlapi.rules` | brltty | 6.7-1ubuntu6 | `f8f1dc55` | `ubuntu-26.04/brltty/org.a11y.brlapi.rules` |
| `/usr/share` | `org.freedesktop.Flatpak.rules` | flatpak | 1.16.6-1 | `14da68d2` | `ubuntu-26.04/flatpak/org.freedesktop.Flatpak.rules` |
| `/usr/share` | `org.freedesktop.GeoClue2.rules` | geoclue-2.0 | 2.7.2-2ubuntu3 | `392e205d` | `ubuntu-26.04/geoclue-2.0/org.freedesktop.GeoClue2.rules` |
| `/usr/share` | `org.freedesktop.NetworkManager.rules` | network-manager | 1.54.3-2ubuntu3.2 | `c9c419a5` | `ubuntu-26.04/network-manager/org.freedesktop.NetworkManager.rules` |
| `/usr/share` | `org.freedesktop.bolt.rules` | bolt | 0.9.10-1 | `16da883b` | `ubuntu-26.04/bolt/org.freedesktop.bolt.rules` |
| `/usr/share` | `org.freedesktop.fwupd.rules` | fwupd | 2.1.6-3ubuntu4~26.04.1 | `b8205981` | `ubuntu-26.04/fwupd/org.freedesktop.fwupd.rules` |
| `/usr/share` | `org.freedesktop.packagekit.rules` | packagekit | 1.3.4-3ubuntu1.2 | `d22e59e8` | `ubuntu-26.04/packagekit/org.freedesktop.packagekit.rules` |
| `/usr/share` | `org.gtk.vfs.file-operations.rules` | gvfs-backends | 1.60.0-1ubuntu0.2 | `bad48ec3` | `ubuntu-26.04/gvfs-backends/org.gtk.vfs.file-operations.rules` |
| `/usr/share` | `sssd-pcsc.rules` | sssd-common | 2.12.0-1ubuntu5.8 | `aa07dbae` | `ubuntu-26.04/sssd-common/sssd-pcsc.rules` |
| `/usr/share` | `sssd-realmd.rules` | sssd-common | 2.12.0-1ubuntu5.8 | `fb2bcf81` | `ubuntu-26.04/sssd-common/sssd-realmd.rules` |
| `/usr/share` | `systemd-networkd.rules` | systemd | 259.9-0ubuntu0.1 | `682272c7` | `ubuntu-26.04/systemd/systemd-networkd.rules` |

### Fedora 44: Fedora Linux 44 (Cloud Edition) (24 loaded files)

| folder | name | package | version | sha256 | fixture |
|---|---|---|---|---|---|
| `/etc` | `49-polkit-pkla-compat.rules` | polkit-pkla-compat | 0.1-32.fc44 | `43fb533d` | `fedora-44/polkit-pkla-compat/49-polkit-pkla-compat.rules` |
| `/usr/share` | `20-gdm.rules` | gdm | 50.3-1.fc44 | `134e91ed` | `fedora-44/gdm/20-gdm.rules` |
| `/usr/share` | `20-gnome-initial-setup.rules` | gnome-initial-setup | 50.1-1.fc44 | `6241e147` | `fedora-44/gnome-initial-setup/20-gnome-initial-setup.rules` |
| `/usr/share` | `20-gnome-remote-desktop.rules` | gnome-remote-desktop | 50.2-2.fc44 | `4cbe3c8b` | `fedora-44/gnome-remote-desktop/20-gnome-remote-desktop.rules` |
| `/usr/share` | `50-default.rules` | polkit | 127-2.fc44.2 | `4192b104` | `fedora-44/polkit/50-default.rules` |
| `/usr/share` | `50-libvirt.rules` | libvirt-daemon-common | 12.0.0-6.fc44 | `18ecc523` | `fedora-44/libvirt-daemon-common/50-libvirt.rules` |
| `/usr/share` | `com.endlessm.ParentalControls.rules` | malcontent | 0.14.0-1.fc44 | `d1e5b937` | `fedora-44/malcontent/com.endlessm.ParentalControls.rules` |
| `/usr/share` | `empower.rules` | systemd | 259.5-1.fc44 | `d9a62ab1` | `fedora-44/systemd/empower.rules` |
| `/usr/share` | `gamemode.rules` | gamemode | 1.8.2-4.fc44 | `9e12a279` | `fedora-44/gamemode/gamemode.rules` |
| `/usr/share` | `gnome-control-center.rules` | gnome-control-center | 50.4-1.fc44 | `fcb30398` | `fedora-44/gnome-control-center/gnome-control-center.rules` |
| `/usr/share` | `org.a11y.brlapi.rules` | brltty | 6.8-8.fc44 | `f8f1dc55` | `fedora-44/brltty/org.a11y.brlapi.rules` |
| `/usr/share` | `org.fedoraproject.thirdparty.rules` | fedora-third-party | 0.10-16.fc44 | `2f35bdf1` | `fedora-44/fedora-third-party/org.fedoraproject.thirdparty.rules` |
| `/usr/share` | `org.freedesktop.bolt.rules` | bolt | 0.9.11-1.fc44 | `24aa3870` | `fedora-44/bolt/org.freedesktop.bolt.rules` |
| `/usr/share` | `org.freedesktop.Flatpak.rules` | flatpak | 1.18.4-1.fc44 | `1bed8cc2` | `fedora-44/flatpak/org.freedesktop.Flatpak.rules` |
| `/usr/share` | `org.freedesktop.fwupd.rules` | fwupd | 2.1.9-1.fc44 | `304d1a98` | `fedora-44/fwupd/org.freedesktop.fwupd.rules` |
| `/usr/share` | `org.freedesktop.GeoClue2.rules` | geoclue2 | 2.8.2-1.fc44 | `392e205d` | `fedora-44/geoclue2/org.freedesktop.GeoClue2.rules` |
| `/usr/share` | `org.freedesktop.NetworkManager.rules` | NetworkManager | 1.56.0-1.fc44 | `08871323` | `fedora-44/NetworkManager/org.freedesktop.NetworkManager.rules` |
| `/usr/share` | `org.freedesktop.packagekit.rules` | PackageKit | 1.4.0-3.fc44 | `5adff8c5` | `fedora-44/PackageKit/org.freedesktop.packagekit.rules` |
| `/usr/share` | `org.freedesktop.upower.rules` | upower | 1.91.5-1.fc44 | `1aa33227` | `fedora-44/upower/org.freedesktop.upower.rules` |
| `/usr/share` | `org.gtk.vfs.file-operations.rules` | gvfs | 1.60.3-1.fc44 | `3e7c25bb` | `fedora-44/gvfs/org.gtk.vfs.file-operations.rules` |
| `/usr/share` | `org.rpm.dnf.v0.rules` | dnf5daemon-server-polkit | 5.4.8.0-2.fc44 | `50bc559d` | `fedora-44/dnf5daemon-server-polkit/org.rpm.dnf.v0.rules` |
| `/usr/share` | `sssd-pcsc.rules` | sssd-common | 2.12.0-4.fc44 | `aa07dbae` | `fedora-44/sssd-common/sssd-pcsc.rules` |
| `/usr/share` | `sssd-realmd.rules` | sssd-common | 2.12.0-4.fc44 | `fb2bcf81` | `fedora-44/sssd-common/sssd-realmd.rules` |
| `/usr/share` | `systemd-networkd.rules` | systemd-networkd | 259.5-1.fc44 | `f199e386` | `fedora-44/systemd-networkd/systemd-networkd.rules` |

### Fedora 45: Fedora Linux 45 (Cloud Edition) (18 loaded files)

| folder | name | package | version | sha256 | fixture |
|---|---|---|---|---|---|
| `/usr/share` | `20-gnome-remote-desktop.rules` | gnome-remote-desktop | 51.1-1.fc45 | `9d2c94c7` | `fedora-45/gnome-remote-desktop/20-gnome-remote-desktop.rules` |
| `/usr/share` | `50-default.rules` | polkit | 127-5.fc45 | `4192b104` | `fedora-45/polkit/50-default.rules` |
| `/usr/share` | `50-libvirt.rules` | libvirt-daemon-common | 12.6.0-4.fc45 | `18ecc523` | `fedora-45/libvirt-daemon-common/50-libvirt.rules` |
| `/usr/share` | `com.endlessm.ParentalControls.rules` | malcontent | 0.14.0-8.fc45 | `d1e5b937` | `fedora-45/malcontent/com.endlessm.ParentalControls.rules` |
| `/usr/share` | `empower.rules` | systemd | 262-3.fc45 | `d9a62ab1` | `fedora-45/systemd/empower.rules` |
| `/usr/share` | `gnome-control-center.rules` | gnome-control-center | 51.2.1-2.fc45 | `fcb30398` | `fedora-45/gnome-control-center/gnome-control-center.rules` |
| `/usr/share` | `org.freedesktop.bolt.rules` | bolt | 0.9.11-2.fc45 | `24aa3870` | `fedora-45/bolt/org.freedesktop.bolt.rules` |
| `/usr/share` | `org.freedesktop.Flatpak.rules` | flatpak | 1.19.0^really1.18.6-1.fc45 | `1bed8cc2` | `fedora-45/flatpak/org.freedesktop.Flatpak.rules` |
| `/usr/share` | `org.freedesktop.fwupd.rules` | fwupd | 2.1.10-1.fc45 | `304d1a98` | `fedora-45/fwupd/org.freedesktop.fwupd.rules` |
| `/usr/share` | `org.freedesktop.GeoClue2.rules` | geoclue2 | 2.8.2-2.fc45 | `392e205d` | `fedora-45/geoclue2/org.freedesktop.GeoClue2.rules` |
| `/usr/share` | `org.freedesktop.NetworkManager.rules` | NetworkManager | 1.58.1-3.fc45 | `08871323` | `fedora-45/NetworkManager/org.freedesktop.NetworkManager.rules` |
| `/usr/share` | `org.freedesktop.packagekit.rules` | PackageKit | 1.4.1-2.fc45 | `5adff8c5` | `fedora-45/PackageKit/org.freedesktop.packagekit.rules` |
| `/usr/share` | `org.freedesktop.upower.rules` | upower | 1.91.6-1.fc45 | `d0462339` | `fedora-45/upower/org.freedesktop.upower.rules` |
| `/usr/share` | `org.gtk.vfs.file-operations.rules` | gvfs | 1.62.0-4.fc45 | `3e7c25bb` | `fedora-45/gvfs/org.gtk.vfs.file-operations.rules` |
| `/usr/share` | `org.rpm.dnf.v0.rules` | dnf5daemon-server-polkit | 5.4.10.0-1.fc45 | `50bc559d` | `fedora-45/dnf5daemon-server-polkit/org.rpm.dnf.v0.rules` |
| `/usr/share` | `sssd-pcsc.rules` | sssd-common | 2.13.1-7.fc45 | `aa07dbae` | `fedora-45/sssd-common-2.13.1-7.fc45/sssd-pcsc.rules` |
| `/usr/share` | `sssd-realmd.rules` | sssd-common | 2.13.1-7.fc45 | `fb2bcf81` | `fedora-45/sssd-common/sssd-realmd.rules` |
| `/usr/share` | `systemd-networkd.rules` | systemd-networkd | 262-3.fc45 | `682272c7` | `fedora-45/systemd-networkd/systemd-networkd.rules` |

### AlmaLinux 10: AlmaLinux 10.3 (Mauve Lion) (5 loaded files)

| folder | name | package | version | sha256 | fixture |
|---|---|---|---|---|---|
| `/usr/share` | `50-default.rules` | polkit | 125-6.el10 | `4192b104` | `almalinux-10/polkit/50-default.rules` |
| `/usr/share` | `org.freedesktop.fwupd.rules` | fwupd | 2.1.6-1.el10 | `772f93e3` | `almalinux-10/fwupd/org.freedesktop.fwupd.rules` |
| `/usr/share` | `org.freedesktop.NetworkManager.rules` | NetworkManager | 1.58.0-4.el10_3 | `08871323` | `almalinux-10/NetworkManager/org.freedesktop.NetworkManager.rules` |
| `/usr/share` | `sssd-pcsc.rules` | sssd-common | 2.13.1-3.el10_3 | `c887e7fe` | `almalinux-10/sssd-common/sssd-pcsc.rules` |
| `/usr/share` | `sssd-realmd.rules` | sssd-common | 2.13.1-3.el10_3 | `fb2bcf81` | `almalinux-10/sssd-common/sssd-realmd.rules` |

### Debian 13: Debian GNU/Linux 13 (trixie) (14 loaded files)

| folder | name | package | version | sha256 | fixture |
|---|---|---|---|---|---|
| `/usr/share` | `20-gdm.rules` | gdm3 | 48.0-2 | `4b5c4ab8` | `debian-13/gdm3/20-gdm.rules` |
| `/usr/share` | `20-gnome-remote-desktop.rules` | gnome-remote-desktop | 48.1-4 | `559f983a` | `debian-13/gnome-remote-desktop/20-gnome-remote-desktop.rules` |
| `/usr/share` | `50-default.rules` | polkitd | 126-2 | `29f073ed` | `debian-13/polkitd/50-default.rules` |
| `/usr/share` | `60-libvirt.rules` | libvirt-daemon-common | 11.3.0-3+deb13u3 | `18ecc523` | `debian-13/libvirt-daemon-common/60-libvirt.rules` |
| `/usr/share` | `com.endlessm.ParentalControls.rules` | malcontent | 0.13.0-2+deb13u1 | `0bae11b1` | `debian-13/malcontent/com.endlessm.ParentalControls.rules` |
| `/usr/share` | `gnome-control-center.rules` | gnome-control-center-data | 1:48.4-1~deb13u1 | `e8006001` | `debian-13/gnome-control-center-data/gnome-control-center.rules` |
| `/usr/share` | `org.freedesktop.Flatpak.rules` | flatpak | 1.16.6-1~deb13u4 | `14da68d2` | `debian-13/flatpak/org.freedesktop.Flatpak.rules` |
| `/usr/share` | `org.freedesktop.GeoClue2.rules` | geoclue-2.0 | 2.7.2-2 | `392e205d` | `debian-13/geoclue-2.0/org.freedesktop.GeoClue2.rules` |
| `/usr/share` | `org.freedesktop.NetworkManager.rules` | network-manager | 1.52.1-1 | `c9c419a5` | `debian-13/network-manager/org.freedesktop.NetworkManager.rules` |
| `/usr/share` | `org.freedesktop.bolt.rules` | bolt | 0.9.8-1+b1 | `16da883b` | `debian-13/bolt/org.freedesktop.bolt.rules` |
| `/usr/share` | `org.freedesktop.fwupd.rules` | fwupd | 2.0.20-1~deb13u1 | `f78e67e4` | `debian-13/fwupd/org.freedesktop.fwupd.rules` |
| `/usr/share` | `org.freedesktop.packagekit.rules` | packagekit | 1.3.1-1+deb13u1 | `06c328a4` | `debian-13/packagekit/org.freedesktop.packagekit.rules` |
| `/usr/share` | `org.gtk.vfs.file-operations.rules` | gvfs-backends | 1.57.2-2+deb13u1 | `bad48ec3` | `debian-13/gvfs-backends/org.gtk.vfs.file-operations.rules` |
| `/usr/share` | `systemd-networkd.rules` | systemd | 257.13-1~deb13u1 | `f199e386` | `debian-13/systemd/systemd-networkd.rules` |

### Ubuntu 24.04: Ubuntu 24.04.5 LTS (18 loaded files)

| folder | name | package | version | sha256 | fixture |
|---|---|---|---|---|---|
| `/usr/share` | `20-gnome-initial-setup.rules` | gnome-initial-setup | 46.3-1ubuntu3~24.04.2 | `e8d930c2` | `ubuntu-24.04/gnome-initial-setup/20-gnome-initial-setup.rules` |
| `/usr/share` | `20-gnome-remote-desktop.rules` | gnome-remote-desktop | 46.3-0ubuntu1.2 | `559f983a` | `ubuntu-24.04/gnome-remote-desktop/20-gnome-remote-desktop.rules` |
| `/usr/share` | `49-ubuntu-admin.rules` | polkitd | 124-2ubuntu1.24.04.4 | `54399500` | `ubuntu-24.04/polkitd/49-ubuntu-admin.rules` |
| `/usr/share` | `50-default.rules` | polkitd | 124-2ubuntu1.24.04.4 | `29f073ed` | `ubuntu-24.04/polkitd/50-default.rules` |
| `/usr/share` | `60-libvirt.rules` | libvirt-daemon-system | 10.0.0-2ubuntu8.20 | `18ecc523` | `ubuntu-24.04/libvirt-daemon-system/60-libvirt.rules` |
| `/usr/share` | `com.ubuntu.desktop.rules` | policykit-desktop-privileges | 0.22 | `67b040fa` | `ubuntu-24.04/policykit-desktop-privileges/com.ubuntu.desktop.rules` |
| `/usr/share` | `gamemode.rules` | gamemode-daemon | 1.8.1-2build1 | `9e12a279` | `ubuntu-24.04/gamemode-daemon/gamemode.rules` |
| `/usr/share` | `gnome-control-center.rules` | gnome-control-center-data | 1:46.7-0ubuntu0.24.04.7 | `e8006001` | `ubuntu-24.04/gnome-control-center-data/gnome-control-center.rules` |
| `/usr/share` | `org.a11y.brlapi.rules` | brltty | 6.6-4ubuntu5 | `f8f1dc55` | `ubuntu-24.04/brltty/org.a11y.brlapi.rules` |
| `/usr/share` | `org.freedesktop.Flatpak.rules` | flatpak | 1.14.6-1ubuntu0.1 | `14da68d2` | `ubuntu-24.04/flatpak/org.freedesktop.Flatpak.rules` |
| `/usr/share` | `org.freedesktop.GeoClue2.rules` | geoclue-2.0 | 2.7.0-3ubuntu7 | `392e205d` | `ubuntu-24.04/geoclue-2.0/org.freedesktop.GeoClue2.rules` |
| `/usr/share` | `org.freedesktop.NetworkManager.rules` | network-manager | 1.46.0-1ubuntu2.9 | `c9c419a5` | `ubuntu-24.04/network-manager/org.freedesktop.NetworkManager.rules` |
| `/usr/share` | `org.freedesktop.bolt.rules` | bolt | 0.9.7-1 | `16da883b` | `ubuntu-24.04/bolt/org.freedesktop.bolt.rules` |
| `/usr/share` | `org.freedesktop.fwupd.rules` | fwupd | 2.0.20-1ubuntu2~24.04.2 | `f78e67e4` | `ubuntu-24.04/fwupd/org.freedesktop.fwupd.rules` |
| `/usr/share` | `org.freedesktop.packagekit.rules` | packagekit | 1.2.8-2ubuntu1.5 | `06c328a4` | `ubuntu-24.04/packagekit/org.freedesktop.packagekit.rules` |
| `/usr/share` | `org.gtk.vfs.file-operations.rules` | gvfs-backends | 1.54.4-0ubuntu1~24.04.5 | `bad48ec3` | `ubuntu-24.04/gvfs-backends/org.gtk.vfs.file-operations.rules` |
| `/usr/share` | `sssd-pcsc.rules` | sssd-common | 2.9.4-1.1ubuntu6.12 | `4e59b69d` | `ubuntu-24.04/sssd-common/sssd-pcsc.rules` |
| `/usr/share` | `systemd-networkd.rules` | systemd | 255.4-1ubuntu8.19 | `f199e386` | `ubuntu-24.04/systemd/systemd-networkd.rules` |
