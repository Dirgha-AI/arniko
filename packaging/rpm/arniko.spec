# RPM spec for Arniko. Build with:
#
#   scripts/package.sh rpm
#
# which unpacks the payload tree into this buildroot layout and hands rpmbuild a
# tarball of it. Version and release are rewritten by that script from
# package.json, so this file never carries a version that has drifted.
Name:           arniko
Version:        @VERSION@
Release:        1%{?dist}
Summary:        Security scanner for AI-era stacks
License:        Apache-2.0 OR MPL-2.0
URL:            https://dirgha.ai/arniko
Source0:        arniko-%{version}.tar.gz
BuildArch:      x86_64

Requires:       nodejs >= 22.13.0
Recommends:     git

# The payload is a built tree, not a build recipe: Arniko is TypeScript compiled
# to dist/ with its production dependencies installed beside it, so no compiler
# and no network are needed on the machine that installs this.
%global debug_package %{nil}
AutoReqProv:    no

%description
Arniko runs the scanners a project already trusts and returns one normalized
finding stream, ordered by risk. Each finding carries the state the analysis
reached: present, reachable with the path it walks, exploitable with the proof
that ran, or unknown with the reason it could not be decided.

This package installs the command line tool and its shell completions. It
installs no scanner binaries: Arniko detects which ones exist and reports each
absent one as skipped, with the reason, so a run never claims a clean result for
a tool that did not run.

%prep
%setup -q

%build

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/usr/lib/arniko %{buildroot}/usr/bin
cp -a lib/. %{buildroot}/usr/lib/arniko/
install -m 0755 bin/arniko %{buildroot}/usr/bin/arniko
install -D -m 0644 completions/arniko.bash %{buildroot}%{_datadir}/bash-completion/completions/arniko
install -D -m 0644 completions/_arniko %{buildroot}%{_datadir}/zsh/site-functions/_arniko
install -D -m 0644 completions/arniko.fish %{buildroot}%{_datadir}/fish/vendor_completions.d/arniko.fish
install -D -m 0644 LICENSE %{buildroot}%{_docdir}/arniko/LICENSE
install -D -m 0644 LICENSE-MPL-2.0 %{buildroot}%{_docdir}/arniko/LICENSE-MPL-2.0

%files
/usr/lib/arniko
/usr/bin/arniko
%{_datadir}/bash-completion/completions/arniko
%{_datadir}/zsh/site-functions/_arniko
%{_datadir}/fish/vendor_completions.d/arniko.fish
%{_docdir}/arniko/LICENSE
%{_docdir}/arniko/LICENSE-MPL-2.0
