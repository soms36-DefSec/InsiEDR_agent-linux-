Name:           insiedr-agent
Version:        0.1.0
Release:        1%{?dist}
Summary:        InsiEDR Linux Endpoint Detection and Response Sensor
License:        Proprietary
URL:            https://insiedr.local
ExclusiveArch:  x86_64

BuildRequires:  systemd-rpm-macros
Requires:       systemd
Requires:       ca-certificates
Requires(pre):  shadow-utils

%description
Enterprise-grade Linux native endpoint detection and response sensor for the
InsiEDR platform. Collects process, file, network, authentication, and optional
eBPF telemetry and delivers it durably to the configured InsiEDR server.

Secondary target: Fedora / RHEL-compatible distributions (x86_64).
Note: insiedr-broker and insiedr-updater are currently optional/scaffold
components and are not required for headless service operation.

%install
rm -rf %{buildroot}
install -d %{buildroot}%{_bindir}
install -m 0755 %{_builddir}/target/release/insiedr-service %{buildroot}%{_bindir}/
install -m 0755 %{_builddir}/target/release/insiedr-broker %{buildroot}%{_bindir}/
install -m 0755 %{_builddir}/target/release/insiedr-updater %{buildroot}%{_bindir}/
install -m 0755 %{_builddir}/target/release/insiedr-diagnostics %{buildroot}%{_bindir}/

install -d %{buildroot}%{_sysconfdir}/insiedr
install -m 0640 %{_builddir}/config/agent.example.toml %{buildroot}%{_sysconfdir}/insiedr/agent.toml.example
install -m 0640 %{_builddir}/config/collector_profiles.toml %{buildroot}%{_sysconfdir}/insiedr/collector_profiles.toml.example

install -d %{buildroot}%{_prefix}/lib/insiedr
install -d %{buildroot}%{_unitdir}
install -m 0644 %{_builddir}/deploy/systemd/insiedr-service.service %{buildroot}%{_unitdir}/
install -d %{buildroot}%{_userunitdir}
install -m 0644 %{_builddir}/deploy/systemd/insiedr-broker.service %{buildroot}%{_userunitdir}/

install -d %{buildroot}%{_sharedstatedir}/insiedr
install -d %{buildroot}%{_localstatedir}/log/insiedr

%pre
getent group insiedr >/dev/null || groupadd -r insiedr
getent passwd insiedr >/dev/null || \
    useradd -r -g insiedr -d /var/lib/insiedr -s /sbin/nologin \
    -c "InsiEDR Endpoint Agent Service Account" insiedr
exit 0

%post
%systemd_post insiedr-service.service
if [ ! -f /etc/insiedr/agent.toml ] && [ -f /etc/insiedr/agent.toml.example ]; then
    cp /etc/insiedr/agent.toml.example /etc/insiedr/agent.toml
    chown root:insiedr /etc/insiedr/agent.toml
    chmod 0640 /etc/insiedr/agent.toml
fi

%preun
%systemd_preun insiedr-service.service

%postun
%systemd_postun_with_restart insiedr-service.service

%files
%attr(0755,root,root) %{_bindir}/insiedr-service
%attr(0755,root,root) %{_bindir}/insiedr-broker
%attr(0755,root,root) %{_bindir}/insiedr-updater
%attr(0755,root,root) %{_bindir}/insiedr-diagnostics
%dir %attr(0750,root,insiedr) %{_sysconfdir}/insiedr
%config(noreplace) %attr(0640,root,insiedr) %{_sysconfdir}/insiedr/agent.toml.example
%config(noreplace) %attr(0640,root,insiedr) %{_sysconfdir}/insiedr/collector_profiles.toml.example
%dir %attr(0755,root,root) %{_prefix}/lib/insiedr
%{_unitdir}/insiedr-service.service
%{_userunitdir}/insiedr-broker.service
%dir %attr(0750,insiedr,insiedr) %{_sharedstatedir}/insiedr
%dir %attr(0750,insiedr,insiedr) %{_localstatedir}/log/insiedr

%changelog
* Sun Dec 20 2026 InsiEDR Security Team <security@insiedr.local> - 0.1.0-1
- Layer 7 RPM packaging for Fedora/RHEL-compatible x86_64 distributions.
