Name:           insiedr-agent
Version:        0.1.0
Release:        1%{?dist}
Summary:        Enterprise-Grade Linux Native EDR Endpoint Sensor
License:        Proprietary

%description
Linux-native endpoint detection and response sensor for the InsiEDR platform.

%files
/opt/insiedr/bin/insiedr-service
/opt/insiedr/bin/insiedr-broker
/opt/insiedr/bin/insiedr-updater
/opt/insiedr/bin/insiedr-diagnostics
/usr/lib/systemd/system/insiedr.service
