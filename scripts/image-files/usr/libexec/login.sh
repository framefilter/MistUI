#!/bin/sh
# Replaces OpenWRT's login.sh, which /etc/inittab runs on the serial
# console and which logs anyone there in as root without a password.
# MistUI's console offers restart and factory reset only.
exec /usr/libexec/mistui-console
