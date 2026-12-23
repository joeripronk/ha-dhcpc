#!/bin/sh
set -u

state=${STATE:-${1:-}}

case "$state" in
MASTER)
	/etc/init.d/named start
	/etc/init.d/kea-ha start
	;;
BACKUP|FAULT|STOP)
	/etc/init.d/kea-ha stop
	/etc/init.d/named stop
	;;
esac
exit 0
