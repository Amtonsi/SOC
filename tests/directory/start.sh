#!/bin/sh
set -eu
umask 077
cd /directory
{
 cat <<'LDIF'
dn: dc=soc,dc=test
objectClass: domain
dc: soc

dn: ou=people,dc=soc,dc=test
objectClass: organizationalUnit
ou: people

dn: uid=qa-reader,ou=people,dc=soc,dc=test
objectClass: inetOrgPerson
uid: qa-reader
sn: QA
cn: Directory QA
LDIF
 printf 'userPassword: '
 cat /credential
 printf '\n'
} | /usr/sbin/slapadd -f /fixture/slapd.conf
exec /usr/sbin/slapd -d 0 -f /fixture/slapd.conf -h ldaps://0.0.0.0:1636/
