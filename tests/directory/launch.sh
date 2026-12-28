# Sourced by tests/check.sh in an isolated temporary network. No published ports.
docker image inspect soc-test/directory:2.5.13 >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=directory.test -days 1 \
  -addext 'subjectAltName=DNS:directory.test' -addext 'extendedKeyUsage=serverAuth' \
  -keyout "$box/server.key" -out "$box/server.crt" 2>/dev/null
chmod 444 "$box/server.crt"
chown 11000:11000 "$box/server.key"
python3 - "$box" <<'PY'
from pathlib import Path
import sys,json,secrets
d=Path(sys.argv[1])
f=d/'config/site.json'
c=json.loads(f.read_bytes())
c.update(auth='ldap',ldap={'host':'directory.test','port':1636,'domain':'soc.test',
                          'user_dn':'uid={login},ou=people,dc=soc,dc=test'})
f.write_text(json.dumps(c))
secret=d/'keys/directory'
secret.write_text(secrets.token_hex(28))
secret.chmod(0o444)
PY
directory_id=$(docker run --pull=never --rm -d --name "$name-directory" --network "$name" \
  --network-alias directory.test --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 192m --ulimit nofile=2048 --tmpfs /directory:size=16m,mode=700,uid=11000,gid=11000 \
  -v "$box/keys/directory:/credential:ro,z" -v "$box/server.crt:/server.crt:ro,z" \
  -v "$box/server.key:/server.key:ro,z" soc-test/directory:2.5.13)
binds+=(-v "$box/server.crt:/ldap-ca.pem:ro,z")
for i in {1..15}; do
  if docker exec "$directory_id" python -c 'import ssl,socket
with socket.create_connection(("127.0.0.1",1636),timeout=1) as s:
 with ssl.create_default_context(cafile="/server.crt").wrap_socket(s,server_hostname="directory.test") as sock:
  print("OpenLDAP",sock.version())' 2>/dev/null; then break; fi
  sleep 1
done
docker inspect "$directory_id" --format '{{.State.Running}}' | grep -qx true
