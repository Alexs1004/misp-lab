#!/usr/bin/env bash
set -euo pipefail

NS="misp-lab"
echo "=== 1. Vérification SCC appliquée aux pods ==="
oc get pods -n "$NS" -o custom-columns=POD:.metadata.name,SCC:.metadata.annotations."openshift\.io/scc"

echo "=== 2. Preuve d'exécution non-root (MariaDB & Redis) ==="
oc exec -n "$NS" deploy/mariadb -- id
oc exec -n "$NS" deploy/redis -- id

echo "=== 3. Test NetworkPolicy (un pod non autorisé doit être bloqué vers MariaDB:3306) ==="
if oc run netpol-test -n "$NS" --rm -i --restart=Never --image=registry.access.redhat.com/ubi9/ubi-minimal -- \
  bash -c 'timeout 3 bash -c "</dev/tcp/mariadb/3306"' 2>/dev/null; then
  echo "ECHEC : MariaDB est joignable depuis un pod non autorisé !"
  exit 1
else
  echo "SUCCES : Connexion bloquée par la NetworkPolicy."
fi
