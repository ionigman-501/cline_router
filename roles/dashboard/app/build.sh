#!/usr/bin/env bash
# Build the RouterDash SPA and stage it for the Ansible role.
# Run on a machine with Node.js >= 20 (control node / CI — never the router).
#
#   ./build.sh          # npm ci (or install) + vite build + stage files/www
#
# Afterwards: ansible-playbook site.yml --tags dashboard
set -euo pipefail

cd "$(dirname "$0")"                 # roles/dashboard/app
ROLE_DIR="$(cd .. && pwd)"           # roles/dashboard

cd frontend
if [[ -f package-lock.json ]]; then
  npm ci
else
  npm install
fi
npm run build

staged="${ROLE_DIR}/files/www"
rm -rf "${staged}"
mkdir -p "${staged}"
cp -r dist/. "${staged}/"

echo "SPA staged at ${staged} (gitignored build artifact)."
