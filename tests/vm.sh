#!/usr/bin/env bash
# Usage: tests/vm.sh <cloud-image.qcow2> [ansible-playbook arguments]
# Needs: qemu-system-x86_64 with KVM, qemu-img, xorriso, ssh-keygen and ansible-playbook.
set -Eeuo pipefail

if [[ $# -lt 1 || ! -f $1 ]]; then
    echo "usage: tests/vm.sh <cloud-image.qcow2> [ansible-playbook arguments]" >&2
    exit 2
fi
image=$(realpath "$1")
shift
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
port=$((20000 + RANDOM % 20000))

cleanup() {
    if [[ -f $work/qemu.pid ]]; then
        kill "$(<"$work/qemu.pid")" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# ECDSA, because FIPS mode on RHEL 9 refuses Ed25519 keys.
ssh-keygen -q -t ecdsa -b 256 -N '' -f "$work/key"
cat >"$work/user-data" <<EOF
#cloud-config
users:
  - name: ansible
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(<"$work/key.pub")
EOF
printf 'instance-id: hardening-test\nlocal-hostname: hardening-test\n' >"$work/meta-data"
xorriso -as mkisofs -quiet -output "$work/seed.iso" -volid cidata -joliet -rock \
    "$work/user-data" "$work/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$work/disk.qcow2" 20G

qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -display none -daemonize \
    -pidfile "$work/qemu.pid" -serial "file:$work/console.log" \
    -drive "file=$work/disk.qcow2,if=virtio" \
    -drive "file=$work/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=net0
trap 'echo "FAIL: $BASH_COMMAND; the end of the guest console follows" >&2; tail -n 30 "$work/console.log" >&2' ERR

cat >"$work/inventory" <<EOF
guest ansible_host=127.0.0.1 ansible_port=$port ansible_user=ansible ansible_ssh_private_key_file=$work/key
EOF

# Without a shared connection every task logs in again, so a lockout shows up at once. The keys
# of an agent are left out, because they count against MaxAuthTries.
export ANSIBLE_SSH_ARGS='-o ControlMaster=no -o IdentitiesOnly=yes -o UserKnownHostsFile=/dev/null'
export ANSIBLE_SSH_RETRIES=3
export ANSIBLE_HOST_KEY_CHECKING=False
# The verify playbook runs the role again under the name of the collection, which then finds this checkout.
mkdir -p "$work/collections/ansible_collections/gh_26zl"
ln -s "$repo" "$work/collections/ansible_collections/gh_26zl/linux_hardening"
export ANSIBLE_COLLECTIONS_PATH="$work/collections"
cd "$repo"

adhoc() { ansible --inventory "$work/inventory" guest "$@"; }
play() { ansible-playbook --inventory "$work/inventory" "$@"; }

if ! adhoc --module-name ansible.builtin.wait_for_connection --args timeout=300; then
    tail -n 30 "$work/console.log" >&2
    echo "FAIL: the guest did not come up" >&2
    exit 1
fi
# Some images restrict cloud-init status to root, and exit code 2 means it finished with recoverable errors.
# shellcheck disable=SC2016
adhoc --become --module-name ansible.builtin.shell \
    --args 'rc=0; timeout 300 cloud-init status --wait || rc=$?; [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]'

unchanged() {
    ANSIBLE_STDOUT_CALLBACK=default ANSIBLE_NOCOLOR=1 ANSIBLE_FORCE_COLOR=0 play playbooks/harden.yml "$@" | tee "$work/run.log" &&
        grep -Eq '^guest[[:space:]]*:[[:space:]]+ok=[0-9]+[[:space:]]+changed=0[[:space:]]' "$work/run.log"
}

play playbooks/harden.yml --check "$@"
play playbooks/harden.yml "$@"
if ! unchanged "$@"; then
    echo "FAIL: the second run failed or changed something" >&2
    exit 1
fi
adhoc --become --module-name ansible.builtin.reboot
if ! unchanged "$@"; then
    echo "FAIL: the run after the reboot failed or changed something" >&2
    exit 1
fi
play extensions/molecule/default/verify.yml "$@"
# Without the arguments of the run, whose variables would override those of the cases.
play tests/safety.yml
play playbooks/audit.yml

echo "PASS: check mode, apply, idempotence, reboot, verify, safety checks and audit on $(basename "$image")"
