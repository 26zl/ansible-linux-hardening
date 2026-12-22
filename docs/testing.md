# Testing

```bash
pip install --require-hashes -r .github/requirements.txt   # Python 3.13 or newer

yamllint .
ansible-lint
shellcheck tests/vm.sh
python3 -m unittest discover --start-directory tests       # SSH Match blocks, PAM, audit rules
molecule test                                              # every container, needs rootless Podman
MOLECULE_LIMIT=hardening-debian13 molecule test            # one distribution
HARDENING_PROFILE=extreme molecule test                    # another profile
tests/vm.sh debian-13-genericcloud-amd64.qcow2             # needs KVM and a cloud image
ansible-playbook -i <inventory> tests/safety.yml           # the safety checks on your hosts, in check mode
```

`molecule test` runs the collection in containers that boot systemd. It runs the role in check mode
on an untouched host, then for real, then once more, which must change nothing. After that
[`verify.yml`](../extensions/molecule/default/verify.yml) logs in over SSH with and without a key,
locks an account with failed sudo attempts, tries `su`, a weak password and a blocked kernel
module, and reads the settings back.
[`checks.yml`](../extensions/molecule/default/checks.yml), which the verify playbook runs at its
end, then runs the role again after changes that its checks have to catch or that it has to put
right: a `Match` block that loosens the SSH settings for one user, PAM lines that are commented out,
a journald drop-in that keeps the journal in memory, an audit rule deleted from the kernel while
another file loads a rule with the same key, a port that firewalld has at runtime only, and a
default zone of firewalld that accepts every connection. It also checks that firewalld runtime
source bindings, offline interface bindings and NetworkManager profiles in another zone stop the
run. The test puts the host back after each case. The audit playbook runs last.
Rootless containers cannot load firewall rules, so the inventory of the scenario switches the
firewall off there.

On a host whose AppArmor confines `unix_chkpwd`, such as Ubuntu 24.04, the profile also applies
inside rootless containers. PAM in the Enterprise Linux and Amazon Linux containers can then no
longer read their `/etc/shadow`, which has mode 0000, and `verify.yml` fails at the SSH login of
its test user. Add the line `capability dac_override,` to `/etc/apparmor.d/local/unix-chkpwd` and
reload the profile with `sudo apparmor_parser --replace /etc/apparmor.d/unix-chkpwd`, as the CI
workflow does. Remove the line and reload the profile again once you no longer run the tests.

CI runs the containers for every push to `main` and every pull request, some of them with
ansible-core 2.16 from [`.github/minimum/requirements.txt`](../.github/minimum/requirements.txt). In
a private repository, start the workflow by hand to run them.

Containers share the kernel of their host, so `tests/vm.sh` covers the rest in a throwaway KVM
guest: live kernel parameters, loaded audit rules, the firewall, FIPS mode and a reboot. With the
firewall on, the verify playbook connects to the guest from a network namespace through a veth
pair, as a client on the network would, and expects the SSH port open and a port where a service
listens closed. Role variables are passed on like this:

```bash
tests/vm.sh Rocky-9-GenericCloud-Base.latest.x86_64.qcow2 -e hardening_profile=extreme
tests/vm.sh Rocky-9-GenericCloud-Base.latest.x86_64.qcow2 -e hardening_fips_enabled=true
```

The verify playbook logs in over SSH as `hardening-test`, in the group of that name, so SSH allow
lists passed this way must let that user in.

CI runs the extreme profile in one guest with ufw and one with firewalld, every week in a public
repository and when the workflow is started by hand. The first leaves the audit rules unlocked for
the drift test, and the second checks the profile's locked ones. The workflow pins each cloud image
by URL and checksum, so update both values together. Test FIPS mode by hand.

[`tests/safety.yml`](../tests/safety.yml) tries the safety checks on real hosts. It runs the role in
check mode, so it changes nothing, with settings that a check must refuse on each host: a loaded
kernel module on the block list, forwarding that is in use turned off, root logins closed to a run
that logs in as root, an SSH allow list without the login user, a firewall without the SSH port of
the run or on a host that forwards or bridges packets, SSH settings that would shut out the other
nodes of a Proxmox VE cluster, and a umask that would hide the task list of Proxmox VE from its web
interface. A case that does not apply to a host is skipped. The play fails when a case is let
through or stopped by another check than its own. `tests/vm.sh` runs it after the verify playbook.

## Preparing a release

Set the version in [`galaxy.yml`](../galaxy.yml) and give it a dated entry in
[`CHANGELOG.md`](../CHANGELOG.md). Review the upgrade notes and tag the reviewed commit `vX.Y.Z`
after it reaches `main`. Push the tag to GitHub and start CI for that tag.

```bash
tag=vX.Y.Z
gh workflow run ci.yml --ref "$tag"
```

The `Build verified release artifact` job runs after lint and build, both Molecule matrices and
both KVM jobs pass. It requires the tag, collection version and dated changelog entry to agree.
It builds from the tagged source, installs that tarball, checks its playbooks and uploads the
tarball, its SHA-256 and the tested commit ID. A failure or skip in a required job prevents the
artifact from being created.

Copy the run ID from the successful run for the tag and download the artifact into an empty
directory. Check the tarball and the commit before publishing.

```bash
run_id=123456789 # Replace with the successful run ID for this tag.
expected_commit=$(git rev-list -1 "refs/tags/$tag")
gh run download "$run_id" --name "linux-hardening-$tag" --dir "release-$tag"
cd "release-$tag"
test "$(cat COMMIT)" = "$expected_commit" && shasum -a 256 -c SHA256SUMS
```

Use the matching changelog entry as the GitHub release notes and attach the verified tarball and
`SHA256SUMS`. Install that artifact in the target environment using the
[pilot steps](before-the-first-run.md#production-pilot).
