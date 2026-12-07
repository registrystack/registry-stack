#!/usr/bin/env bash
set -euo pipefail

packages=()
if ! command -v bwrap >/dev/null; then
  packages+=(bubblewrap)
fi

profile=''
userns_policy=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
if [[ -r "$userns_policy" ]] && [[ $(<"$userns_policy") == 1 ]]; then
  profile=/etc/apparmor.d/bwrap-userns-restrict
  if [[ ! -r "$profile" ]]; then
    profile=/usr/share/apparmor/extra-profiles/bwrap-userns-restrict
  fi
  if [[ ! -r "$profile" ]]; then
    packages+=(apparmor-profiles)
  fi
fi

if ((${#packages[@]})); then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends "${packages[@]}"
fi
if [[ -n "$profile" ]]; then
  sudo apparmor_parser --replace "$profile"
fi

bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts \
  --die-with-parent --new-session --cap-drop ALL \
  --ro-bind /usr /usr --symlink usr/lib /lib --ro-bind-try /lib64 /lib64 \
  --proc /proc --dev /dev -- /usr/bin/true
