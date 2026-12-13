# Installs the static wristauth binaries on a non-NixOS host (tested on Arch).
# WRISTAUTH_STATIC is set by install-host-arch.nix.

pam_bin=/usr/lib/wristauth/wristauth-pam
pam_line="auth       sufficient   pam_exec.so quiet stdout seteuid $pam_bin"
dropin=/etc/systemd/system/polkit-agent-helper@.service.d/wristauth.conf
dropin_text='[Service]
PrivateNetwork=no
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6'

apply=false
case "${1:-}" in
    "") ;;
    --apply-pam) apply=true ;;
    *)
        echo "usage: install-host-arch [--apply-pam]" >&2
        exit 2
        ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "Installing $pam_bin and /usr/local/bin/wristauth"
sudo install -Dm755 -o root -g root "$WRISTAUTH_STATIC/lib/wristauth/wristauth-pam" "$pam_bin"
sudo install -Dm755 -o root -g root "$WRISTAUTH_STATIC/bin/wristauth" /usr/local/bin/wristauth

if sudo test -e /etc/wristauth/config.toml; then
    echo "Keeping /etc/wristauth/config.toml"
else
    sudo /usr/local/bin/wristauth config init
    echo "Wrote /etc/wristauth/config.toml"
fi

# Each pending change is a pair of target path and new content in $work.
changes=()

for svc in sudo polkit-1; do
    file=/etc/pam.d/$svc

    if [[ ! -e "$file" ]]; then
        echo "Skipping $file: not found"
        continue
    fi

    if grep -Eq "^[[:space:]]*-?auth[[:space:]].*pam_exec\.so.*$pam_bin" "$file"; then
        echo "$file already runs wristauth-pam"
        continue
    fi

    # The line goes first in the auth stack, so the watch is asked before the password.
    awk -v line="$pam_line" '!done && /^[[:space:]]*-?auth[[:space:]]/ { print line; done = 1 } { print }' \
        "$file" >"$work/$svc"

    if cmp -s "$file" "$work/$svc"; then
        echo "Skipping $file: no auth lines"
        continue
    fi

    echo
    diff -u --label "$file" --label "$file (new)" "$file" "$work/$svc" || true
    cp "$file" "$work/$svc.orig"
    changes+=("$file" "$work/$svc")
done

# Recent polkit runs the agent helper in a unit without network access.
if [[ -e "$dropin" ]]; then
    echo "Keeping $dropin"
elif [[ -e /usr/lib/systemd/system/polkit-agent-helper@.service ]]; then
    printf '%s\n' "$dropin_text" >"$work/dropin"
    echo
    echo "New $dropin, so polkit prompts can reach ntfy:"
    cat "$work/dropin"
    changes+=("$dropin" "$work/dropin")
fi

echo
echo "Keep a root shell open (sudo -i in another terminal) until sudo works after the change."

if ((${#changes[@]} == 0)); then
    exit 0
fi

if ! $apply; then
    echo "Nothing above was applied. Add the lines yourself, or rerun with --apply-pam."
    exit 0
fi

read -r -p "Type yes to apply the changes above: " answer
if [[ "$answer" != yes ]]; then
    echo "Not applied."
    exit 1
fi

# Writing over a file that changed since the preview (a package update, say) would lose that change.
for ((i = 0; i < ${#changes[@]}; i += 2)); do
    target="${changes[i]}"
    orig="${changes[i + 1]}.orig"

    if [[ -e "$orig" ]] && sudo cmp -s "$target" "$orig"; then
        continue
    fi

    if [[ -e "$orig" ]] || [[ -e "$target" ]]; then
        echo "$target changed since the preview. Nothing was applied, rerun the script." >&2
        exit 1
    fi
done

for ((i = 0; i < ${#changes[@]}; i += 2)); do
    target="${changes[i]}"
    new="${changes[i + 1]}"

    if [[ -e "$target" ]]; then
        sudo cp -p "$target" "$target.wristauth.bak"
        echo "Backed up $target to $target.wristauth.bak"
    fi

    # Install next to the target and rename, so a failed write never leaves a broken PAM file.
    sudo install -Dm644 -o root -g root "$new" "$target.wristauth.new"
    sudo mv "$target.wristauth.new" "$target"
    echo "Updated $target"
done

if [[ -e "$dropin" ]]; then
    sudo systemctl daemon-reload
fi
