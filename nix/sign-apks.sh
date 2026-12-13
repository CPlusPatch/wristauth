# Signs the release APKs with one key, as the Wear Data Layer needs.
# APKSIGNER, UNSIGNED_WEAR and UNSIGNED_MOBILE are set by sign-apks.nix.

if (($# != 1)); then
    echo "usage: sign-apks OUTDIR" >&2
    exit 2
fi

outdir=$1

if [[ -z "${WRISTAUTH_KEYSTORE:-}" ]]; then
    echo "WRISTAUTH_KEYSTORE is not set: point it at the keystore file." >&2
    exit 1
fi

if [[ -z "${WRISTAUTH_KEYSTORE_PASS_FILE:-}" ]]; then
    echo "WRISTAUTH_KEYSTORE_PASS_FILE is not set: point it at a file holding the keystore password." >&2
    exit 1
fi

if [[ ! -f "$WRISTAUTH_KEYSTORE" ]]; then
    echo "Keystore not found: $WRISTAUTH_KEYSTORE" >&2
    exit 1
fi

if [[ ! -f "$WRISTAUTH_KEYSTORE_PASS_FILE" ]]; then
    echo "Password file not found: $WRISTAUTH_KEYSTORE_PASS_FILE" >&2
    exit 1
fi

mkdir -p "$outdir"

for module in wear mobile; do
    case $module in
        wear) unsigned=$UNSIGNED_WEAR ;;
        mobile) unsigned=$UNSIGNED_MOBILE ;;
    esac
    signed="$outdir/wristauth-$module-release.apk"

    "$APKSIGNER" sign \
        --ks "$WRISTAUTH_KEYSTORE" \
        --ks-pass "file:$WRISTAUTH_KEYSTORE_PASS_FILE" \
        --in "$unsigned" \
        --out "$signed"
    "$APKSIGNER" verify "$signed"
    echo "Signed $signed"
done
