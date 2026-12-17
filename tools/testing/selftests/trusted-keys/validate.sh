#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

set -uo pipefail
export LC_ALL=C
cd "$(dirname "$0")" || exit 1
source ../kselftest/ktap_helpers.sh || exit 1

# Reload trusted.ko before its consumers pin it. Rebind last: the TPM
# device number can change. Keep test IDs stable across reorderings.
mapfile -t tests <<'EOF'
0x01 negative_parent Reject a negative ASN.1 parent handle
0x02 padded_parent Reject a redundant leading zero in the parent handle
0x03 unprivileged Require CAP_SYS_ADMIN for a hierarchy parent
0x04 keyauth Reject nonzero keyauth for a hierarchy parent
0x05 password Reject PolicyPassword in a TPMKey file
0x06 authvalue Unseal with PolicyAuthValue and blobauth
0x07 authorize Unseal with a signed PolicyAuthorize branch
0x0b mismatch Reject a branch with the wrong PolicyOR digest
0x0c reload Recover a sealed key after reloading trusted.ko
0x0e empty_policy Unseal with empty policy and authPolicy sequences
0x0f alternatives Skip a signed Duplicate branch in a SHA-384 policy
0x10 serial Look up a recovered trusted key by serial in the session keyring
0x08 direct Unlock a dm-crypt volume with PCRs 7 and 11
0x09 recovery Unlock a dm-crypt volume via SHA-384 PolicyOR recovery
0x0a evm Restore an encrypted EVM key under a trusted master
0x0d rebind Recover a sealed key after rebinding the TPM driver
EOF

case $#:${1:-} in
1:-l)
	printf '%s\n' "${tests[@]}"
	exit 0 ;;
2:-t)
	selected=()
	for test in "${tests[@]}"; do
		[[ ${test%% *} == "$2" ]] && selected+=("$test")
	done
	((${#selected[@]} == 1)) || { echo "Unknown test: $2" >&2; exit 1; }
	tests=("${selected[@]}") ;;
0:) ;;
*) echo "Usage: $0 [-l | -t ID]" >&2; exit 1 ;;
esac

skip_all()
{
	ktap_skip_all "$@"
	exit "$KSFT_SKIP"
}

ktap_print_header
for tool in keyctl sort; do
	command -v "$tool" >/dev/null || skip_all "$tool required"
done
# Match tpm_default_chip() even if a rebind changed the device number.
read -r version_file < <(printf '%s\n' /sys/class/tpm/tpm[0-9]*/tpm_version_major | sort -V)
[[ -r $version_file && $(<"$version_file") == 2 ]] || skip_all 'TPM 2.0 required'
tpm=${version_file%/*}
export TPM_DEVICE=${tpm##*/}
[[ -c /dev/$TPM_DEVICE ]] || skip_all "Missing /dev/$TPM_DEVICE"
keyctl session - true >/dev/null 2>&1 || skip_all 'Session keyrings required'

dm_crypt=0
encrypted_keys=0
[[ ! -d /sys/module/dm_crypt ]] || dm_crypt=1
[[ ! -d /sys/module/encrypted_keys ]] || encrypted_keys=1
ktap_set_plan "${#tests[@]}"
for test in "${tests[@]}"; do
	read -r id name title <<<"$test"
	keyctl session - bash tests.sh "$name" "$dm_crypt" "$encrypted_keys" 2>&1 |
	while IFS= read -r line || [[ $line ]]; do
		[[ $line == 'Joined session keyring: '* ]] || printf '# %s\n' "$line"
	done
	case $? in
	"$KSFT_PASS") ktap_test_pass "$id $title" ;;
	"$KSFT_SKIP") ktap_test_skip "$id $title" ;;
	*) ktap_test_fail "$id $title" ;;
	esac
done
if ((KTAP_CNT_SKIP == KSFT_NUM_TESTS)); then
	ktap_print_totals
	exit "$KSFT_SKIP"
fi
ktap_finished
