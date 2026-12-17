#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

# xxd -r skips malformed input. Limit the decoded TPMKey to 2048 bytes.
valid_tpmkey_hex()
{
	(( ${#1} && ${#1} <= 4096 && ${#1} % 2 == 0 )) &&
		[[ $1 != *[![:xdigit:]]* ]]
}

trusted_seal()
(
	set -o pipefail
	local size=$1

	shift || return
	openssl rand "$size" |
		tpm2sh -d "/dev/$TPM_DEVICE" seal "$@" -I /dev/stdin |
		openssl asn1parse -noout -out /dev/stdout |
		xxd -p | tr -d '\n'
)

trusted_load_user()
(
	set -o pipefail
	valid_tpmkey_hex "$3" || return 1
	printf '%s' "$3" | xxd -r -p |
		tpm2sh -d "/dev/$TPM_DEVICE" load "$2" --kernel "$1"
)
