#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

source "$(dirname "${BASH_SOURCE[0]}")/common.sh" || return

# A synthetic SHA-384 digest for the inactive recovery branch.
printf -v recovery_digest '%096d' 1
readonly recovery_digest

require_fixtures()
{
	local version

	need tpm2sh openssl xxd tr
	version=$(tpm2sh --version) || skip 'Cannot determine tpm2sh version'
	if [[ ! $version =~ ^tpm2sh\ ([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] ||
	   ! printf '1.5.1\n%s\n' "${version#tpm2sh }" | sort -VC; then
		skip "tpm2sh 1.5.1 or newer required, found $version"
	fi
}

signed_policy()
(
	local signer hash=sha256
	local -a branches=()

	signer=$(mktemp) || return
	trap 'rm -f -- "$signer" || exit 1' EXIT
	trap 'exit 1' HUP INT TERM
	openssl ecparam -name prime256v1 -genkey -noout -out "$signer" || return
	if [[ $1 == alternatives ]]; then
		hash=sha384
		branches+=(--policy "sha256:$signer:cc(duplicate)")
	fi
	branches+=(--policy "sha256:$signer:cc(unseal)")
	trusted_seal 32 40000001 "$hash" "${branches[@]}"
)

measured_policy()
{
	local -n _policy=$1
	local bank=/sys/class/tpm/$TPM_DEVICE/pcr-sha256 live='pcr(sha256:7,11)'

	[[ -r $bank/7 && -r $bank/11 ]] || skip 'SHA-256 PCR bank required'
	case $2 in
	direct) _policy=(sha256 --policy "$live") ;;
	recovery) _policy=(sha384 --policy "pcr(sha256:7,11:$recovery_digest) or $live") ;;
	*) return 1 ;;
	esac
}

replace_field()
{
	local -n _blob=$1

	[[ ${#2} == "${#3}" && $_blob == *"$2"* ]] || return 1
	_blob=${_blob/"$2"/"$3"}
}
