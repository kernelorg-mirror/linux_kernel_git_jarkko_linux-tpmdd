#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

source "$(dirname "${BASH_SOURCE[0]}")/keys.sh" || return

skip()
{
	echo "$*" >&2
	exit 4
}

need()
{
	local tool

	for tool; do
		command -v "$tool" >/dev/null || skip "$tool required"
	done
}

has_cap()
{
	local field value

	while read -r field value; do
		if [[ $field == CapEff: ]]; then
			value=0x$value
			(( (value & (1 << $1)) != 0 ))
			return
		fi
	done </proc/self/status
	return 1
}

require_tpm_keys()
{
	local probe

	if probe=$(keyctl add trusted probe 'new 32' @s 2>&1); then
		trusted_unlink "$probe"
		skip 'TPM 2.0 trusted-key backend required'
	fi
	case $probe in
	'add_key: Invalid argument') ;;
	'add_key: No such device'|'add_key: Required key not available')
		skip 'TPM trusted keys required' ;;
	*) echo "$probe"; return 1 ;;
	esac
}

ring_contains()
{
	local list

	list=$(keyctl rlist @s) || return
	[[ $list == "$1" ]] || {
		printf 'Expected session keyring [%s], got [%s]\n' "$1" "$list" >&2
		return 1
	}
}
