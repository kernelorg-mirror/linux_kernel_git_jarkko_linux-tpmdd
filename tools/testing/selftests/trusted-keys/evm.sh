#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

source "$(dirname "${BASH_SOURCE[0]}")/keys.sh" || return

evm_close()
{
	local rc=0

	keyctl unlink "$2" @s || rc=$?
	trusted_unlink "$1" || return
	return "$rc"
}

evm_create()
{
	local master key sealed encrypted rc=0

	master=$(trusted_new_policy "$1" 32 "${@:2}") || return
	if ! key=$(keyctl add encrypted evm-key "new trusted:$1 32" @s); then
		trusted_unlink "$master"
		return 1
	fi
	sealed=$(trusted_export "$master") && encrypted=$(keyctl pipe "$key") || rc=$?
	evm_close "$master" "$key" || return
	((rc == 0)) || return "$rc"
	printf '%s\n' "$sealed" "$encrypted"
}

evm_restore()
{
	local -n _keys=$1
	local master key

	master=$(trusted_load "$2" "$3") || return
	if ! key=$(keyctl add encrypted evm-key "load $4" @s); then
		trusted_unlink "$master"
		return 1
	fi
	_keys=("$master" "$key")
}
