#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

source "$(dirname "${BASH_SOURCE[0]}")/policy.sh" || return

trusted_new()
{
	local name=$1 size=$2 parent=$3 IFS=' '

	shift 3 || return
	keyctl add trusted "$name" "new $size keyhandle=$parent${*:+ $*}" @s
}

trusted_new_policy()
{
	local blob

	blob=$(trusted_seal "$2" "${@:3}") || return
	trusted_load "$1" "$blob"
}

trusted_export()
{
	keyctl pipe "$1"
}

trusted_load()
{
	local name=$1 blob=$2 IFS=' '

	shift 2 || return
	valid_tpmkey_hex "$blob" || return 1
	keyctl add trusted "$name" "load $blob${*:+ $*}" @s
}

trusted_unlink()
{
	keyctl unlink "$1" @s
}
