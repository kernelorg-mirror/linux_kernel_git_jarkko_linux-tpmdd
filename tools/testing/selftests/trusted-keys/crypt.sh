#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

source "$(dirname "${BASH_SOURCE[0]}")/keys.sh" || return

crypt_close()
{
	dmsetup remove --retry "$1" || return
	dmsetup mknodes "$1"
}

crypt_map()
{
	local map=$1 device=$2 sectors=$3 serial=$4 rc=0

	if [[ $map =~ ^[[:alnum:]_][[:alnum:]_.-]*$ && -b $device &&
	      $device != *[[:space:]]* && $sectors =~ ^[1-9][0-9]*$ ]]; then
		dmsetup create "$map" --table \
			"0 $sectors crypt aes-xts-plain64 :64:trusted:$map 0 $device 0" || rc=$?
	else
		rc=1
	fi
	if ! trusted_unlink "$serial"; then
		((rc)) || crypt_close "$map"
		return 1
	fi
	((rc == 0)) || return "$rc"
	if ! dmsetup mknodes "$map" || [[ ! -b /dev/mapper/$map ]]; then
		dmsetup remove --retry "$map"
		return 1
	fi
}

crypt_create()
{
	local serial blob

	serial=$(trusted_new_policy "$1" 64 "${@:4}") || return
	if ! blob=$(trusted_export "$serial"); then
		trusted_unlink "$serial"
		return 1
	fi
	crypt_map "$1" "$2" "$3" "$serial" || return
	printf '%s\n' "$blob"
}

crypt_unlock()
{
	local serial

	serial=$(trusted_load "$1" "$4") || return
	crypt_map "$1" "$2" "$3" "$serial"
}
