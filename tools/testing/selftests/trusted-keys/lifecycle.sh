#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

source "$(dirname "${BASH_SOURCE[0]}")/common.sh" || return

remove_consumer()
{
	local refcnt=/sys/module/$1/refcnt

	if [[ $2 == 0 && -r $refcnt && $(<"$refcnt") == 0 ]]; then
		rmmod "$1"
	fi
}

reload_module()
(
	set -euo pipefail
	local blob module plan action path vermagic
	local root=/sys/module/trusted tpm=/sys/class/tpm/$TPM_DEVICE
	local device='' driver='' name='' restore=0 key=''
	local -a modules=()

	[[ ${TRUSTED_KEYS_TEST_VM:-0} == 1 ]] ||
		skip 'Set TRUSTED_KEYS_TEST_VM=1 in a disposable VM with a vTPM'
	has_cap 16 || skip 'CAP_SYS_MODULE required'
	need modprobe rmmod
	[[ -r /proc/sys/kernel/modules_disabled ]] || skip 'Module support required'
	[[ $(</proc/sys/kernel/modules_disabled) == 0 ]] || skip 'Module changes disabled'
	if [[ $1 == rebind ]]; then
		[[ -r /sys/class/dmi/id/sys_vendor && $(</sys/class/dmi/id/sys_vendor) == QEMU ]] ||
			skip 'QEMU guest required for TPM rebind'
		need realpath
		device=$(realpath -e "$tpm/device") || skip 'TPM parent device required'
		driver=$(realpath -e "$device/driver") || skip 'TPM driver required'
		name=${device##*/}
		[[ -w $driver/bind && -w $driver/unbind ]] || skip 'TPM driver controls required'

		remove_consumer dm_crypt "$2"
		remove_consumer encrypted_keys "$3"
	fi
	if [[ -d $root ]]; then
		[[ -r $root/refcnt && $(<"$root/refcnt") == 0 ]] ||
			skip 'An unloadable, unused trusted.ko is required'
		modprobe --show-depends trusted >/dev/null || skip 'trusted.ko required'
		restore=1
	else
		need modinfo
		vermagic=$(modinfo -F vermagic trusted) || skip 'trusted.ko required'
		[[ " $vermagic " == *' mod_unload '* ]] || skip 'Module unloading required'
		plan=$(modprobe -n -v --first-time trusted source=tpm) || skip 'trusted.ko required'
		while read -r action path _; do
			[[ $action == insmod && $path == /*.ko* ]] ||
				skip 'Cannot track trusted.ko dependencies'
			module=${path##*/}
			module=${module%%.ko*}
			modules=("${module//-/_}" "${modules[@]}")
		done <<<"$plan"
		[[ ${modules[0]:-} == trusted ]] || skip 'trusted.ko required'
	fi

	trap 'cleanup_modules "$?" "$key" "$driver" "$device" "$restore" "${modules[@]}"' EXIT
	trap 'exit 1' HUP INT TERM
	if ((!restore)); then
		modprobe --first-time trusted source=tpm
	fi
	require_tpm_keys
	key=$(trusted_new sealed 32 40000001)
	blob=$(trusted_export "$key")
	[[ ${blob,,} == 30*06066781050a0105* ]]
	trusted_unlink "$key"
	key=''
	rmmod trusted
	if [[ $1 == rebind ]]; then
		printf '%s' "$name" >"$driver/unbind"
		[[ ! -e $tpm ]]
		printf '%s' "$name" >"$driver/bind"
		[[ -d $device/driver ]]
	fi
	modprobe --first-time trusted source=tpm
	key=$(trusted_load recovered "$blob")
	ring_contains "$key"
	trusted_unlink "$key"
	key=''
	ring_contains ''
)

cleanup_modules()
{
	local rc=$1 key=$2 driver=$3 device=$4 restore=$5 module
	shift 5

	if [[ $key ]]; then
		trusted_unlink "$key" || rc=1
	fi
	if [[ $driver && ! -d $device/driver ]]; then
		printf '%s' "${device##*/}" >"$driver/bind" || rc=1
	fi
	if ((restore)) && [[ ! -d /sys/module/trusted ]]; then
		modprobe --first-time trusted source=tpm || rc=1
	fi
	for module; do
		if [[ -d /sys/module/$module ]]; then
			rmmod "$module" || rc=1
		fi
	done
	exit "$rc"
}
