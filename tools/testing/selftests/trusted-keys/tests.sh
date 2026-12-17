#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Opinsys Oy

set -Eeuo pipefail
cd "$(dirname "$0")"
case $1 in
reload|rebind) source ./lifecycle.sh ;;
*) source ./fixtures.sh ;;
esac

reject()
{
	local expected=$1 payload=$2 result
	shift 2

	if result=$("$@" keyctl add trusted rejected "$payload" @s 2>&1) ||
	   [[ $result != "add_key: $expected" ]]; then
		printf 'Expected add_key: %s; got: %s\n' "$expected" "$result"
		return 1
	fi
	ring_contains ''
}

policy_roundtrip()
{
	local -a policy options=()
	local key blob

	case $1 in
	password|authvalue)
		options=(blobauth=test)
		blob=$(trusted_seal 32 40000001 sha256 --policy 'authvalue()' \
			--password 74657374)
		if [[ $1 == password ]]; then
			# Replace the DER command code for PolicyAuthValue with PolicyPassword.
			replace_field blob 0202016b 0202018c
			reject 'Operation not supported' "load $blob ${options[*]}"
			return
		fi ;;
	authorize|alternatives)
		need mktemp rm
		blob=$(signed_policy "$1") ;;
	mismatch)
		measured_policy policy recovery
		blob=$(trusted_seal 32 40000001 "${policy[@]}")
		replace_field blob "$recovery_digest" "01${recovery_digest:2}"
		reject 'Invalid argument' "load $blob"
		return ;;
	empty_policy)
		blob=$(trusted_seal 32 40000001 sha256 --description test)
		# Replace the description with empty policy and authPolicy sequences.
		replace_field blob a4060c0474657374 a1023000a3023000 ;;
	esac

	key=$(trusted_load recovered "$blob" "${options[@]}")
	ring_contains "$key"
	trusted_unlink "$key"
}

crypt_roundtrip()
(
	local -a policy
	local -r sectors=2048
	local blob rc=0 targets loop='' active='' work map

	measured_policy policy "$1"
	need dmsetup losetup truncate dd cmp mktemp rm
	[[ -c /dev/mapper/control && -c /dev/loop-control ]] || skip 'dm and loop devices required'
	targets=$(dmsetup targets)
	if [[ ! $targets =~ (^|$'\n')crypt[[:space:]] ]]; then
		need modprobe
		modprobe dm_crypt || skip 'dm-crypt required'
	fi
	work=$(mktemp -d)
	map=trusted-keys-${work##*.}
	trap 'cleanup_crypt "$?" "$active" "$loop" "$work"' EXIT
	trap 'exit 1' HUP INT TERM
	truncate -s "$((sectors * 512))" "$work/disk"
	dd if=/dev/urandom of="$work/plain" bs=512 count=1 iflag=fullblock status=none
	loop=$(losetup -f --show "$work/disk")

	blob=$(crypt_create "$map" "$loop" "$sectors" 40000001 "${policy[@]}")
	active=$map
	dd if="$work/plain" of="/dev/mapper/$map" conv=nocreat,fsync status=none
	crypt_close "$map"
	active=''

	cmp -s -n 512 "$work/plain" "$work/disk" || rc=$?
	((rc == 1))
	crypt_unlock "$map" "$loop" "$sectors" "$blob"
	active=$map
	cmp -n 512 "$work/plain" "/dev/mapper/$map"
)

cleanup_crypt()
{
	local rc=$1 map=$2 loop=$3 work=$4

	if [[ $map ]]; then
		crypt_close "$map" || rc=1
	fi
	if [[ $loop ]]; then
		losetup -d "$loop" || rc=1
	fi
	rm -rf -- "$work" || rc=1
	exit "$rc"
}

serial_lookup()
(
	local -a policy
	local key='' blob result

	measured_policy policy direct
	blob=$(trusted_seal 64 40000001 "${policy[@]}")
	ring_contains ''

	# The user keyring outlives the private session if the move fails.
	keyctl link @u @s
	trap 'if [[ $key ]]; then keyctl unlink "$key" @u || exit 1; fi' EXIT
	trap 'exit 1' HUP INT TERM
	key=$(trusted_load_user "serial-$$-$RANDOM" 40000001 "$blob")
	[[ $key =~ ^[1-9][0-9]*$ ]] || { key=''; return 1; }
	keyctl move "$key" @u @s
	trap - EXIT
	keyctl unlink @u @s
	ring_contains "$key"
	keyctl setperm "$key" 0x0a000000
	result=$(keyctl pipe "$key")
	[[ $result == "$blob" ]]
	if result=$(keyctl session - keyctl pipe "$key" 2>&1) ||
	   [[ $result != *'keyctl_read_alloc: Permission denied' ]]; then
		echo 'Expected the other session to be denied access'
		return 1
	fi
	trusted_unlink "$key"
)

evm_roundtrip()
{
	local -a policy blobs serials
	local name="master-$$-$RANDOM" probe record restored rc=0

	measured_policy policy direct
	if probe=$(keyctl add encrypted probe '' @s 2>&1); then
		keyctl unlink "$probe" @s
		return 1
	fi
	case $probe in
	'add_key: Invalid argument') ;;
	'add_key: No such device')
		need modprobe
		modprobe encrypted_keys || skip 'Encrypted keys required' ;;
	*) echo "$probe"; return 1 ;;
	esac
	if ! record=$(evm_create "$name" 40000001 "${policy[@]}" 2>&1); then
		case $record in
		'keyctl_read_alloc: Operation not supported')
			skip 'Trusted master support required' ;;
		*) echo "$record"; return 1 ;;
		esac
	fi
	ring_contains ''
	mapfile -t blobs <<<"$record"
	((${#blobs[@]} == 2))
	evm_restore serials "$name" "${blobs[@]}"
	restored=$(keyctl pipe "${serials[1]}") || rc=$?
	evm_close "${serials[@]}" || return
	((rc == 0)) || return "$rc"
	[[ $restored == "${blobs[1]}" ]]
}

trap '(( $? == 4 )) || echo "Failed at ${BASH_SOURCE[0]}:$LINENO" >&2' ERR
case $1 in
negative_parent|padded_parent) ;;
*) [[ ${TRUSTED_KEYS_EMPTY_OWNER:-0} == 1 ]] ||
	   skip 'Set TRUSTED_KEYS_EMPTY_OWNER=1 for empty TPM owner auth' ;;
esac
case $1 in
negative_parent|padded_parent|unprivileged) ;;
*) has_cap 21 || skip 'CAP_SYS_ADMIN required to seal under the owner hierarchy' ;;
esac
case $1 in
reload|rebind) reload_module "$@"; exit ;;
negative_parent|padded_parent|unprivileged|keyauth) ;;
*) require_fixtures ;;
esac
require_tpm_keys
case $1 in
negative_parent) reject 'Bad message' 'load 301206066781050a010502048100000104000400' ;;
padded_parent) reject 'Bad message' 'load 301006066781050a01050202000104000400' ;;
unprivileged)
	if has_cap 21; then
		has_cap 8 || skip 'CAP_SETPCAP required to drop CAP_SYS_ADMIN'
		need setpriv
		reject 'Operation not permitted' 'new 32 keyhandle=40000001' \
			setpriv --bounding-set=-sys_admin --inh-caps=-sys_admin \
			--ambient-caps=-sys_admin
	else
		reject 'Operation not permitted' 'new 32 keyhandle=40000001'
	fi ;;
keyauth)
	reject 'Invalid argument' \
		'new 32 keyhandle=40000001 keyauth=0100000000000000000000000000000000000000' ;;
password|authvalue|authorize|alternatives|empty_policy|mismatch) policy_roundtrip "$1" ;;
direct|recovery)
	source ./crypt.sh
	crypt_roundtrip "$1" ;;
serial) serial_lookup ;;
evm)
	source ./evm.sh
	evm_roundtrip ;;
*) exit 1 ;;
esac
ring_contains ''
