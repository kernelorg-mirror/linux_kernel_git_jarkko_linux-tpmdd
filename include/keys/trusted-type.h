/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2010 IBM Corporation
 * Author: David Safford <safford@us.ibm.com>
 */

#ifndef _KEYS_TRUSTED_TYPE_H
#define _KEYS_TRUSTED_TYPE_H

#include <linux/key.h>
#include <linux/rcupdate.h>
#include <linux/tpm.h>

#ifdef pr_fmt
#undef pr_fmt
#endif

#define pr_fmt(fmt) "trusted_key: " fmt

#define MIN_KEY_SIZE			32
#define MAX_KEY_SIZE			128
#if IS_ENABLED(CONFIG_TRUSTED_KEYS_TPM)
#define MAX_BLOB_SIZE			2048
#elif IS_ENABLED(CONFIG_TRUSTED_KEYS_PKWM)
#define MAX_BLOB_SIZE			1152
#else
#define MAX_BLOB_SIZE                   512
#endif
#define MAX_PCRINFO_SIZE		64
#define MAX_DIGEST_SIZE			64

struct kernel_pkey_params;
struct kernel_pkey_query;

/**
 * struct trusted_key_payload - In-kernel representation of a trusted key
 * @rcu:	RCU head for deferred payload reclamation on key update.
 * @key_len:	Byte length of the unsealed symmetric @key, or %0 when the
 *		payload represents a hardware-bound asymmetric key.
 * @blob_len:	Byte length of the trust-source-wrapped @blob.
 * @migratable:	Non-zero if the key may be resealed with %KEYCTL_UPDATE.
 * @old_format:	Non-zero if @blob uses the legacy non-ASN.1 TPM 2.0 format.
 * @private:	Optional backend-owned runtime context freed sensitively with
 *		the payload.
 * @key:	Unsealed symmetric key material for in-kernel consumers.
 * @blob:	Wrapped key blob exported in ASCII hex by %KEYCTL_READ.
 */
struct trusted_key_payload {
	struct rcu_head rcu;
	unsigned int key_len;
	unsigned int blob_len;
	unsigned char migratable;
	unsigned char old_format;
	void *private;
	unsigned char key[MAX_KEY_SIZE + 1];
	unsigned char blob[MAX_BLOB_SIZE];
};

struct trusted_key_options {
	uint16_t keytype;
	void *private;
};

/**
 * struct trusted_key_ops - Trust source backend operations
 * @migratable:			Default migratability flag for newly sealed
 *				symmetric keys (%1 if resealing is supported).
 * @init:			Initialize the trust source backend.
 * @seal:			Seal @p->key into @p->blob for ``"new"`` and
 *				``"update"`` commands.
 * @unseal:			Unseal a symmetric @p->blob into @p->key, or
 *				validate and populate @p->private for an
 *				asymmetric key blob (``p->key_len == 0``).
 * @get_random:			Optional callback to draw @key_len random bytes
 *				from the trust source RNG.
 * @asym_query:			Optional callback to query asymmetric key size,
 *				buffer bounds, and supported operations.
 * @asym_eds_op:		Optional callback to encrypt, decrypt, or sign
 *				with an asymmetric trusted key.
 * @asym_verify_signature:	Optional callback to verify a signature with an
 *				asymmetric trusted key.
 * @exit:			Tear down the trust source backend.
 *
 * A backend that supports asymmetric keys provides @asym_query, @asym_eds_op,
 * and @asym_verify_signature, and selects %CONFIG_HAVE_TRUSTED_KEYS_ASYMMETRIC.
 */
struct trusted_key_ops {
	unsigned char migratable;
	int (*init)(void);
	int (*seal)(struct trusted_key_payload *p, char *datablob);
	int (*unseal)(struct trusted_key_payload *p, char *datablob);
	int (*get_random)(unsigned char *key, size_t key_len);
	int (*asym_query)(const struct trusted_key_payload *p,
			  const struct kernel_pkey_params *params,
			  struct kernel_pkey_query *info);
	int (*asym_eds_op)(const struct trusted_key_payload *p,
			   struct kernel_pkey_params *params,
			   const void *in, void *out);
	int (*asym_verify_signature)(const struct trusted_key_payload *p,
				     struct kernel_pkey_params *params,
				     const void *in, const void *in2);
	void (*exit)(void);
};

struct trusted_key_source {
	char *name;
	struct trusted_key_ops *ops;
};

extern struct key_type key_type_trusted;

#ifdef CONFIG_TRUSTED_KEYS_DEBUG
extern bool trusted_debug;

static inline void dump_payload(struct trusted_key_payload *p)
{
	if (!trusted_debug)
		return;

	pr_debug("key_len %d\n", p->key_len);
	print_hex_dump_debug("key ", DUMP_PREFIX_NONE,
			     16, 1, p->key, p->key_len, 0);
	pr_debug("bloblen %d\n", p->blob_len);
	print_hex_dump_debug("blob ", DUMP_PREFIX_NONE,
			     16, 1, p->blob, p->blob_len, 0);
	pr_debug("migratable %d\n", p->migratable);
}
#else
static inline void dump_payload(struct trusted_key_payload *p)
{
}
#endif

#endif /* _KEYS_TRUSTED_TYPE_H */
