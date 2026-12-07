// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2004 IBM Corporation
 * Copyright (C) 2014 Intel Corporation
 * Copyright (C) 2026 Opinsys Oy
 */

#include <linux/asn1_encoder.h>
#include <linux/capability.h>
#include <linux/oid_registry.h>
#include <linux/string.h>
#include <linux/err.h>
#include <linux/tcg_hash.h>
#include <linux/tpm.h>

#include <keys/trusted-type.h>
#include <keys/trusted_tpm.h>

#include <linux/unaligned.h>

#include "tpm2key.asn1.h"
#include "trusted_tpm2_policy.h"

static u32 tpm2key_oid[] = { 2, 23, 133, 10, 1, 5 };

static int tpm2_key_parse_blob(struct tpm2_key_blob *blob, const u8 *data,
			       u32 len)
{
	if (len < 2 * sizeof(u16))
		return -EINVAL;

	blob->priv = data;
	blob->priv_len = get_unaligned_be16(data) + sizeof(u16);
	if (blob->priv_len + sizeof(u16) > len)
		return -E2BIG;

	blob->pub = data + blob->priv_len;
	blob->pub_len = get_unaligned_be16(blob->pub) + sizeof(u16);
	if (blob->priv_len + blob->pub_len > len)
		return -E2BIG;

	return 0;
}

static int tpm2_key_encode(struct trusted_key_payload *payload,
			   struct trusted_key_options *options,
			   const u8 *src, u32 len)
{
	struct trusted_key_tpm *private = options->private;
	const int SCRATCH_SIZE = PAGE_SIZE;
	u8 *scratch __free(kfree) = NULL;
	struct tpm2_key_blob blob;
	u8 *work, *work1;
	u8 *end_work;
	int ret;

	ret = tpm2_key_parse_blob(&blob, src, len);
	if (ret)
		return ret == -E2BIG ? -EIO : ret;

	scratch = kmalloc(SCRATCH_SIZE, GFP_KERNEL);
	if (!scratch)
		return -ENOMEM;

	work = scratch;
	end_work = scratch + SCRATCH_SIZE;

	work = asn1_encode_oid(work, end_work, tpm2key_oid,
			       asn1_oid_len(tpm2key_oid));

	if (private->blobauth_len == 0) {
		unsigned char bool[3], *w = bool;
		/* tag 0 is emptyAuth */
		w = asn1_encode_boolean(w, w + sizeof(bool), true);
		if (WARN(IS_ERR(w), "BUG: Boolean failed to encode"))
			return PTR_ERR(w);

		work = asn1_encode_tag(work, end_work, 0, bool, w - bool);
	}

	/*
	 * Assume both octet strings will encode to a 2 byte definite length
	 *
	 * Note: For a well behaved TPM, this warning should never
	 * trigger, so if it does there's something nefarious going on
	 */
	if (WARN(work - scratch + blob.pub_len + blob.priv_len + 14 > SCRATCH_SIZE,
		 "BUG: scratch buffer is too small")) {
		return -EINVAL;
	}

	work = asn1_encode_integer(work, end_work, private->keyhandle);
	work = asn1_encode_octet_string(work, end_work, blob.pub, blob.pub_len);
	work = asn1_encode_octet_string(work, end_work, blob.priv, blob.priv_len);

	work1 = payload->blob;
	work1 = asn1_encode_sequence(work1, work1 + sizeof(payload->blob),
				     scratch, work - scratch);
	if (IS_ERR(work1)) {
		ret = PTR_ERR(work1);
		pr_err("BUG: ASN.1 encoder failed with %d\n", ret);
		return ret;
	}

	return work1 - payload->blob;
}

static int tpm2_key_decode(struct trusted_key_payload *payload,
			   struct trusted_key_tpm *private,
			   struct tpm2_key_context *ctx)
{
	const u32 fixed = TPM2_OA_FIXED_TPM | TPM2_OA_FIXED_PARENT;
	struct tpm2_key_blob *blob = &ctx->blob;
	unsigned int len = payload->blob_len;
	const u8 *data = payload->blob;
	u32 attrs;
	int rc;

	if (len < 2 * sizeof(u16))
		return -EINVAL;

	if (data[0] == (ASN1_CONS_BIT | ASN1_SEQ)) {
		rc = asn1_ber_decoder(&tpm2key_decoder, ctx, data, len);
		if (rc)
			return rc;
		if (blob->priv_len < sizeof(u16) || blob->pub_len < sizeof(u16) ||
		    get_unaligned_be16(blob->priv) != blob->priv_len - sizeof(u16) ||
		    get_unaligned_be16(blob->pub) != blob->pub_len - sizeof(u16))
			return -EINVAL;
		if (blob->priv_len + blob->pub_len > len)
			return -E2BIG;
		private->keyhandle = ctx->parent;
	} else {
		payload->old_format = 1;
		rc = tpm2_key_parse_blob(blob, data, len);
		if (rc)
			return rc;
	}

	if (!private->keyhandle || blob->pub_len < 3 * sizeof(u16) + sizeof(u32))
		return -EINVAL;

	attrs = get_unaligned_be32(blob->pub + 3 * sizeof(u16));
	payload->migratable = (attrs & fixed) != fixed;

	if (ctx->policy->count) {
		if (private->policyhandle)
			return -EINVAL;
		return tpm2_policy_verify(ctx);
	}
	return 0;
}

int tpm2_key_secret(void *context, size_t hdrlen,
		    unsigned char tag,
		    const void *value, size_t vlen)
{
	return -EOPNOTSUPP;
}

int tpm2_key_rsa_parent(void *context, size_t hdrlen,
			unsigned char tag,
			const void *value, size_t vlen)
{
	const u8 *v = value;

	if (vlen != 1)
		return -EBADMSG;
	if (*v)
		return -EOPNOTSUPP;

	return 0;
}

int tpm2_key_parent(void *context, size_t hdrlen,
		  unsigned char tag,
		  const void *value, size_t vlen)
{
	struct tpm2_key_context *ctx = context;

	return tpm2_key_der_u32(value, vlen, &ctx->parent);
}

int tpm2_key_type(void *context, size_t hdrlen,
		unsigned char tag,
		const void *value, size_t vlen)
{
	enum OID oid = look_up_OID(value, vlen);

	if (oid != OID_TPMSealedData) {
		char buffer[50];

		sprint_oid(value, vlen, buffer, sizeof(buffer));
		pr_debug("OID is \"%s\" which is not TPMSealedData\n",
			 buffer);
		return -EINVAL;
	}

	return 0;
}

int tpm2_key_pub(void *context, size_t hdrlen,
	       unsigned char tag,
	       const void *value, size_t vlen)
{
	struct tpm2_key_context *ctx = context;

	ctx->blob.pub = value;
	ctx->blob.pub_len = vlen;

	return 0;
}

int tpm2_key_priv(void *context, size_t hdrlen,
		unsigned char tag,
		const void *value, size_t vlen)
{
	struct tpm2_key_context *ctx = context;

	ctx->blob.priv = value;
	ctx->blob.priv_len = vlen;

	return 0;
}

/**
 * tpm2_prepare_parent() - Initialize a Create or Load command
 * @chip:	TPM chip to use
 * @private:	parent handle and authorization
 * @cmd:	command code
 * @primary:	temporary primary to flush even on error, or zero
 *
 * Return: 0 on success or a negative error code.
 */
static int tpm2_prepare_parent(struct tpm_chip *chip,
			       const struct trusted_key_tpm *private,
			       enum tpm2_command_codes cmd, u32 *primary)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	u8 attrs = cmd == TPM2_CC_CREATE ? TPM2_SA_DECRYPT : 0;
	u8 name[TPM2_MAX_NAME_SIZE];
	u32 parent = private->keyhandle;
	u16 name_size = 0;
	int rc;

	*primary = 0;
	if (tpm2_handle_mso(parent) == TPM2_MSO_PERMANENT) {
		if (parent != TPM2_RH_OWNER && parent != TPM2_RH_ENDORSEMENT &&
		    parent != TPM2_RH_PLATFORM)
			return -EINVAL;
		if (memchr_inv(private->keyauth, 0, sizeof(private->keyauth)))
			return -EINVAL;
		/* Failed hierarchy authorization can lock out the entire TPM. */
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;

		/* CreatePrimary starts the session before taking a slot. */
		rc = tpm2_create_primary(chip, parent, primary, name);
		if (rc)
			return tpm_ret_to_err(rc);
		parent = *primary;
		name_size = TPM2_H2_NAME_SIZE;
	} else if (tpm2_integrity_enabled(chip)) {
		rc = tpm2_read_public(chip, parent, name);
		if (rc < 0)
			return rc;
		name_size = rc;
		rc = tpm2_start_auth_session(chip);
		if (rc)
			return tpm_ret_to_err(rc);
	}

	tpm_buf_init(buf, TPM2_ST_SESSIONS, cmd);
	rc = tpm_buf_append_name(chip, parent, name, name_size);
	if (rc)
		return rc;

	tpm_buf_append_hmac_session(chip, attrs, private->keyauth,
				    *primary ? 0 : TPM_DIGEST_SIZE);
	return 0;
}

/**
 * tpm2_seal_trusted() - seal the payload of a trusted key
 *
 * @chip: TPM chip to use
 * @payload: the key data in clear and encrypted form
 * @options: authentication values and other options
 *
 * Return: 0 on success or a negative error code.
 */
int tpm2_seal_trusted(struct tpm_chip *chip,
		      struct trusted_key_payload *payload,
		      struct trusted_key_options *options)
{
	struct trusted_key_tpm *private = options->private;
	struct tpm_buf *buf = tpm_chip_buf(chip);
	off_t offset = TPM_HEADER_SIZE;
	u32 primary;
	int blob_len = 0;
	u32 flags;
	int hash;
	int rc;

	hash = tpm2_find_hash_alg(private->hash);
	if (hash < 0)
		return hash;

	if (!private->keyhandle ||
	    private->blobauth_len > hash_digest_size[private->hash])
		return -EINVAL;

	rc = tpm_try_get_ops(chip);
	if (rc)
		return rc;

	rc = tpm2_prepare_parent(chip, private, TPM2_CC_CREATE, &primary);
	if (rc)
		goto out;

	/* sensitive */
	tpm_buf_append_u16(buf, 2 * sizeof(u16) + private->blobauth_len + payload->key_len);
	tpm_buf_append_u16(buf, private->blobauth_len);
	tpm_buf_append(buf, private->blobauth, private->blobauth_len);
	tpm_buf_append_u16(buf, payload->key_len);
	tpm_buf_append(buf, payload->key, payload->key_len);

	/* public */
	tpm_buf_append_u16(buf, 5 * sizeof(u16) + sizeof(u32) + private->policydigest_len);
	tpm_buf_append_u16(buf, TCG_ALG_KEYEDHASH);
	tpm_buf_append_u16(buf, hash);

	/* key properties */
	flags = 0;
	flags |= private->policydigest_len ? 0 : TPM2_OA_USER_WITH_AUTH;
	flags |= payload->migratable ? 0 : (TPM2_OA_FIXED_TPM | TPM2_OA_FIXED_PARENT);
	tpm_buf_append_u32(buf, flags);

	/* policy */
	tpm_buf_append_u16(buf, private->policydigest_len);
	tpm_buf_append(buf, private->policydigest, private->policydigest_len);

	/* public parameters */
	tpm_buf_append_u16(buf, TCG_ALG_NULL);
	tpm_buf_append_u16(buf, 0);

	/* outside info */
	tpm_buf_append_u16(buf, 0);

	/* creation PCR */
	tpm_buf_append_u32(buf, 0);

	rc = tpm_transmit_cmd(chip, 4, "TPM2_Create");
	if (rc)
		goto out;

	blob_len = tpm_buf_read_u32(buf, &offset);
	if (buf->flags & TPM_BUF_INVALID) {
		rc = -E2BIG;
		goto out;
	}

	if (buf->length - offset < blob_len) {
		rc = -EFAULT;
		goto out;
	}

	blob_len = tpm2_key_encode(payload, options, &buf->data[offset], blob_len);
	if (blob_len < 0)
		rc = blob_len;

out:
	if (!rc)
		payload->blob_len = blob_len;

	if (primary)
		tpm2_flush_context(chip, primary);
	tpm_put_ops(chip);
	return tpm_ret_to_err(rc);
}

/* TPM2_Load and TPM2_Unseal both return a single TPM2B parameter. */
static const u8 *tpm2_read_parameter(struct tpm_buf *buf, off_t offset, u16 *len)
{
	u32 param_len;

	if (get_unaligned_be16(buf->data) != TPM2_ST_SESSIONS ||
	    offset + sizeof(param_len) + sizeof(*len) > buf->length)
		return NULL;

	param_len = tpm_buf_read_u32(buf, &offset);
	*len = tpm_buf_read_u16(buf, &offset);
	if (param_len != sizeof(*len) + *len || offset + *len > buf->length)
		return NULL;

	return buf->data + offset;
}

/**
 * tpm2_load_cmd() - execute a TPM2_Load command
 *
 * @chip: TPM chip to use
 * @private: parent handle and authorization
 * @ctx: decoded key, updated with the loaded handle and name
 *
 * Return: 0 on success or a negative error code.
 */
static int tpm2_load_cmd(struct tpm_chip *chip,
			 const struct trusted_key_tpm *private,
			 struct tpm2_key_context *ctx)
{
	const struct tpm2_key_blob *blob = &ctx->blob;
	struct tpm_buf *buf = tpm_chip_buf(chip);
	off_t offset = TPM_HEADER_SIZE;
	u32 primary;
	u16 digest_size;
	const u8 *name;
	u16 name_alg;
	int rc;

	rc = tpm2_prepare_parent(chip, private, TPM2_CC_LOAD, &primary);
	if (rc)
		goto out;

	tpm_buf_append(buf, blob->priv, blob->priv_len);
	tpm_buf_append(buf, blob->pub, blob->pub_len);

	rc = tpm_transmit_cmd(chip, sizeof(ctx->handle), "TPM2_Load");
	if (rc)
		goto out;

	ctx->handle = tpm_buf_read_u32(buf, &offset);
	if (tpm2_handle_mso(ctx->handle) != TPM2_MSO_VOLATILE) {
		rc = -EIO;
		goto out;
	}

	if (!tpm2_integrity_enabled(chip) && !ctx->policy->auth_value)
		goto out;

	name_alg = get_unaligned_be16(blob->pub + 2 * sizeof(u16));
	digest_size = tcg_hash_digestsize(name_alg);
	name = tpm2_read_parameter(buf, offset, &ctx->name_size);
	if (!name || !digest_size || ctx->name_size != sizeof(name_alg) + digest_size ||
	    ctx->name_size > sizeof(ctx->name) || get_unaligned_be16(name) != name_alg) {
		tpm2_flush_context(chip, ctx->handle);
		rc = -EIO;
		goto out;
	}
	memcpy(ctx->name, name, ctx->name_size);
out:
	if (primary)
		tpm2_flush_context(chip, primary);

	return tpm_ret_to_err(rc);
}

/**
 * tpm2_unseal_cmd() - execute a TPM2_Unseal command
 *
 * @chip: TPM chip to use
 * @payload: the key data in clear and encrypted form
 * @private: object authorization and policy handle
 * @ctx: loaded key and verified TPMKey policy
 *
 * Return: 0 on success or a negative error code.
 */
static int tpm2_unseal_cmd(struct tpm_chip *chip,
			   struct trusted_key_payload *payload,
			   const struct trusted_key_tpm *private,
			   const struct tpm2_key_context *ctx)
{
	unsigned int min_len = payload->old_format ? MIN_KEY_SIZE : 1;
	const struct tpm2_policy *policy = ctx->policy;
	u32 policy_handle = private->policyhandle;
	struct tpm_buf *buf = tpm_chip_buf(chip);
	const u8 *data;
	u16 data_len;
	int rc;

	if (policy->count) {
		rc = tpm2_start_policy_session(chip, policy->auth_value,
					       policy->hash_alg, &policy_handle);
		if (rc)
			return rc;
		rc = tpm2_policy_run(chip, policy, policy_handle);
		if (rc)
			goto out_session;
	}

	if (!policy->auth_value) {
		rc = tpm2_start_auth_session(chip);
		if (rc)
			goto out_session;
	}
	tpm_buf_init(buf, TPM2_ST_SESSIONS, TPM2_CC_UNSEAL);
	rc = tpm_buf_append_name(chip, ctx->handle, ctx->name, ctx->name_size);
	if (rc)
		goto out_session;

	if (policy->auth_value || !policy_handle) {
		u8 attrs = tpm2_integrity_enabled(chip) ? TPM2_SA_ENCRYPT : 0;

		tpm_buf_append_hmac_session(chip, attrs, private->blobauth,
					    private->blobauth_len);
	} else {
		/* Only external policy sessions can use PolicyPassword. */
		unsigned int len = policy->count ? 0 : private->blobauth_len;

		tpm_buf_append_u32(buf, 9 + len);
		tpm_buf_append_u32(buf, policy_handle);
		tpm_buf_append_u16(buf, 0);
		tpm_buf_append_u8(buf, policy->count ? TPM2_SA_CONTINUE_SESSION : 0);
		tpm_buf_append_u16(buf, len);
		tpm_buf_append(buf, private->blobauth, len);

		/* Keep the response encryption key independent of the authValue. */
		if (tpm2_integrity_enabled(chip))
			tpm_buf_append_hmac_session(chip, TPM2_SA_ENCRYPT, NULL, 0);
	}

	rc = tpm_transmit_cmd(chip, 6, "TPM2_Unseal");
	if (rc)
		goto out_session;

	data = tpm2_read_parameter(buf, TPM_HEADER_SIZE, &data_len);
	if (!data || data_len < min_len || data_len > MAX_KEY_SIZE) {
		rc = -EFAULT;
		goto out_session;
	}

	if (payload->old_format) {
		/* The migratable flag is at the end of the legacy payload. */
		data_len--;
		payload->migratable = data[data_len];
	}
	memcpy(payload->key, data, data_len);
	payload->key_len = data_len;
	payload->has_policy = policy->count != 0;

out_session:
	if (policy->auth_value)
		tpm2_end_auth_session(chip);
	else if (policy->count)
		tpm2_flush_context(chip, policy_handle);
	return tpm_ret_to_err(rc);
}

/**
 * tpm2_unseal_trusted() - unseal the payload of a trusted key
 *
 * @chip: TPM chip to use
 * @payload: the key data in clear and encrypted form
 * @options: authentication values and other options
 *
 * Return: 0 on success or a negative error code.
 */
int tpm2_unseal_trusted(struct tpm_chip *chip,
			struct trusted_key_payload *payload,
			struct trusted_key_options *options)
{
	struct trusted_key_tpm *private = options->private;
	struct tpm2_key_context ctx = {};
	struct tpm2_policy policy = {};
	int rc;

	ctx.policy = &policy;
	rc = tpm2_key_decode(payload, private, &ctx);
	if (rc)
		return rc;

	rc = tpm_try_get_ops(chip);
	if (rc)
		return rc;

	rc = tpm2_load_cmd(chip, private, &ctx);
	if (!rc) {
		rc = tpm2_unseal_cmd(chip, payload, private, &ctx);
		tpm2_flush_context(chip, ctx.handle);
	}
	tpm_put_ops(chip);
	return rc;
}
