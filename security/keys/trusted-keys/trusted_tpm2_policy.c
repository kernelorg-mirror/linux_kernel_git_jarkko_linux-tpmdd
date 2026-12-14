// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2019 James.Bottomley@HansenPartnership.com
 * Copyright (C) 2026 Opinsys Oy
 */

#include <crypto/utils.h>
#include <keys/trusted-type.h>
#include <keys/trusted_tpm.h>
#include <linux/bits.h>
#include <linux/overflow.h>
#include <linux/tcg_hash.h>
#include <linux/unaligned.h>

#include "tpm2key.asn1.h"
#include "trusted_tpm2_policy.h"

#define TPM2_MAX_POLICY_BRANCHES	8
#define TPM2_MAX_POLICY_PCR_BANKS	16
#define TPM2_MAX_POLICY_PCR_SELECT	4

static_assert(TPM_MAX_BLOB_SIZE <= U16_MAX);
static_assert(TPM2_MAX_POLICY_COMMANDS * TPM2_MAX_DIGEST_SIZE <= U16_MAX);

struct tpm2_policy_signer {
	u16 alg;
	u16 digest_size;
	u16 pub_len;
	u16 ref_len;
	u8 name[TPM2_MAX_NAME_SIZE];
	u16 approved_len;
	u32 skip_paths;
	u8 approved[] __counted_by(approved_len);
};

static_assert(sizeof_field(struct tpm2_policy_signer, skip_paths) * BITS_PER_BYTE >=
	      TPM2_MAX_POLICY_COMMANDS);

static u8 *tpm2_policy_approved(const struct tpm2_policy *policy, unsigned int path)
{
	return policy->signer->approved + path * policy->digest_size;
}

void tpm2_policy_free(struct tpm2_policy *policy)
{
	if (!policy)
		return;
	kfree(policy->signer);
	kfree(policy);
}

int tpm2_key_policy_code(void *context, size_t hdrlen, unsigned char tag,
			 const void *value, size_t vlen)
{
	struct tpm2_key_context *ctx = context;
	struct tpm2_policy *policy;
	u32 code;
	int ret;

	ret = tpm2_key_der_u32(value, vlen, &code);
	if (ret)
		return ret;

	policy = ctx->policy;
	if (!policy) {
		policy = kzalloc_obj(*policy);
		if (!policy)
			return -ENOMEM;
		ctx->policy = policy;
	} else if (policy->count >= ARRAY_SIZE(policy->cmds)) {
		return -E2BIG;
	}

	policy->cmds[policy->count].code = code;
	return 0;
}

int tpm2_key_policy_params(void *context, size_t hdrlen, unsigned char tag,
			   const void *value, size_t vlen)
{
	struct tpm2_key_context *ctx = context;
	struct tpm2_policy *policy = ctx->policy;
	struct tpm2_policy_cmd *cmd;
	size_t offset;

	if (!policy->count)
		policy->params = value;
	offset = (const u8 *)value - policy->params;
	if (range_end_overflows_t(size_t, offset, vlen, TPM_MAX_BLOB_SIZE))
		return -E2BIG;

	/* The preceding commandCode action caps the number of entries. */
	cmd = &policy->cmds[policy->count++];
	cmd->offset = offset;
	cmd->len = vlen;
	return 0;
}

int tpm2_key_policy_end(void *context, size_t hdrlen, unsigned char tag,
			const void *value, size_t vlen)
{
	struct tpm2_key_context *ctx = context;

	if (ctx->policy)
		ctx->policy->end[0] = ctx->policy->count;
	return 0;
}

int tpm2_key_auth_policy(void *context, size_t hdrlen, unsigned char tag,
			 const void *value, size_t vlen)
{
	struct tpm2_key_context *ctx = context;
	struct tpm2_policy *policy;

	policy = ctx->policy;
	if (!policy || !policy->end[0] || policy->end[policy->nr_paths] == policy->count)
		return -EINVAL;
	policy->end[++policy->nr_paths] = policy->count;
	return 0;
}

static int tpm2_policy_parse_pcr(const u8 *params, size_t len, u16 digest_size)
{
	size_t offset = sizeof(u32);
	u32 count;
	u8 size;

	if (len < digest_size + sizeof(u32))
		return -EINVAL;

	len -= digest_size;
	count = get_unaligned_be32(params);
	if (!count || count > TPM2_MAX_POLICY_PCR_BANKS)
		return -EINVAL;

	while (count--) {
		if (len - offset < sizeof(u16) + sizeof(u8))
			return -EINVAL;
		offset += sizeof(u16);
		size = params[offset++];
		if (size > TPM2_MAX_POLICY_PCR_SELECT || size > len - offset)
			return -EINVAL;
		offset += size;
	}

	return offset == len ? 0 : -EINVAL;
}

static void tpm2_policy_hash_start(const struct tpm2_policy *policy,
				   union tcg_hash_ctx *hash,
				   const u8 *digest, u32 command)
{
	__be32 code = cpu_to_be32(command);
	u16 alg = policy->hash_alg;

	tcg_hash_init(alg, hash);
	tcg_hash_update(alg, hash, digest, policy->digest_size);
	tcg_hash_update(alg, hash, &code, sizeof(code));
}

static int tpm2_policy_step(struct tpm2_policy *policy, const struct tpm2_policy_cmd *cmd,
			    u8 *digest)
{
	const u8 *params = policy->params + cmd->offset;
	u16 size = policy->digest_size;
	u8 args[TPM2_MAX_DIGEST_SIZE];
	u16 alg = policy->hash_alg;
	union tcg_hash_ctx hash;
	u16 len = cmd->len;
	int rc;

	switch (cmd->code) {
	case TPM2_CC_POLICY_PCR:
		rc = tpm2_policy_parse_pcr(params, len, size);
		if (rc)
			return rc;
		break;
	case TPM2_CC_POLICY_COMMAND_CODE:
		if (len != sizeof(u32))
			return -EINVAL;
		break;
	case TPM2_CC_POLICY_LOCALITY:
		if (len != sizeof(u8) || !*params)
			return -EINVAL;
		/* Intersect ordinary masks, but hash the input locality. */
		if (!policy->locality)
			policy->locality = *params;
		else if (policy->locality < 32 && *params < 32)
			policy->locality &= *params;
		else if (policy->locality != *params)
			return -EINVAL;
		if (!policy->locality)
			return -EINVAL;
		break;
	case TPM2_CC_POLICY_COUNTER_TIMER:
		/* operandB || offset || operation, without the TPM2B size. */
		if (len < 2 * sizeof(u16) || len - 2 * sizeof(u16) > sizeof(args))
			return -EINVAL;
		tcg_hash_init(alg, &hash);
		tcg_hash_update(alg, &hash, params, len);
		tcg_hash_final(alg, &hash, args);
		params = args;
		len = size;
		break;
	case TPM2_CC_POLICY_AUTH_VALUE:
		if (len)
			return -EINVAL;
		policy->auth_value = true;
		break;
	default:
		return -EOPNOTSUPP;
	}

	tpm2_policy_hash_start(policy, &hash, digest, cmd->code);
	if (len)
		tcg_hash_update(alg, &hash, params, len);
	tcg_hash_final(alg, &hash, digest);
	return 0;
}

static int tpm2_policy_path(struct tpm2_policy *policy, unsigned int n,
			    unsigned int end, u8 *digest)
{
	unsigned int i;
	int rc;

	memset(digest, 0, policy->digest_size);
	for (i = policy->end[n]; i < end; i++) {
		const struct tpm2_policy_cmd *cmd = &policy->cmds[i];

		if (cmd->code != TPM2_CC_POLICY_PCR && cmd->code != TPM2_CC_POLICY_COUNTER_TIMER &&
		    !(policy->signer && cmd->code == TPM2_CC_POLICY_COMMAND_CODE))
			return -EOPNOTSUPP;
		rc = tpm2_policy_step(policy, cmd, digest);
		if (rc)
			return rc;

		/* The TPM enforces PolicyCommandCode only at Unseal. */
		if (cmd->code == TPM2_CC_POLICY_COMMAND_CODE &&
		    get_unaligned_be32(policy->params + cmd->offset) != TPM2_CC_UNSEAL)
			policy->signer->skip_paths |= BIT(n);
	}
	return 0;
}

static int tpm2_policy_or(struct tpm2_policy *policy, u8 *digest)
{
	const struct tpm2_policy_cmd *cmd = &policy->cmds[0];
	unsigned int count = policy->nr_paths;
	u8 branch[TPM2_MAX_DIGEST_SIZE];
	u16 size = policy->digest_size;
	const u8 *p = policy->params;
	union tcg_hash_ctx hash;
	unsigned int i;
	int rc;

	if (count < 2 || count > TPM2_MAX_POLICY_BRANCHES ||
	    cmd->len != sizeof(u32) + count * (sizeof(u16) + size) ||
	    get_unaligned_be32(p) != count)
		return -EINVAL;

	p += sizeof(u32);
	tpm2_policy_hash_start(policy, &hash, digest, cmd->code);
	for (i = 0; i < count; i++, p += size) {
		if (get_unaligned_be16(p) != size)
			return -EINVAL;
		p += sizeof(u16);
		rc = tpm2_policy_path(policy, i, policy->end[i + 1], branch);
		if (rc)
			return rc;
		if (crypto_memneq(branch, p, size))
			return -EINVAL;
		tcg_hash_update(policy->hash_alg, &hash, p, size);
	}
	tcg_hash_final(policy->hash_alg, &hash, digest);
	return 0;
}

static void tpm2_policy_hash_ref(const struct tpm2_policy *policy,
				 union tcg_hash_ctx *hash, u16 alg,
				 const u8 *digest, u8 *out)
{
	const struct tpm2_policy_signer *signer = policy->signer;
	const u8 *ref;

	ref = policy->params + signer->pub_len + sizeof(u16);
	tcg_hash_init(alg, hash);
	tcg_hash_update(alg, hash, digest, policy->digest_size);
	tcg_hash_update(alg, hash, ref, signer->ref_len);
	tcg_hash_final(alg, hash, out);
}

static int tpm2_policy_parse_signer(struct tpm2_policy *policy, u8 *digest)
{
	const struct tpm2_policy_cmd *cmd = &policy->cmds[0];
	struct tpm2_policy_signer *signer;
	const u8 *pub = policy->params;
	u16 alg = policy->hash_alg;
	union tcg_hash_ctx hash;
	unsigned int len, ref, approved_len;
	u16 name_alg, digest_size;

	if (cmd->len < sizeof(u16))
		return -EINVAL;
	len = get_unaligned_be16(pub) + sizeof(u16);
	if (len < 3 * sizeof(u16) || len + 2 * sizeof(u16) > cmd->len)
		return -EINVAL;
	ref = get_unaligned_be16(pub + len);
	if (ref > TPM2_MAX_DIGEST_SIZE || len + 2 * sizeof(u16) + ref != cmd->len ||
	    get_unaligned_be16(pub + cmd->len - sizeof(u16)) != TCG_ALG_NULL)
		return -EINVAL;

	name_alg = get_unaligned_be16(pub + 2 * sizeof(u16));
	digest_size = tcg_hash_digestsize(name_alg);
	if (!digest_size)
		return -EOPNOTSUPP;

	approved_len = policy->nr_paths * policy->digest_size;
	signer = kzalloc_flex(*signer, approved, approved_len);
	if (!signer)
		return -ENOMEM;
	signer->approved_len = approved_len;
	signer->pub_len = len;
	signer->ref_len = ref;
	signer->alg = name_alg;
	signer->digest_size = digest_size;
	policy->signer = signer;

	put_unaligned_be16(signer->alg, signer->name);
	tcg_hash_init(signer->alg, &hash);
	tcg_hash_update(signer->alg, &hash, pub + sizeof(u16), len - sizeof(u16));
	tcg_hash_final(signer->alg, &hash, signer->name + sizeof(u16));

	tpm2_policy_hash_start(policy, &hash, digest, cmd->code);
	tcg_hash_update(alg, &hash, signer->name, sizeof(u16) + signer->digest_size);
	tcg_hash_final(alg, &hash, digest);
	tpm2_policy_hash_ref(policy, &hash, alg, digest, digest);
	return 0;
}

static int tpm2_policy_signed(struct tpm2_policy *policy)
{
	const struct tpm2_policy_signer *signer = policy->signer;
	unsigned int prefix = policy->cmds[0].len - sizeof(u16);
	unsigned int n;
	int rc;

	for (n = 0; n < policy->nr_paths; n++) {
		unsigned int end = policy->end[n + 1] - 1;
		struct tpm2_policy_cmd *cmd = &policy->cmds[end];
		const u8 *params = policy->params + cmd->offset;
		const u8 *sig;

		if (cmd->code != TPM2_CC_POLICY_AUTHORIZE ||
		    cmd->len <= prefix + 2 * sizeof(u16) ||
		    memcmp(params, policy->params, prefix))
			return -EINVAL;
		sig = params + prefix;
		switch (get_unaligned_be16(sig)) {
		case TCG_ALG_RSASSA:
		case TCG_ALG_RSAPSS:
		case TCG_ALG_ECDSA:
			break;
		default:
			return -EOPNOTSUPP;
		}
		if (get_unaligned_be16(sig + sizeof(u16)) != signer->alg)
			return -EINVAL;

		/* VerifySignature only needs the signature after the shared prefix. */
		cmd->offset += prefix;
		cmd->len -= prefix;
		rc = tpm2_policy_path(policy, n, end, tpm2_policy_approved(policy, n));
		if (rc)
			return rc;
	}
	return 0;
}

int tpm2_policy_verify(const struct tpm2_key_context *ctx)
{
	/* TPM2B size, type, nameAlg, objectAttributes, authPolicy size. */
	const size_t auth_policy_offset = 4 * sizeof(u16) + sizeof(u32);
	const struct tpm2_key_blob *blob = &ctx->blob;
	struct tpm2_policy *policy = ctx->policy;
	u8 digest[TPM2_MAX_DIGEST_SIZE] = {};
	unsigned int i = 0;
	int rc;

	if (blob->pub_len < auth_policy_offset)
		return -EINVAL;

	policy->hash_alg = get_unaligned_be16(blob->pub + 2 * sizeof(u16));
	policy->digest_size = tcg_hash_digestsize(policy->hash_alg);
	if (!policy->digest_size)
		return -EOPNOTSUPP;
	if (get_unaligned_be16(blob->pub + auth_policy_offset - sizeof(u16)) !=
	    policy->digest_size || blob->pub_len < auth_policy_offset + policy->digest_size)
		return -EINVAL;

	if (policy->nr_paths) {
		if (policy->cmds[0].code == TPM2_CC_POLICY_AUTHORIZE) {
			rc = tpm2_policy_parse_signer(policy, digest);
			if (!rc)
				rc = tpm2_policy_signed(policy);
		} else if (policy->cmds[0].code == TPM2_CC_POLICY_OR) {
			rc = tpm2_policy_or(policy, digest);
		} else {
			return -EINVAL;
		}
		if (rc)
			return rc;
		i = 1;
	}

	for (; i < policy->end[0]; i++) {
		rc = tpm2_policy_step(policy, &policy->cmds[i], digest);
		if (rc)
			return rc;
	}

	if (crypto_memneq(digest, blob->pub + auth_policy_offset, policy->digest_size))
		return -EINVAL;

	return 0;
}

static int tpm2_policy_assert(struct tpm_chip *chip,
			      const struct tpm2_policy *policy, u32 handle,
			      const struct tpm2_policy_cmd *cmd)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	const u8 *params = policy->params + cmd->offset;
	u16 len = cmd->len;

	tpm_buf_reset(buf, TPM2_ST_NO_SESSIONS, cmd->code);
	tpm_buf_append_u32(buf, handle);
	if (cmd->code == TPM2_CC_POLICY_PCR) {
		u16 size = policy->digest_size;

		len -= size;
		tpm_buf_append_u16(buf, size);
		tpm_buf_append(buf, params + len, size);
	} else if (cmd->code == TPM2_CC_POLICY_COUNTER_TIMER) {
		tpm_buf_append_u16(buf, len - 2 * sizeof(u16));
	}
	tpm_buf_append(buf, params, len);
	return tpm_transmit_cmd(chip, 0, NULL);
}

static bool tpm2_policy_mismatch(u32 code, int rc)
{
	if (rc <= 0)
		return false;
	if (code == TPM2_CC_POLICY_PCR)
		return tpm2_rc_value(rc) == TPM2_RC_VALUE;
	return code == TPM2_CC_POLICY_COUNTER_TIMER && rc == TPM2_RC_POLICY;
}

static int tpm2_policy_load_signer(struct tpm_chip *chip,
				   const struct tpm2_policy *policy, u32 *handle)
{
	const struct tpm2_policy_signer *signer = policy->signer;
	struct tpm_buf *buf = tpm_chip_buf(chip);
	const u8 *pub = policy->params;
	u16 name_len = sizeof(u16) + signer->digest_size;
	const u8 *rsp;
	u32 key;
	int rc;

	tpm_buf_reset(buf, TPM2_ST_NO_SESSIONS, TPM2_CC_LOAD_EXTERNAL);
	tpm_buf_append_u16(buf, 0);
	tpm_buf_append(buf, pub, signer->pub_len);
	tpm_buf_append_u32(buf, TPM2_RH_OWNER);
	rc = tpm_transmit_cmd(chip, sizeof(key), NULL);
	if (rc)
		return rc;
	rsp = buf->data + TPM_HEADER_SIZE;
	key = get_unaligned_be32(rsp);
	if (tpm2_handle_mso(key) != TPM2_MSO_VOLATILE)
		return -EFAULT;
	if (buf->length != TPM_HEADER_SIZE + sizeof(key) + sizeof(u16) + name_len ||
	    get_unaligned_be16(rsp + sizeof(key)) != name_len ||
	    memcmp(rsp + sizeof(key) + sizeof(u16), signer->name, name_len)) {
		tpm2_flush_context(chip, key);
		return -EFAULT;
	}

	*handle = key;
	return 0;
}

struct tpm2_verified_ticket {
	__be16 tag;
	__be32 hierarchy;
	__be16 size;
	u8 digest[TPM2_MAX_DIGEST_SIZE];
} __packed;

static int tpm2_policy_authorize(struct tpm_chip *chip,
				 const struct tpm2_policy *policy, u32 handle,
				 u32 key, unsigned int n)
{
	const struct tpm2_policy_cmd *sig = &policy->cmds[policy->end[n + 1] - 1];
	const struct tpm2_policy_signer *signer = policy->signer;
	const u8 *approved = tpm2_policy_approved(policy, n);
	const size_t header = offsetof(struct tpm2_verified_ticket, digest);
	const u8 *ref = policy->params + signer->pub_len;
	u16 size = signer->digest_size;
	struct tpm_buf *buf = tpm_chip_buf(chip);
	struct tpm2_verified_ticket ticket;
	u16 name_len = sizeof(u16) + size;
	u8 digest[TPM2_MAX_DIGEST_SIZE];
	union tcg_hash_ctx hash;
	u16 len;
	int rc;

	tpm2_policy_hash_ref(policy, &hash, signer->alg, approved, digest);

	tpm_buf_reset(buf, TPM2_ST_NO_SESSIONS, TPM2_CC_VERIFY_SIGNATURE);
	tpm_buf_append_u32(buf, key);
	tpm_buf_append_u16(buf, size);
	tpm_buf_append(buf, digest, size);
	tpm_buf_append(buf, policy->params + sig->offset, sig->len);
	rc = tpm_transmit_cmd(chip, header, NULL);
	if (rc)
		return rc;

	len = tpm_buf_length(buf) - TPM_HEADER_SIZE;
	if (len <= header || len > sizeof(ticket))
		return -EFAULT;
	memcpy(&ticket, buf->data + TPM_HEADER_SIZE, len);
	if (be16_to_cpu(ticket.tag) != TPM2_ST_VERIFIED ||
	    be32_to_cpu(ticket.hierarchy) != TPM2_RH_OWNER ||
	    be16_to_cpu(ticket.size) != len - header)
		return -EFAULT;

	tpm_buf_reset(buf, TPM2_ST_NO_SESSIONS, TPM2_CC_POLICY_AUTHORIZE);
	tpm_buf_append_u32(buf, handle);
	tpm_buf_append_u16(buf, policy->digest_size);
	tpm_buf_append(buf, approved, policy->digest_size);
	tpm_buf_append(buf, ref, sizeof(u16) + signer->ref_len);
	tpm_buf_append_u16(buf, name_len);
	tpm_buf_append(buf, signer->name, name_len);
	tpm_buf_append(buf, (const u8 *)&ticket, len);
	return tpm_transmit_cmd(chip, 0, NULL);
}

static int tpm2_policy_try_paths(struct tpm_chip *chip,
				 const struct tpm2_policy *policy, u32 handle)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	bool restart = false;
	unsigned int n, i;
	int rc = -EINVAL;
	u32 key = 0;

	for (n = 0; n < policy->nr_paths; n++) {
		unsigned int end = policy->end[n + 1];

		if (policy->signer) {
			if (policy->signer->skip_paths & BIT(n)) {
				rc = -EPERM;
				continue;
			}
			end--; /* Verify the trailing PolicyAuthorize separately. */
		}

		if (restart) {
			tpm_buf_reset(buf, TPM2_ST_NO_SESSIONS, TPM2_CC_POLICY_RESTART);
			tpm_buf_append_u32(buf, handle);
			rc = tpm_transmit_cmd(chip, 0, NULL);
			if (rc)
				break;
		}
		restart = true;
		for (i = policy->end[n]; i < end; i++) {
			const struct tpm2_policy_cmd *cmd = &policy->cmds[i];

			rc = tpm2_policy_assert(chip, policy, handle, cmd);
			if (tpm2_policy_mismatch(cmd->code, rc))
				break;
			if (rc)
				goto out_flush;
		}
		if (i != end)
			continue;
		if (!policy->signer)
			break;
		if (!key) {
			rc = tpm2_policy_load_signer(chip, policy, &key);
			if (rc)
				return rc;
		}
		rc = tpm2_policy_authorize(chip, policy, handle, key, n);
		if (rc <= 0 || tpm2_rc_value(rc) != TPM2_RC_SIGNATURE)
			break;
	}

out_flush:
	if (key)
		tpm2_flush_context(chip, key);
	return rc;
}

int tpm2_policy_run(struct tpm_chip *chip, const struct tpm2_policy *policy, u32 handle)
{
	unsigned int i;
	int rc;

	if (policy->nr_paths) {
		rc = tpm2_policy_try_paths(chip, policy, handle);
		if (rc)
			return rc;
	}

	/* Signed paths have already executed the leading PolicyAuthorize. */
	for (i = policy->signer ? 1 : 0; i < policy->end[0]; i++) {
		rc = tpm2_policy_assert(chip, policy, handle, &policy->cmds[i]);
		if (rc)
			return rc;
	}
	return 0;
}
